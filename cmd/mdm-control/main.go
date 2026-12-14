// Command mdm-control is the tenant control plane: it creates a dedicated
// Linux MDM server for each customer and runs their upgrades, key
// rotations, suspension and deletion. See docs/operations/multi-tenancy.md.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/mr-mish/linux-mdm/internal/control"
	"github.com/mr-mish/linux-mdm/internal/version"
)

func env(name, def string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return def
}

func main() {
	listen := flag.String("listen", env("MDM_CONTROL_LISTEN", "127.0.0.1:8090"), "address for the API and console (MDM_CONTROL_LISTEN); keep it on localhost and reach it over an SSH tunnel")
	stateDir := flag.String("state-dir", env("MDM_CONTROL_STATE_DIR", "/var/lib/mdm-control"), "tenant records and the control plane's SSH key (MDM_CONTROL_STATE_DIR)")
	repo := flag.String("repo", env("MDM_CONTROL_REPO", "https://github.com/mr-mish/linux-mdm"), "repository tenant servers install from (MDM_CONTROL_REPO)")
	ref := flag.String("ref", env("MDM_CONTROL_REF", "main"), "default version (git ref) for new tenants (MDM_CONTROL_REF)")
	sshFrom := flag.String("ssh-from", env("MDM_CONTROL_SSH_FROM", ""), "comma-separated CIDRs allowed to SSH to tenant servers, e.g. this machine's IP/32 (MDM_CONTROL_SSH_FROM); empty allows any (keys only)")
	image := flag.String("image", env("MDM_CONTROL_IMAGE", "ubuntu-24-04-x64"), "DigitalOcean image for tenant servers (MDM_CONTROL_IMAGE)")
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Println(version.Version)
		return
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	if err := run(log, *listen, *stateDir, *repo, *ref, *sshFrom, *image); err != nil {
		log.Error("mdm-control failed", "err", err)
		os.Exit(1)
	}
}

func run(log *slog.Logger, listen, stateDir, repo, ref, sshFrom, image string) error {
	token := os.Getenv("MDM_CONTROL_TOKEN")
	if len(token) < 24 {
		return errors.New("set MDM_CONTROL_TOKEN to a long random string (openssl rand -hex 32); it signs operators in to the API and console")
	}
	sealer, err := control.NewSealer(os.Getenv("MDM_CONTROL_MASTER_KEY"))
	if err != nil {
		return fmt.Errorf("MDM_CONTROL_MASTER_KEY: %w. It encrypts every tenant's root key and admin token: back it up, it can't be recovered", err)
	}
	doToken := os.Getenv("DIGITALOCEAN_TOKEN")
	if doToken == "" {
		return errors.New("set DIGITALOCEAN_TOKEN to a DigitalOcean API token that can create droplets, reserved IPs and firewalls")
	}
	if !strings.HasPrefix(listen, "127.") && !strings.HasPrefix(listen, "localhost:") && !strings.HasPrefix(listen, "[::1]:") {
		log.Warn("the API is served over plain HTTP; only listen on a non-local address behind a TLS proxy", "listen", listen)
	}
	st, err := control.OpenStore(filepath.Join(stateDir, "tenants.json"))
	if err != nil {
		return err
	}
	signer, err := control.LoadOrCreateClientKey(filepath.Join(stateDir, "ssh", "id_ed25519"))
	if err != nil {
		return fmt.Errorf("SSH key: %w", err)
	}
	var sources []string
	for _, s := range strings.Split(sshFrom, ",") {
		if s = strings.TrimSpace(s); s == "" {
			continue
		}
		if _, _, err := net.ParseCIDR(s); err != nil {
			return fmt.Errorf("--ssh-from %q: %w", s, err)
		}
		sources = append(sources, s)
	}
	m := &control.Manager{
		Store:         st,
		Sealer:        sealer,
		Provider:      &control.DigitalOcean{Token: doToken, SSHKey: signer.PublicKey(), Image: image},
		Connector:     &control.SSHConnector{Signer: signer},
		AuthorizedKey: control.AuthorizedKey(signer),
		RepoURL:       repo,
		DefaultRef:    ref,
		AdminSources:  sources,
		Log:           log,
	}
	m.Recover()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	srv := &http.Server{Addr: listen, Handler: (&control.API{M: m, Token: token}).Handler(), ReadHeaderTimeout: 10 * time.Second}
	errc := make(chan error, 1)
	go func() { errc <- srv.ListenAndServe() }()
	log.Info("mdm-control listening", "addr", listen, "version", version.Version, "tenants", len(st.List()), "repo", repo, "ref", ref)
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return srv.Shutdown(sctx)
}
