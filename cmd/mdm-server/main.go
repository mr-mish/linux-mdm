// Command mdm-server runs the linux-mdm server.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/mr-mish/linux-mdm/internal/keys"
	"github.com/mr-mish/linux-mdm/internal/pki"
	"github.com/mr-mish/linux-mdm/internal/server"
	"github.com/mr-mish/linux-mdm/internal/store"
	"github.com/mr-mish/linux-mdm/internal/version"
	"github.com/mr-mish/linux-mdm/web"
)

func env(name, def string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return def
}

func main() {
	listen := flag.String("listen", env("MDM_LISTEN", ":8443"), "address to listen on (MDM_LISTEN)")
	publicURL := flag.String("public-url", env("MDM_PUBLIC_URL", ""), "https URL devices use to reach this server (MDM_PUBLIC_URL)")
	dbURL := flag.String("database-url", env("MDM_DATABASE_URL", ""), "Postgres URL; empty uses an in-memory store (MDM_DATABASE_URL)")
	dataDir := flag.String("data-dir", env("MDM_DATA_DIR", "/var/lib/linux-mdm-server"), "directory for the device CA (MDM_DATA_DIR)")
	keysDir := flag.String("keys-dir", env("MDM_KEYS_DIR", "/etc/linux-mdm-server/keys"), "directory with signing.key, signing.cert.json, root.pub.json (MDM_KEYS_DIR)")
	adminToken := flag.String("admin-token", env("MDM_ADMIN_TOKEN", ""), "bearer token for the admin API (MDM_ADMIN_TOKEN)")
	extraHosts := flag.String("extra-hosts", env("MDM_EXTRA_HOSTS", ""), "comma-separated extra DNS names/IPs for the server certificate (MDM_EXTRA_HOSTS)")
	downloadsDir := flag.String("downloads-dir", env("MDM_DOWNLOADS_DIR", ""), "directory of agent .deb/.rpm packages served to devices for install.sh, e.g. dist/packages (MDM_DOWNLOADS_DIR)")
	debug := flag.Bool("debug", os.Getenv("MDM_DEBUG") != "", "debug logging (MDM_DEBUG)")
	showVersion := flag.Bool("version", false, "print version and exit")
	allowEmpty := flag.Bool("allow-empty-store", os.Getenv("MDM_ALLOW_EMPTY_STORE") != "", "start even if the database or data directory is new while the other one is not (MDM_ALLOW_EMPTY_STORE)")
	checkIn := flag.Duration("check-in", envDur("MDM_CHECK_IN", 15*time.Minute), "how often devices run recurring check-in policies: 5m, 15m, 30m or 60m (MDM_CHECK_IN)")
	flag.Parse()
	switch *checkIn {
	case 5 * time.Minute, 15 * time.Minute, 30 * time.Minute, time.Hour:
	default:
		fmt.Fprintln(os.Stderr, "--check-in must be 5m, 15m, 30m or 60m")
		os.Exit(2)
	}

	if *showVersion {
		fmt.Println(version.Version)
		return
	}
	level := slog.LevelInfo
	if *debug {
		level = slog.LevelDebug
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))
	if err := run(log, *listen, *publicURL, *dbURL, *dataDir, *keysDir, *adminToken, *extraHosts, *downloadsDir, *checkIn, *allowEmpty); err != nil {
		log.Error("server failed", "err", err)
		os.Exit(1)
	}
}

func run(log *slog.Logger, listen, publicURL, dbURL, dataDir, keysDir, adminToken, extraHosts, downloadsDir string, checkIn time.Duration, allowEmpty bool) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if publicURL == "" {
		return fmt.Errorf("--public-url is required, e.g. https://mdm.example.com:8443")
	}
	k, err := keys.LoadServer(keysDir)
	if err != nil {
		if errors.Is(err, fs.ErrPermission) {
			return fmt.Errorf("load keys from %s: %w (the keys must be readable by uid %d; with Docker run: sudo chown -R 65532:65532 deploy/keys/server)", keysDir, err, os.Getuid())
		}
		return fmt.Errorf("load keys from %s (create them with `mdmctl keys init`): %w", keysDir, err)
	}
	var st store.Store
	var notifier server.Notifier
	if dbURL == "" {
		log.Warn("no --database-url set; using an in-memory store, all data is lost on restart")
		st = store.NewMemory()
	} else {
		p, err := store.OpenPostgres(ctx, dbURL)
		if err != nil {
			return err
		}
		st = p
		notifier = &server.PGNotifier{Pool: p.Pool, Log: log}
	}
	defer st.Close()
	if err := st.EnsureTenant(ctx, k.Root.TenantID, k.Root.TenantID); err != nil {
		return err
	}
	// Check the database and data directory belong together before the
	// device CA is created, so a new, empty volume after an upgrade stops
	// the server instead of silently replacing the fleet.
	if dbURL != "" {
		id, err := store.CheckInstall(ctx, st, k.Root.TenantID, dataDir, allowEmpty)
		if err != nil {
			return err
		}
		devices, _ := st.ListDevices(ctx, k.Root.TenantID)
		profiles, _ := st.ListProfiles(ctx, k.Root.TenantID)
		log.Info("store", "install_id", id, "devices", len(devices), "profiles", len(profiles))
	}
	ca, err := pki.LoadOrCreateCA(dataDir)
	if err != nil {
		if errors.Is(err, fs.ErrPermission) {
			return fmt.Errorf("device CA in %s: %w (the directory must be writable by uid %d)", dataDir, err, os.Getuid())
		}
		return fmt.Errorf("device CA: %w", err)
	}
	// The ML-DSA-87 device CA sits beside the ECDSA one. Agents from
	// 0.15.0 move to it on their own; older agents keep the ECDSA CA.
	pqCA, err := pki.LoadOrCreatePQCA(dataDir)
	if err != nil {
		return fmt.Errorf("ML-DSA-87 device CA: %w", err)
	}

	var hosts []string
	for _, h := range strings.Split(extraHosts, ",") {
		if h = strings.TrimSpace(h); h != "" {
			hosts = append(hosts, h)
		}
	}
	srv, err := server.New(server.Config{
		CheckIn:      checkIn,
		PublicURL:    publicURL,
		ExtraHosts:   hosts,
		AdminToken:   adminToken,
		Store:        st,
		CA:           ca,
		PQCA:         pqCA,
		Signer:       k.Signer,
		RootPublic:   k.Root.PublicKey,
		TenantID:     k.Root.TenantID,
		Notifier:     notifier,
		Console:      web.Console(),
		DownloadsDir: downloadsDir,
		Logger:       log,
	})
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", listen)
	if err != nil {
		return err
	}
	log.Info("linux-mdm server listening", "addr", ln.Addr().String(), "public_url", publicURL, "version", version.Version,
		"tenant", k.Root.TenantID, "signing_key", k.Signer.Cert.KeyID, "signing_key_expires", k.Signer.Cert.NotAfter, "ca_sha256", ca.Fingerprint(), "pq_ca_sha384", pki.Fingerprint384(pqCA.Cert), "console", web.Console() != nil, "downloads", downloadsDir,
		"crypto", pki.FIPSState().String(), "signing", signingKind(k))
	return srv.Serve(ctx, ln)
}

func envDur(name string, def time.Duration) time.Duration {
	if v := os.Getenv(name); v != "" {
		if d, err := time.ParseDuration(v); err == nil {
			return d
		}
	}
	return def
}

func signingKind(k *keys.ServerKeys) string {
	if k.PostQuantum() {
		return "ed25519 + ML-DSA-87 (root " + k.Signer.Cert.PQ.RootKeyID + ")"
	}
	return "ed25519 only; run `mdmctl keys pq-init` to add ML-DSA-87"
}
