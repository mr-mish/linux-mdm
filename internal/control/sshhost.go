package control

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

// SSHConnector reaches tenant servers over SSH as root, with the control
// plane's client key, verifying each server's host key against the one
// generated for it.
type SSHConnector struct {
	Signer ssh.Signer
	// Port defaults to 22.
	Port string
}

// LoadOrCreateClientKey loads the control plane's SSH key from path,
// creating an ed25519 key there if it doesn't exist.
func LoadOrCreateClientKey(path string) (ssh.Signer, error) {
	if b, err := os.ReadFile(path); err == nil {
		return ssh.ParsePrivateKey(b)
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		return nil, err
	}
	blk, err := ssh.MarshalPrivateKey(priv, "mdm-control")
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, pem.EncodeToMemory(blk), 0o600); err != nil {
		return nil, err
	}
	return ssh.NewSignerFromKey(priv)
}

// AuthorizedKey is the signer's public key in authorized_keys form.
func AuthorizedKey(s ssh.Signer) string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(s.PublicKey()))) + " mdm-control"
}

func (c *SSHConnector) Connect(ctx context.Context, t *Tenant, _ *Secrets) (Host, error) {
	if t.HostKey == "" || t.PublicHost == "" {
		return nil, errors.New("tenant has no address or host key yet")
	}
	want, _, _, _, err := ssh.ParseAuthorizedKey([]byte(t.HostKey))
	if err != nil {
		return nil, fmt.Errorf("host key: %w", err)
	}
	port := c.Port
	if port == "" {
		port = "22"
	}
	cfg := &ssh.ClientConfig{
		User:              "root",
		Auth:              []ssh.AuthMethod{ssh.PublicKeys(c.Signer)},
		HostKeyCallback:   ssh.FixedHostKey(want),
		HostKeyAlgorithms: []string{ssh.KeyAlgoED25519},
		Timeout:           15 * time.Second,
	}
	d := net.Dialer{Timeout: 15 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(t.PublicHost, port))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errNotReady, err)
	}
	sc, chans, reqs, err := ssh.NewClientConn(conn, t.PublicHost, cfg)
	if err != nil {
		conn.Close()
		// Before the boot script installs our host key, the server
		// presents a different one: that is "not ready", not an attack,
		// until the boot has had time to run.
		return nil, fmt.Errorf("%w: %v", errNotReady, err)
	}
	return &sshHost{c: ssh.NewClient(sc, chans, reqs)}, nil
}

type sshHost struct{ c *ssh.Client }

func (h *sshHost) Close() error { return h.c.Close() }

// run runs a command with bash and returns its combined output.
func (h *sshHost) run(ctx context.Context, cmd string, stdin []byte) (string, error) {
	s, err := h.c.NewSession()
	if err != nil {
		return "", err
	}
	defer s.Close()
	var out lockedBuffer
	s.Stdout, s.Stderr = &out, &out
	if stdin != nil {
		s.Stdin = bytes.NewReader(stdin)
	}
	done := make(chan error, 1)
	go func() { done <- s.Run("bash -c " + shellQuote(cmd)) }()
	select {
	case err := <-done:
		return out.String(), err
	case <-ctx.Done():
		s.Signal(ssh.SIGKILL)
		return out.String(), ctx.Err()
	}
}

func (h *sshHost) Provisioned(ctx context.Context) (bool, error) {
	out, err := h.run(ctx, `if [ -f /var/lib/mdm-provision-failed ]; then echo FAILED; tail -n 25 /var/log/mdm-provision.log; exit 0; fi
[ -f /var/lib/mdm-provisioned ] && curl -fsk https://localhost:8443/healthz >/dev/null && echo READY || echo WAIT`, nil)
	if err != nil {
		return false, fmt.Errorf("%w: %v", errNotReady, err)
	}
	out = strings.TrimSpace(out)
	switch {
	case strings.HasPrefix(out, "FAILED"):
		return false, fmt.Errorf("the boot script failed:\n%s", strings.TrimSpace(strings.TrimPrefix(out, "FAILED")))
	case out == "READY":
		return true, nil
	}
	return false, nil
}

func (h *sshHost) CACert(ctx context.Context) ([]byte, error) {
	out, err := h.run(ctx, `curl -fsk https://localhost:8443/ca.crt`, nil)
	if err != nil {
		return nil, fmt.Errorf("read CA: %v: %s", err, out)
	}
	return []byte(out), nil
}

func (h *sshHost) Upgrade(ctx context.Context, ref string) (string, error) {
	if strings.ContainsAny(ref, "'\"`$\\ \n;&|") {
		return "", fmt.Errorf("bad ref %q", ref)
	}
	// A branch name means its newest commit on GitHub.
	cmd := fmt.Sprintf(`cd %s && git fetch -q --tags origin && r='%s' && if git rev-parse -q --verify "origin/$r" >/dev/null; then r="origin/$r"; fi && scripts/upgrade-server.sh "$r"`, RepoDir, ref)
	return h.run(ctx, cmd, nil)
}

func (h *sshHost) InstallServerKeys(ctx context.Context, files map[string][]byte) error {
	names := make([]string, 0, len(files))
	for n := range files {
		if strings.ContainsAny(n, "/'\" ") {
			return fmt.Errorf("bad file name %q", n)
		}
		names = append(names, n)
	}
	sort.Strings(names)
	var b strings.Builder
	fmt.Fprintf(&b, "set -e; cd %s; umask 077; mkdir -p deploy/keys/new\n", RepoDir)
	for _, n := range names {
		fmt.Fprintf(&b, "echo '%s' | base64 -d >deploy/keys/new/%s\n", base64.StdEncoding.EncodeToString(files[n]), n)
	}
	b.WriteString(`chown -R 65532:65532 deploy/keys/new
rm -rf deploy/keys/server.old; mv deploy/keys/server deploy/keys/server.old; mv deploy/keys/new deploy/keys/server
docker compose -f deploy/docker-compose.yml restart server
for i in $(seq 60); do curl -fsk https://localhost:8443/healthz >/dev/null && exit 0; sleep 2; done
echo "the server did not come back with the new key; restoring the old one"
rm -rf deploy/keys/server; mv deploy/keys/server.old deploy/keys/server
docker compose -f deploy/docker-compose.yml restart server
exit 1
`)
	out, err := h.run(ctx, b.String(), nil)
	if err != nil {
		return fmt.Errorf("%v: %s", err, strings.TrimSpace(out))
	}
	return nil
}

// lockedBuffer collects stdout and stderr, which SSH copies from two
// goroutines.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
