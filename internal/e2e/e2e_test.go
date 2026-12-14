// Package e2e runs the server and agent together over real TLS sockets.
package e2e

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mr-mish/linux-mdm/internal/agent"
	"github.com/mr-mish/linux-mdm/internal/pki"
	"github.com/mr-mish/linux-mdm/internal/plugins/registry"
	"github.com/mr-mish/linux-mdm/internal/protocol"
	"github.com/mr-mish/linux-mdm/internal/server"
	"github.com/mr-mish/linux-mdm/internal/signing"
	"github.com/mr-mish/linux-mdm/internal/store"
)

const adminToken = "test-admin-token-0123456789"

type env struct {
	url    string
	ca     *pki.CA
	st     store.Store
	client *http.Client
	shared *shared
}

// shared is what several server nodes of one deployment have in common.
type shared struct {
	tenant string
	st     store.Store
	pg     *store.Postgres
	ca     *pki.CA
	// pqca is the ML-DSA-87 device CA, if the deployment has one.
	pqca   *pki.CA
	root   ed25519.PrivateKey
	signer *signing.Signer
	// downloads is the agent package directory, if any.
	downloads string
}

func newShared(t *testing.T) *shared {
	t.Helper()
	ctx := context.Background()
	sh := &shared{st: store.NewMemory()}
	if url := os.Getenv("MDM_TEST_DATABASE_URL"); url != "" {
		p, err := store.OpenPostgres(ctx, url)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(p.Close)
		sh.st, sh.pg = p, p
	}
	// Each test gets its own tenant so Postgres runs don't collide.
	sh.tenant = fmt.Sprintf("e2e-%d", time.Now().UnixNano())
	if err := sh.st.EnsureTenant(ctx, sh.tenant, "E2E"); err != nil {
		t.Fatal(err)
	}
	var err error
	if sh.ca, err = pki.NewCA("test CA", time.Hour); err != nil {
		t.Fatal(err)
	}
	sh.root, _ = signing.GenerateKey()
	sk, _ := signing.GenerateKey()
	cert, _ := signing.IssueCert(sh.root, sh.tenant, sk.Public().(ed25519.PublicKey), time.Now().Add(-time.Minute), time.Now().Add(time.Hour))
	sh.signer = &signing.Signer{Key: sk, Cert: cert}
	return sh
}

// node starts one server node.
func (sh *shared) node(t *testing.T, notifier server.Notifier) *env {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	url := "https://" + ln.Addr().String()
	srv, err := server.New(server.Config{
		PublicURL:    url,
		AdminToken:   adminToken,
		Store:        sh.st,
		CA:           sh.ca,
		PQCA:         sh.pqca,
		Signer:       sh.signer,
		RootPublic:   sh.root.Public().(ed25519.PublicKey),
		TenantID:     sh.tenant,
		Heartbeat:    200 * time.Millisecond,
		Notifier:     notifier,
		DownloadsDir: sh.downloads,
		Logger:       slog.New(slog.NewTextHandler(io.Discard, nil)),
		// test.* domains belong to the test plugin; the rest use the catalog.
		ValidateSettings: func(domain string, settings json.RawMessage) error {
			if strings.HasPrefix(domain, "test.") {
				return nil
			}
			return registry.Validate(domain, settings)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	go srv.Serve(ctx, ln)
	pool := x509.NewCertPool()
	pool.AddCert(sh.ca.Cert)
	return &env{url: url, ca: sh.ca, st: sh.st, shared: sh, client: &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}}
}

func newEnv(t *testing.T) *env {
	t.Helper()
	return newShared(t).node(t, nil)
}

func (e *env) admin(t *testing.T, method, path string, body any, out any) int {
	t.Helper()
	var r io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		r = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, e.url+path, r)
	req.Header.Set("Authorization", "Bearer "+adminToken)
	resp, err := e.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if out != nil {
		if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
			t.Fatalf("%s %s: decode: %v", method, path, err)
		}
	}
	return resp.StatusCode
}

func (e *env) token(t *testing.T) string {
	t.Helper()
	var tr server.CreateTokenResponse
	if code := e.admin(t, "POST", "/v1/admin/enrollment-tokens", server.CreateTokenRequest{Label: "test"}, &tr); code != http.StatusCreated {
		t.Fatalf("create token: %d", code)
	}
	return tr.Enrollment
}

func info(host, os, arch string) func() protocol.DeviceInfo {
	return func() protocol.DeviceInfo {
		// Like a real agent, report this binary's FIPS 140-3 state.
		f := pki.FIPSState()
		return protocol.DeviceInfo{Hostname: host, OSID: os, OSPretty: os, Arch: arch, AgentVersion: "test", FIPSMode: f.Enabled, FIPSModule: f.Module}
	}
}

func TestEnrollConnectRevoke(t *testing.T) {
	e := newEnv(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	dir := t.TempDir()
	enr, err := agent.Enroll(ctx, e.token(t), dir, info("pi-1", "debian", "arm64")())
	if err != nil {
		t.Fatalf("enroll: %v", err)
	}
	id, err := agent.LoadIdentity(dir)
	if err != nil {
		t.Fatal(err)
	}
	connected := make(chan protocol.Welcome, 4)
	a := &agent.Agent{ID: id, Info: info("pi-1", "debian", "arm64"), Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Connected: func(w protocol.Welcome) { connected <- w }, MaxBackoff: 200 * time.Millisecond}
	runErr := make(chan error, 1)
	go func() { runErr <- a.Run(ctx) }()

	select {
	case w := <-connected:
		if w.DeviceID != enr.DeviceID {
			t.Fatalf("welcome for %s, want %s", w.DeviceID, enr.DeviceID)
		}
	case <-ctx.Done():
		t.Fatal("agent never connected")
	}

	var devs []server.DeviceView
	e.admin(t, "GET", "/v1/admin/devices", nil, &devs)
	if len(devs) != 1 || !devs[0].Online || devs[0].Arch != "arm64" || devs[0].Hostname != "pi-1" {
		t.Fatalf("devices: %+v", devs)
	}
	// The gateway records how the connection was secured: TLS 1.3 with the
	// ML-KEM-1024 hybrid the agent offers first.
	if c := devs[0].Crypto; c.TLSVersion != "TLS 1.3" || c.TLSGroup != "SecP384r1MLKEM1024" || !c.PostQuantum ||
		c.CertAlgorithm != "ECDSA P-256" || c.SeenAt == nil {
		t.Fatalf("crypto posture: %+v", c)
	}
	// Heartbeat records last-seen.
	time.Sleep(500 * time.Millisecond)
	d, _ := e.st.GetDevice(ctx, enr.DeviceID)
	if d.LastSeenAt == nil {
		t.Fatal("last_seen_at not recorded")
	}

	if code := e.admin(t, "POST", "/v1/admin/devices/"+enr.DeviceID+"/revoke", nil, nil); code != http.StatusNoContent {
		t.Fatalf("revoke: %d", code)
	}
	select {
	case err := <-runErr:
		if !errors.Is(err, agent.ErrRevoked) {
			t.Fatalf("agent stopped with %v, want ErrRevoked", err)
		}
	case <-ctx.Done():
		t.Fatal("agent did not stop after revoke")
	}

	var audit []store.AuditEntry
	e.admin(t, "GET", "/v1/admin/audit", nil, &audit)
	var actions []string
	for _, a := range audit {
		actions = append(actions, a.Action)
	}
	if got := strings.Join(actions, ","); got != "device.revoked,device.enrolled,enrollment_token.created" {
		t.Fatalf("audit actions: %s", got)
	}

	// Enrolling again is refused while the state looks live, and starts
	// over once the agent has marked it revoked, keeping the old state.
	if _, err := agent.Enroll(ctx, e.token(t), dir, info("pi-1", "debian", "arm64")()); err == nil || !strings.Contains(err.Error(), "already enrolled") {
		t.Fatalf("re-enroll over live state: %v", err)
	}
	if err := agent.MarkRevoked(dir); err != nil {
		t.Fatal(err)
	}
	again, err := agent.Enroll(ctx, e.token(t), dir, info("pi-1", "debian", "arm64")())
	if err != nil || again.DeviceID == enr.DeviceID || agent.IsRevoked(dir) {
		t.Fatalf("re-enroll after revoke: %+v %v", again, err)
	}
	if old, _ := filepath.Glob(dir + ".revoked-*"); len(old) != 1 {
		t.Fatalf("old state not kept aside: %v", old)
	} else {
		t.Cleanup(func() { os.RemoveAll(old[0]) })
	}
}

func TestEnrollmentTokenSingleUse(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	tok := e.token(t)
	if _, err := agent.Enroll(ctx, tok, t.TempDir(), info("a", "ubuntu", "amd64")()); err != nil {
		t.Fatal(err)
	}
	if _, err := agent.Enroll(ctx, tok, t.TempDir(), info("b", "ubuntu", "amd64")()); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("token reuse: %v", err)
	}
}

func TestEnrollRejectsWrongCAFingerprint(t *testing.T) {
	e := newEnv(t)
	ei, _ := protocol.ParseEnrollment(e.token(t))
	ei.CAFingerprint = strings.Repeat("0", 64)
	_, err := agent.Enroll(context.Background(), ei.Encode(), t.TempDir(), info("a", "fedora", "amd64")())
	if err == nil || !strings.Contains(err.Error(), "fingerprint") {
		t.Fatalf("expected fingerprint error, got %v", err)
	}
}

func TestGatewayRequiresClientCert(t *testing.T) {
	e := newEnv(t)
	resp, err := e.client.Get(e.url + "/v1/ws")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status %d", resp.StatusCode)
	}
}

func TestAdminRequiresToken(t *testing.T) {
	e := newEnv(t)
	resp, err := e.client.Get(e.url + "/v1/admin/devices")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status %d", resp.StatusCode)
	}
}

func TestTenDevicesMixedFleet(t *testing.T) {
	e := newEnv(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	fleet := []struct{ os, arch string }{
		{"ubuntu", "amd64"}, {"ubuntu", "amd64"}, {"ubuntu", "amd64"},
		{"fedora", "amd64"}, {"fedora", "amd64"},
		{"debian", "amd64"}, {"debian", "amd64"},
		{"debian", "arm64"}, {"debian", "arm64"}, {"ubuntu", "arm64"},
	}
	connected := make(chan string, len(fleet))
	for i, f := range fleet {
		dir := t.TempDir()
		host := fmt.Sprintf("%s-%s-%d", f.os, f.arch, i)
		if _, err := agent.Enroll(ctx, e.token(t), dir, info(host, f.os, f.arch)()); err != nil {
			t.Fatal(err)
		}
		id, _ := agent.LoadIdentity(dir)
		a := &agent.Agent{ID: id, Info: info(host, f.os, f.arch), Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Connected: func(w protocol.Welcome) { connected <- w.DeviceID }}
		go a.Run(ctx)
	}
	for range fleet {
		select {
		case <-connected:
		case <-ctx.Done():
			t.Fatal("not all devices connected")
		}
	}
	// The server sends Welcome just before it registers the connection,
	// so give the last one a moment to show as online.
	var devs []server.DeviceView
	online := 0
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		e.admin(t, "GET", "/v1/admin/devices", nil, &devs)
		online = 0
		for _, d := range devs {
			if d.Online {
				online++
			}
		}
		if online == 10 {
			break
		}
	}
	if len(devs) != 10 || online != 10 {
		t.Fatalf("got %d devices, %d online", len(devs), online)
	}
}
