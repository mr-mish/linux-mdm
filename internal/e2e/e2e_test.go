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
	"strings"
	"testing"
	"time"

	"github.com/mr-mish/linux-mdm/internal/agent"
	"github.com/mr-mish/linux-mdm/internal/pki"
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
}

func newEnv(t *testing.T) *env {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	var st store.Store = store.NewMemory()
	if url := os.Getenv("MDM_TEST_DATABASE_URL"); url != "" {
		p, err := store.OpenPostgres(ctx, url)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(p.Close)
		st = p
	}
	// Each test gets its own tenant so Postgres runs don't collide.
	tenant := fmt.Sprintf("e2e-%d", time.Now().UnixNano())
	if err := st.EnsureTenant(ctx, tenant, "E2E"); err != nil {
		t.Fatal(err)
	}

	ca, err := pki.NewCA("test CA", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	root, _ := signing.GenerateKey()
	sk, _ := signing.GenerateKey()
	cert, _ := signing.IssueCert(root, tenant, sk.Public().(ed25519.PublicKey), time.Now().Add(-time.Minute), time.Now().Add(time.Hour))

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	url := "https://" + ln.Addr().String()
	srv, err := server.New(server.Config{
		PublicURL:  url,
		AdminToken: adminToken,
		Store:      st,
		CA:         ca,
		Signer:     &signing.Signer{Key: sk, Cert: cert},
		RootPublic: root.Public().(ed25519.PublicKey),
		TenantID:   tenant,
		Heartbeat:  200 * time.Millisecond,
		Logger:     slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	go srv.Serve(ctx, ln)

	pool := x509.NewCertPool()
	pool.AddCert(ca.Cert)
	return &env{url: url, ca: ca, st: st, client: &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}}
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
		return protocol.DeviceInfo{Hostname: host, OSID: os, OSPretty: os, Arch: arch, AgentVersion: "test"}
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
	var devs []server.DeviceView
	e.admin(t, "GET", "/v1/admin/devices", nil, &devs)
	online := 0
	for _, d := range devs {
		if d.Online {
			online++
		}
	}
	if len(devs) != 10 || online != 10 {
		t.Fatalf("got %d devices, %d online", len(devs), online)
	}
}
