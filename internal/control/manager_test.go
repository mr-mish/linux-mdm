package control

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mr-mish/linux-mdm/internal/protocol"
	"github.com/mr-mish/linux-mdm/internal/signing"
	"golang.org/x/crypto/chacha20poly1305"
)

const testMasterKey = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=" // 32 bytes

func newManager(t *testing.T) (*Manager, *fakeCloud, string) {
	t.Helper()
	f := newFakeCloud(t)
	sealer, err := NewSealer(testMasterKey)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "tenants.json")
	st, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	m := &Manager{
		Store: st, Sealer: sealer, Provider: f, Connector: f,
		AuthorizedKey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJ0zLv1n5d8xT3T0lYk1qV3bJj3U5z4b6fJ2mCq6hQ9C mdm-control",
		RepoURL:       "https://github.com/mr-mish/linux-mdm", DefaultRef: "main",
		Poll: 20 * time.Millisecond, ReadyTimeout: 5 * time.Second,
		URL: f.urlOf, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	return m, f, path
}

func waitIdle(t *testing.T, m *Manager, slug string) *Tenant {
	t.Helper()
	m.Wait()
	tn, err := m.Store.Get(slug)
	if err != nil {
		t.Fatal(err)
	}
	return tn
}

func TestTenantLifecycle(t *testing.T) {
	m, f, path := newManager(t)
	ctx := context.Background()

	tn, err := m.Create(ctx, CreateRequest{Slug: "acme", Name: "Acme Corp"})
	if err != nil {
		t.Fatal(err)
	}
	if tn.Status != StatusProvisioning || tn.Region != DefaultRegion || tn.Size != DefaultSize || tn.Ref != "main" {
		t.Fatalf("new tenant: %+v", tn)
	}
	tn = waitIdle(t, m, "acme")
	if tn.Status != StatusReady {
		t.Fatalf("status %s: %s (step %s)", tn.Status, tn.Error, tn.Step)
	}
	if tn.PublicHost != "203.0.113.1" || tn.Resources["server"] == "" || tn.Resources["firewall"] == "" || tn.CAFingerprint == "" || tn.Version == "" {
		t.Fatalf("ready tenant: %+v", tn)
	}
	if tn.SigningKeyExpires.Before(time.Now().Add(89 * 24 * time.Hour)) {
		t.Fatalf("signing key expires %v", tn.SigningKeyExpires)
	}

	// Secrets: generated, strong, and never stored in the clear.
	creds, err := m.Credentials("acme")
	if err != nil {
		t.Fatal(err)
	}
	if len(creds.AdminToken) != 64 || creds.CAPEM == "" {
		t.Fatalf("credentials: %+v", creds)
	}
	raw, _ := os.ReadFile(path)
	sec, _ := m.secrets(tn)
	for name, secret := range map[string]string{"admin token": sec.AdminToken, "db password": sec.DBPassword, "root key": base64.StdEncoding.EncodeToString(sec.RootKey)} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("%s is stored in the clear", name)
		}
	}

	// The boot script carries the signing key but never the root key.
	f.mu.Lock()
	boot := f.servers[tn.Resources["server"]].boot
	f.mu.Unlock()
	script, _ := BootScript(boot)
	if strings.Contains(script, base64.StdEncoding.EncodeToString(sec.RootKey)) || strings.Contains(script, "root.key") {
		t.Fatal("the boot script contains the root key")
	}

	// The first enrollment string points devices at the reserved address
	// and pins the CA we read.
	enr, err := protocol.ParseEnrollment(creds.Enrollment)
	if err != nil {
		t.Fatal(err)
	}
	if enr.CAFingerprint != tn.CAFingerprint || enr.Token == "" {
		t.Fatalf("enrollment %+v", enr)
	}
	more, err := m.Enrollment(ctx, "acme", 1)
	if err != nil || more == creds.Enrollment {
		t.Fatalf("new enrollment: %v", err)
	}

	// Upgrade.
	if _, err := m.Upgrade(ctx, "acme", "v0.10.0"); err != nil {
		t.Fatal(err)
	}
	if tn = waitIdle(t, m, "acme"); tn.Status != StatusReady || tn.Ref != "v0.10.0" {
		t.Fatalf("after upgrade: %+v", tn)
	}
	// A failed upgrade (rolled back by the script) is reported.
	m.Upgrade(ctx, "acme", "broken")
	if tn = waitIdle(t, m, "acme"); tn.Status != StatusFailed || !strings.Contains(tn.Error, "previous version runs again") || tn.Ref != "v0.10.0" {
		t.Fatalf("after failed upgrade: %+v", tn)
	}
	// ...and can be retried.
	m.Upgrade(ctx, "acme", "v0.10.1")
	if tn = waitIdle(t, m, "acme"); tn.Status != StatusReady {
		t.Fatalf("retry: %+v", tn)
	}

	// Key rotation: a new signing key, certified by the same root.
	oldKeyID := f.servers[tn.Resources["server"]].keys.Signer.Cert.KeyID
	if _, err := m.RotateKey(ctx, "acme", 30*24*time.Hour); err != nil {
		t.Fatal(err)
	}
	k := f.servers[tn.Resources["server"]].keys
	rootPub := ed25519.NewKeyFromSeed(sec.RootKey).Public().(ed25519.PublicKey)
	if k.Signer.Cert.KeyID == oldKeyID || k.Signer.Cert.Verify(rootPub, "acme", time.Now()) != nil {
		t.Fatalf("rotated key: %+v", k.Signer.Cert)
	}
	// The server still works with it.
	if _, err := m.Enrollment(ctx, "acme", 1); err != nil {
		t.Fatalf("after rotation: %v", err)
	}

	// Suspend and resume.
	if tn, err = m.Suspend(ctx, "acme"); err != nil || tn.Status != StatusSuspended {
		t.Fatalf("suspend: %v %+v", err, tn)
	}
	if _, err := m.Enrollment(ctx, "acme", 1); err == nil {
		t.Fatal("enrollment on a suspended tenant")
	}
	if tn, err = m.Resume(ctx, "acme"); err != nil || tn.Status != StatusReady {
		t.Fatalf("resume: %v %+v", err, tn)
	}

	// Delete needs the slug repeated; then snapshot, destroy, release.
	if _, err := m.Delete(ctx, "acme", "acm"); err == nil {
		t.Fatal("delete without confirmation")
	}
	if _, err := m.Delete(ctx, "acme", "acme"); err != nil {
		t.Fatal(err)
	}
	tn = waitIdle(t, m, "acme")
	if tn.Status != StatusDeleted || tn.SnapshotID == "" || tn.Resources != nil {
		t.Fatalf("deleted: %+v", tn)
	}
	if len(f.servers) != 0 || len(f.ips) != 0 {
		t.Fatalf("left behind: %d servers, %d ips", len(f.servers), len(f.ips))
	}
	want := []string{"check", "reserve-ip", "create-server", "upgrade v0.10.0", "upgrade broken", "upgrade v0.10.1", "install-keys", "power-off", "power-on", "power-off", "snapshot", "destroy", "release-ip"}
	if strings.Join(f.calls, ",") != strings.Join(want, ",") {
		t.Fatalf("calls:\n got %v\nwant %v", f.calls, want)
	}

	// The state survives a restart of the control plane.
	st2, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := st2.Get("acme"); err != nil || got.Status != StatusDeleted {
		t.Fatalf("reloaded: %v %+v", err, got)
	}
	// A deleted tenant's slug stays taken (its snapshot is named after it).
	if _, err := m.Create(ctx, CreateRequest{Slug: "acme"}); err == nil {
		t.Fatal("slug reused")
	}
}

func TestCreateValidatesBeforeSpending(t *testing.T) {
	m, f, _ := newManager(t)
	ctx := context.Background()
	for _, slug := range []string{"", "A", "ab", "Acme", "1acme", "acme-", "default", "acme_corp", strings.Repeat("a", 33)} {
		if _, err := m.Create(ctx, CreateRequest{Slug: slug}); err == nil {
			t.Errorf("slug %q accepted", slug)
		}
	}
	f.checkErr = errors.New("unknown size s-99")
	if _, err := m.Create(ctx, CreateRequest{Slug: "acme", Size: "s-99"}); err == nil || !strings.Contains(err.Error(), "s-99") {
		t.Fatalf("check error: %v", err)
	}
	if len(m.Store.List()) != 0 {
		t.Fatal("a tenant was recorded")
	}
	for _, c := range f.calls {
		if c != "check" {
			t.Fatalf("provider call %s before validation passed", c)
		}
	}
}

func TestBootFailureIsReportedAndCleanedUp(t *testing.T) {
	m, f, _ := newManager(t)
	ctx := context.Background()
	f.bootFails = true
	m.Create(ctx, CreateRequest{Slug: "broken"})
	tn := waitIdle(t, m, "broken")
	if tn.Status != StatusFailed || !strings.Contains(tn.Error, "Unable to locate package") {
		t.Fatalf("status %s: %q", tn.Status, tn.Error)
	}
	// The server is kept for debugging until deleted; no snapshot then.
	if tn.Resources["server"] == "" {
		t.Fatal("failed server was not kept")
	}
	if _, err := m.Upgrade(ctx, "broken", "main"); err == nil {
		t.Fatal("upgrade of a never-provisioned tenant")
	}
	m.Delete(ctx, "broken", "broken")
	tn = waitIdle(t, m, "broken")
	if tn.Status != StatusDeleted || tn.SnapshotID != "" || len(f.ips) != 0 || len(f.servers) != 0 {
		t.Fatalf("cleanup: %+v (ips %d servers %d)", tn, len(f.ips), len(f.servers))
	}
}

func TestBusyTenantRejectsSecondOperation(t *testing.T) {
	m, _, _ := newManager(t)
	ctx := context.Background()
	m.Create(ctx, CreateRequest{Slug: "acme"})
	if _, err := m.Delete(ctx, "acme", "acme"); err == nil {
		t.Fatal("delete while provisioning")
	}
	waitIdle(t, m, "acme")
}

func TestRecoverMarksInterruptedOperations(t *testing.T) {
	m, _, _ := newManager(t)
	now := time.Now()
	m.Store.Insert(&Tenant{Slug: "acme", Status: StatusUpgrading, Step: "upgrading to v1", CreatedAt: now})
	m.Recover()
	tn, _ := m.Store.Get("acme")
	if tn.Status != StatusFailed || !strings.Contains(tn.Error, "upgrading to v1") {
		t.Fatalf("%+v", tn)
	}
}

func TestSealerBindsTenant(t *testing.T) {
	s, _ := NewSealer(testMasterKey)
	sealed, err := s.Seal("acme", &Secrets{AdminToken: "x"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Open("globex", sealed); err == nil {
		t.Fatal("secrets opened under another tenant")
	}
	other, _ := NewSealer(base64.StdEncoding.EncodeToString(make([]byte, 32)))
	if _, err := other.Open("acme", sealed); err == nil {
		t.Fatal("secrets opened with another master key")
	}
	if _, err := NewSealer("c2hvcnQ="); err == nil {
		t.Fatal("short master key accepted")
	}
	got, err := s.Open("acme", sealed)
	if err != nil || got.AdminToken != "x" {
		t.Fatalf("%v %+v", err, got)
	}
	_ = signing.KeyID
}

// sealLegacy seals the way control planes before 0.15.0 did.
func sealLegacy(t *testing.T, slug string, sec *Secrets) []byte {
	t.Helper()
	key, _ := base64.StdEncoding.DecodeString(testMasterKey)
	aead, _ := chacha20poly1305.NewX(key)
	plain, _ := json.Marshal(sec)
	nonce := make([]byte, aead.NonceSize())
	rand.Read(nonce)
	return aead.Seal(nonce, nonce, plain, []byte("tenant:"+slug))
}

// New secrets are AES-256-GCM; old XChaCha20-Poly1305 ones still open and
// are re-sealed when the control plane starts.
func TestSealerAES256AndLegacy(t *testing.T) {
	s, _ := NewSealer(testMasterKey)
	sealed, _ := s.Seal("acme", &Secrets{AdminToken: "x"})
	if !bytes.HasPrefix(sealed, sealedV2) || s.Legacy("acme", sealed) {
		t.Fatal("new secrets are not AES-256-GCM")
	}
	old := sealLegacy(t, "acme", &Secrets{AdminToken: "old"})
	got, err := s.Open("acme", old)
	if err != nil || got.AdminToken != "old" || !s.Legacy("acme", old) {
		t.Fatalf("legacy secrets: %v %+v", err, got)
	}
	if _, err := s.Open("globex", old); err == nil {
		t.Fatal("legacy secrets opened under another tenant")
	}

	m, _, _ := newManager(t)
	if _, err := m.Create(context.Background(), CreateRequest{Slug: "acme", Name: "Acme"}); err != nil {
		t.Fatal(err)
	}
	waitIdle(t, m, "acme")
	m.Store.Update("acme", func(tn *Tenant) error { tn.Sealed = sealLegacy(t, "acme", &Secrets{AdminToken: "kept"}); return nil })
	m.Recover()
	tn, _ := m.Store.Get("acme")
	if !bytes.HasPrefix(tn.Sealed, sealedV2) {
		t.Fatal("legacy secrets not re-sealed")
	}
	if sec, err := m.Sealer.Open("acme", tn.Sealed); err != nil || sec.AdminToken != "kept" {
		t.Fatalf("re-sealed secrets: %v %+v", err, sec)
	}
}
