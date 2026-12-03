package store

import (
	"context"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/mr-mish/linux-mdm/internal/protocol"
)

// testStore runs the same behaviour checks against every backend.
func testStore(t *testing.T, s Store) {
	ctx := context.Background()
	tenant := fmt.Sprintf("t-%d", time.Now().UnixNano())
	if err := s.EnsureTenant(ctx, tenant, "Test"); err != nil {
		t.Fatal(err)
	}
	if err := s.EnsureTenant(ctx, tenant, "Test"); err != nil {
		t.Fatalf("EnsureTenant not idempotent: %v", err)
	}

	tok := HashToken(tenant + "-token")
	if err := s.CreateEnrollmentToken(ctx, tenant, tok, "laptop", time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	d := &Device{ID: tenant + "-dev1", Hostname: "pi-1", OSID: "debian", Arch: "arm64", CertSerial: "01"}
	if err := s.EnrollDevice(ctx, tok, d); err != nil {
		t.Fatal(err)
	}
	if d.TenantID != tenant || d.EnrolledAt.IsZero() {
		t.Fatalf("enrolled device not filled in: %+v", d)
	}
	// Token is single-use.
	if err := s.EnrollDevice(ctx, tok, &Device{ID: tenant + "-dev2", CertSerial: "02"}); !errors.Is(err, ErrTokenInvalid) {
		t.Fatalf("token reuse: got %v", err)
	}
	// Expired token.
	exp := HashToken(tenant + "-expired")
	if err := s.CreateEnrollmentToken(ctx, tenant, exp, "", time.Now().Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := s.EnrollDevice(ctx, exp, &Device{ID: tenant + "-dev3", CertSerial: "03"}); !errors.Is(err, ErrTokenInvalid) {
		t.Fatalf("expired token: got %v", err)
	}
	if err := s.EnrollDevice(ctx, HashToken("nope"), &Device{ID: tenant + "-dev4", CertSerial: "04"}); !errors.Is(err, ErrTokenInvalid) {
		t.Fatalf("unknown token: got %v", err)
	}

	d.OSVersion = "12"
	d.Kernel = "6.6.31-v8"
	if err := s.UpdateDeviceInfo(ctx, d); err != nil {
		t.Fatal(err)
	}
	seen := time.Now().UTC().Truncate(time.Millisecond)
	if err := s.TouchDevice(ctx, d.ID, seen); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetDevice(ctx, d.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.OSVersion != "12" || got.Kernel != "6.6.31-v8" || got.LastSeenAt == nil || !got.LastSeenAt.Equal(seen) {
		t.Fatalf("device not updated: %+v", got)
	}
	list, err := s.ListDevices(ctx, tenant)
	if err != nil || len(list) != 1 {
		t.Fatalf("list: %v %v", list, err)
	}
	if err := s.RevokeDevice(ctx, d.ID, time.Now()); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.GetDevice(ctx, d.ID); got.RevokedAt == nil {
		t.Fatal("device not revoked")
	}
	if _, err := s.GetDevice(ctx, "missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing device: %v", err)
	}

	for i := 0; i < 3; i++ {
		if err := s.AppendAudit(ctx, AuditEntry{TenantID: tenant, Actor: "admin", Action: fmt.Sprintf("a%d", i)}); err != nil {
			t.Fatal(err)
		}
	}
	audit, err := s.ListAudit(ctx, tenant, 2)
	if err != nil || len(audit) != 2 || audit[0].Action != "a2" {
		t.Fatalf("audit: %+v %v", audit, err)
	}
}

func TestMemory(t *testing.T) {
	testStore(t, NewMemory())
	testProfiles(t, NewMemory())
	testGroups(t, NewMemory())
	testPolicies(t, NewMemory())
	testCommands(t, NewMemory())
	testSelfService(t, NewMemory())
}

func TestPostgres(t *testing.T) {
	url := os.Getenv("MDM_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("MDM_TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	p, err := OpenPostgres(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	// Migrations are idempotent.
	p2, err := OpenPostgres(ctx, url)
	if err != nil {
		t.Fatalf("second open: %v", err)
	}
	p2.Close()
	testStore(t, p)
	testProfiles(t, p)
	testGroups(t, p)
	testPolicies(t, p)
	testCommands(t, p)
	testSelfService(t, p)

	// The install ID is set once and then kept.
	p.Pool.Exec(ctx, `DELETE FROM server_meta`)
	if id, err := p.InstallID(ctx); err != nil || id != "" {
		t.Fatalf("install id on a new store: %q %v", id, err)
	}
	p.SetInstallID(ctx, "first")
	p.SetInstallID(ctx, "second")
	if id, err := p.InstallID(ctx); err != nil || id != "first" {
		t.Fatalf("install id: %q %v", id, err)
	}

	// The audit log is append-only.
	if _, err := p.Pool.Exec(ctx, `DELETE FROM audit_log`); err == nil {
		t.Fatal("audit log delete succeeded")
	}
}

func testSelfService(t *testing.T, s Store) {
	ctx := context.Background()
	tenant := fmt.Sprintf("ss-%d", time.Now().UnixNano())
	s.EnsureTenant(ctx, tenant, "SS")
	if err := s.SetSelfServiceProfile(ctx, tenant, "missing", &protocol.SelfService{}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("offer a missing profile: %v", err)
	}
	if err := s.PutProfile(ctx, tenant, &Profile{Name: "dark", Enforcement: EnforceRemediate}); err != nil {
		t.Fatal(err)
	}
	if err := s.SetSelfServiceProfile(ctx, tenant, "dark", &protocol.SelfService{Name: "Dark theme"}); err != nil {
		t.Fatal(err)
	}
	if m, err := s.SelfServiceProfiles(ctx, tenant); err != nil || m["dark"].Name != "Dark theme" || len(m) != 1 {
		t.Fatalf("offers: %+v %v", m, err)
	}
	tok := HashToken(tenant + "-ss")
	s.CreateEnrollmentToken(ctx, tenant, tok, "", time.Now().Add(time.Hour))
	d := &Device{ID: tenant + "-dev", CertSerial: "ss"}
	if err := s.EnrollDevice(ctx, tok, d); err != nil {
		t.Fatal(err)
	}
	s.SetSelfServiceInstall(ctx, tenant, d.ID, "dark", "ann", true)
	s.SetSelfServiceInstall(ctx, tenant, d.ID, "dark", "bob", true) // first install wins
	if m, err := s.SelfServiceInstalls(ctx, tenant, d.ID); err != nil || m["dark"].User != "ann" || m["dark"].InstalledAt.IsZero() {
		t.Fatalf("installs: %+v %v", m, err)
	}
	s.SetSelfServiceInstall(ctx, tenant, d.ID, "dark", "", false)
	if m, _ := s.SelfServiceInstalls(ctx, tenant, d.ID); len(m) != 0 {
		t.Fatalf("not removed: %+v", m)
	}
	// Deleting the profile stops offering it.
	if err := s.DeleteProfile(ctx, tenant, "dark"); err != nil {
		t.Fatal(err)
	}
	if m, _ := s.SelfServiceProfiles(ctx, tenant); len(m) != 0 {
		t.Fatalf("offer outlived its profile: %+v", m)
	}
}
