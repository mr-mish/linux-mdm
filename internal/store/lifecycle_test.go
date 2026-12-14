package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"
)

func testLifecycle(t *testing.T, s Store) {
	ctx := context.Background()
	tenant := fmt.Sprintf("lc-%d", time.Now().UnixNano())
	if err := s.EnsureTenant(ctx, tenant, "Test"); err != nil {
		t.Fatal(err)
	}
	enroll := func(id, machine, serial string) *Device {
		t.Helper()
		tok := HashToken(tenant + id)
		if err := s.CreateEnrollmentToken(ctx, tenant, tok, "", time.Now().Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		d := &Device{ID: tenant + id, Hostname: id, MachineID: machine, Serial: serial, CertSerial: "1"}
		if err := s.EnrollDevice(ctx, tok, d); err != nil {
			t.Fatal(err)
		}
		return d
	}
	d := enroll("a", "m1", "SN1")
	if d.Ownership != OwnershipCompany {
		t.Fatalf("default ownership: %q", d.Ownership)
	}
	now := time.Now().UTC().Truncate(time.Second)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(s.SetDeviceDetails(ctx, d.ID, OwnershipShared, "TAG"))
	must(s.SetLostMode(ctx, d.ID, &now, "return me", "555"))
	must(s.SetDeviceReview(ctx, d.ID, "owner left"))
	must(s.SetDevicePrestage(ctx, d.ID, "pre_1"))
	got, _ := s.GetDevice(ctx, d.ID)
	if got.Ownership != OwnershipShared || got.AssetTag != "TAG" || got.LostAt == nil || !got.LostAt.Equal(now) || got.LostMessage != "return me" ||
		got.ReviewReason != "owner left" || got.PrestageID != "pre_1" || got.Serial != "SN1" {
		t.Fatalf("device: %+v", got)
	}
	if st := got.State(time.Now(), time.Hour); st != DeviceLost {
		t.Fatalf("state: %s", st)
	}
	must(s.SetLostMode(ctx, d.ID, nil, "ignored", "x"))
	got, _ = s.GetDevice(ctx, d.ID)
	if got.LostAt != nil || got.LostMessage != "" || got.State(time.Now(), time.Hour) != DeviceEnrolled {
		t.Fatalf("after clearing lost mode: %+v", got)
	}
	// Serial is kept when the agent reports none.
	got.Serial = ""
	must(s.UpdateDeviceInfo(ctx, got))
	if g2, _ := s.GetDevice(ctx, d.ID); g2.Serial != "SN1" {
		t.Fatalf("serial lost: %q", g2.Serial)
	}
	if !errors.Is(s.DeleteDevice(ctx, "nope"), ErrNotFound) {
		t.Fatal("delete unknown device")
	}
	b := enroll("b", "m1", "")
	must(s.SetReplacedBy(ctx, d.ID, b.ID))
	must(s.CreateCommand(ctx, &Command{ID: tenant + "-c", TenantID: tenant, DeviceID: d.ID, Action: ActionLostMode}))
	must(s.DeleteDevice(ctx, d.ID))
	if _, err := s.GetDevice(ctx, d.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleted device: %v", err)
	}

	// Timelines.
	for _, e := range []AuditEntry{
		{TenantID: tenant, Actor: "x", Action: "device.enrolled", Target: b.ID},
		{TenantID: tenant, Actor: "x", Action: "device.user_assigned", Target: b.ID, Detail: json.RawMessage(`{"user_id":"u1"}`)},
		{TenantID: tenant, Actor: "x", Action: "device.user_assigned", Target: "other", Detail: json.RawMessage(`{"user_id":"u2","previous_user_id":"u1"}`)},
		{TenantID: tenant, Actor: "x", Action: "user.suspended", Target: "u1"},
	} {
		must(s.AppendAudit(ctx, e))
	}
	if ev, _ := s.ListAuditFor(ctx, tenant, AuditFilter{Targets: []string{b.ID}}); len(ev) != 2 || ev[0].Action != "device.user_assigned" {
		t.Fatalf("device timeline: %+v", ev)
	}
	if ev, _ := s.ListAuditFor(ctx, tenant, AuditFilter{Targets: []string{"u1"}, UserID: "u1"}); len(ev) != 3 {
		t.Fatalf("user timeline: %+v", ev)
	}

	// Pre-stage records.
	p := &Prestage{ID: "pre_1", TenantID: tenant, Serial: "SN9", Groups: []string{"lab"}, Ownership: OwnershipCompany}
	must(s.CreatePrestage(ctx, p))
	if p.CreatedAt.IsZero() || !errors.Is(s.CreatePrestage(ctx, &Prestage{ID: "pre_1", TenantID: tenant, Ownership: OwnershipCompany}), ErrConflict) {
		t.Fatalf("create prestage: %+v", p)
	}
	p.Hostname, p.Groups = "host", []string{"lab", "fin"}
	must(s.UpdatePrestage(ctx, p))
	must(s.ClaimPrestage(ctx, tenant, "pre_1", b.ID, now))
	if err := s.ClaimPrestage(ctx, tenant, "pre_1", "other", now); !errors.Is(err, ErrConflict) {
		t.Fatalf("second claim: %v", err)
	}
	if err := s.ClaimPrestage(ctx, tenant, "nope", "other", now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("claim unknown: %v", err)
	}
	list, _ := s.ListPrestages(ctx, tenant)
	if len(list) != 1 || list[0].ClaimedBy != b.ID || len(list[0].Groups) != 2 || list[0].Hostname != "host" || !list[0].Matches("", "", "HOST") {
		t.Fatalf("prestages: %+v", list)
	}
	must(s.DeletePrestage(ctx, tenant, "pre_1"))
	if _, err := s.GetPrestage(ctx, tenant, "pre_1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleted prestage: %v", err)
	}

	// User states and invites.
	u := &User{ID: "u1", UserName: "ann", Active: false, Source: SourceLocal}
	must(s.CreateUser(ctx, tenant, u))
	if u.State != UserSuspended {
		t.Fatalf("inactive user state: %q", u.State)
	}
	u.SetState(UserDeprovisioned, now)
	u.IdPDeleted = true
	must(s.UpdateUser(ctx, tenant, u))
	if g, _ := s.GetUser(ctx, tenant, "u1"); g.State != UserDeprovisioned || g.DeprovisionedAt == nil || !g.IdPDeleted || g.Active {
		t.Fatalf("deprovisioned: %+v", g)
	}
	u.Active = true // a writer that only sets Active reactivates
	must(s.UpdateUser(ctx, tenant, u))
	if g, _ := s.GetUser(ctx, tenant, "u1"); g.State != UserActive || g.DeprovisionedAt != nil || g.IdPDeleted {
		t.Fatalf("reactivated: %+v", g)
	}
	must(s.CreateInvite(ctx, &Invite{TokenHash: HashToken("i1"), TenantID: tenant, UserID: "u1", ExpiresAt: time.Now().Add(time.Hour)}))
	must(s.CreateInvite(ctx, &Invite{TokenHash: HashToken("i2"), TenantID: tenant, UserID: "u1", ExpiresAt: time.Now().Add(time.Hour)}))
	if _, err := s.UseInvite(ctx, HashToken("i1"), time.Now()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("replaced invite: %v", err)
	}
	if _, err := s.UseInvite(ctx, HashToken("i2"), time.Now().Add(2*time.Hour)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expired invite: %v", err)
	}
	must(s.CreateInvite(ctx, &Invite{TokenHash: HashToken("i3"), TenantID: tenant, UserID: "u1", ExpiresAt: time.Now().Add(time.Hour)}))
	if inv, err := s.UseInvite(ctx, HashToken("i3"), time.Now()); err != nil || inv.UserID != "u1" {
		t.Fatalf("use invite: %+v %v", inv, err)
	}
	if _, err := s.UseInvite(ctx, HashToken("i3"), time.Now()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("invite reuse: %v", err)
	}
}
