package store

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"
)

func testUsers(t *testing.T, s Store) {
	ctx := context.Background()
	tenant := fmt.Sprintf("u-%d", time.Now().UnixNano())
	other := tenant + "-other"
	for _, id := range []string{tenant, other} {
		if err := s.EnsureTenant(ctx, id, id); err != nil {
			t.Fatal(err)
		}
	}

	ann := &User{ID: "u1", UserName: "ann@example.com", GivenName: "Ann", Email: "ann@example.com", Active: true, Role: RoleAdmin, Source: SourceLocal, PasswordHash: "h1"}
	if err := s.CreateUser(ctx, tenant, ann); err != nil {
		t.Fatal(err)
	}
	if ann.CreatedAt.IsZero() {
		t.Fatalf("created user not filled in: %+v", ann)
	}
	// User names are unique without case, per tenant.
	if err := s.CreateUser(ctx, tenant, &User{ID: "u2", UserName: "ANN@example.com", Source: SourceLocal}); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate user name: %v", err)
	}
	if err := s.CreateUser(ctx, other, &User{ID: "u1", UserName: "ann@example.com", Source: SourceLocal}); err != nil {
		t.Fatalf("same name in another tenant: %v", err)
	}
	bob := &User{ID: "u2", UserName: "bob", Active: true, Source: SourceSCIM, ExternalID: "00ub0b"}
	if err := s.CreateUser(ctx, tenant, bob); err != nil {
		t.Fatal(err)
	}
	if got, err := s.GetUserByName(ctx, tenant, "Ann@Example.com"); err != nil || got.ID != "u1" || got.PasswordHash != "h1" {
		t.Fatalf("by name: %+v %v", got, err)
	}

	// Update keeps the password; renaming onto another user conflicts.
	ann.Department = "IT"
	ann.PasswordHash = ""
	if err := s.UpdateUser(ctx, tenant, ann); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.GetUser(ctx, tenant, "u1"); got.Department != "IT" || got.PasswordHash != "h1" {
		t.Fatalf("after update: %+v", got)
	}
	bob.UserName = "ann@example.com"
	if err := s.UpdateUser(ctx, tenant, bob); !errors.Is(err, ErrConflict) {
		t.Fatalf("rename onto taken name: %v", err)
	}
	bob.UserName = "bob"
	if err := s.UpdateUser(ctx, tenant, &User{ID: "nope", UserName: "x"}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("update missing: %v", err)
	}
	if err := s.SetUserPassword(ctx, tenant, "u2", "h2"); err != nil {
		t.Fatal(err)
	}
	if us, _ := s.ListUsers(ctx, tenant); len(us) != 2 || us[0].UserName != "ann@example.com" {
		t.Fatalf("list: %+v", us)
	}

	// Groups: unknown members are dropped.
	g := &UserGroup{ID: "g1", DisplayName: "MDM Admins", Role: RoleAdmin, Source: SourceSCIM, Members: []string{"u1", "nope"}}
	if err := s.CreateUserGroup(ctx, tenant, g); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(g.Members, []string{"u1"}) {
		t.Fatalf("group members: %+v", g.Members)
	}
	if err := s.CreateUserGroup(ctx, tenant, &UserGroup{ID: "g2", DisplayName: "mdm admins", Source: SourceLocal}); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate group name: %v", err)
	}
	if err := s.ChangeUserGroupMembers(ctx, tenant, "g1", []string{"u2"}, []string{"u1"}); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.GetUserGroup(ctx, tenant, "g1"); !slices.Equal(got.Members, []string{"u2"}) {
		t.Fatalf("after change: %+v", got.Members)
	}
	// Update without members keeps them.
	g.DisplayName, g.Members = "Mac Admins", nil
	if err := s.UpdateUserGroup(ctx, tenant, g); err != nil {
		t.Fatal(err)
	}
	if g.DisplayName != "Mac Admins" || !slices.Equal(g.Members, []string{"u2"}) {
		t.Fatalf("after update: %+v", g)
	}
	if gs, _ := s.ListUserGroups(ctx, tenant); len(gs) != 1 || !slices.Equal(gs[0].Members, []string{"u2"}) {
		t.Fatalf("list groups: %+v", gs)
	}

	// Sessions expire.
	now := time.Now()
	sess := &Session{TokenHash: HashToken(tenant + "s"), TenantID: tenant, UserID: "u2", ExpiresAt: now.Add(time.Hour)}
	if err := s.CreateSession(ctx, sess); err != nil {
		t.Fatal(err)
	}
	if got, err := s.GetSession(ctx, sess.TokenHash, now); err != nil || got.UserID != "u2" {
		t.Fatalf("session: %+v %v", got, err)
	}
	if _, err := s.GetSession(ctx, sess.TokenHash, now.Add(2*time.Hour)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expired session: %v", err)
	}

	// API tokens record their last use.
	tok := &APIToken{ID: "t1", TenantID: tenant, Kind: TokenSCIM, Label: "Okta", TokenHash: HashToken(tenant + "t")}
	if err := s.CreateAPIToken(ctx, tok); err != nil {
		t.Fatal(err)
	}
	if got, err := s.LookupAPIToken(ctx, tok.TokenHash, now); err != nil || got.TenantID != tenant || got.LastUsedAt == nil {
		t.Fatalf("lookup token: %+v %v", got, err)
	}
	if ts, _ := s.ListAPITokens(ctx, tenant); len(ts) != 1 || ts[0].LastUsedAt == nil || ts[0].Label != "Okta" {
		t.Fatalf("list tokens: %+v", ts)
	}

	// Device assignment.
	tk := HashToken(tenant + "-dev")
	s.CreateEnrollmentToken(ctx, tenant, tk, "", time.Now().Add(time.Hour))
	d := &Device{ID: tenant + "-d1", CertSerial: "1"}
	if err := s.EnrollDevice(ctx, tk, d); err != nil {
		t.Fatal(err)
	}
	if err := s.SetDeviceUser(ctx, tenant, d.ID, "nope"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("assign unknown user: %v", err)
	}
	if err := s.SetDeviceUser(ctx, tenant, d.ID, "u2"); err != nil {
		t.Fatal(err)
	}
	if m, _ := s.DeviceUsers(ctx, tenant); m[d.ID] != "u2" {
		t.Fatalf("device users: %v", m)
	}

	// Deleting a user removes memberships, sessions and assignments.
	if err := s.DeleteUser(ctx, tenant, "u2"); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.GetUserGroup(ctx, tenant, "g1"); len(got.Members) != 0 {
		t.Fatalf("members after user delete: %v", got.Members)
	}
	if _, err := s.GetSession(ctx, sess.TokenHash, now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("session after user delete: %v", err)
	}
	if m, _ := s.DeviceUsers(ctx, tenant); len(m) != 0 {
		t.Fatalf("device users after delete: %v", m)
	}
	if err := s.DeleteUserGroup(ctx, tenant, "g1"); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteAPIToken(ctx, tenant, "t1"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.LookupAPIToken(ctx, tok.TokenHash, now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleted token: %v", err)
	}
}
