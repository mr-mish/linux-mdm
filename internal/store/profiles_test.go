package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/mr-mish/linux-mdm/internal/declaration"
)

func cfg(id, settings string) declaration.Declaration {
	return declaration.Declaration{Identifier: id, Type: declaration.TypeConfiguration, Payload: json.RawMessage(settings)}
}

func testProfiles(t *testing.T, s Store) {
	ctx := context.Background()
	tenant := fmt.Sprintf("p-%d", time.Now().UnixNano())
	if err := s.EnsureTenant(ctx, tenant, "P"); err != nil {
		t.Fatal(err)
	}
	tok := HashToken(tenant)
	s.CreateEnrollmentToken(ctx, tenant, tok, "", time.Now().Add(time.Hour))
	dev := &Device{ID: tenant + "-d1", CertSerial: "1"}
	if err := s.EnrollDevice(ctx, tok, dev); err != nil {
		t.Fatal(err)
	}

	p := &Profile{Name: "baseline", Enforcement: EnforceRemediate, Declarations: []declaration.Declaration{
		cfg("com.x.fw", `{"domain":"security.firewall","settings":{"enabled":true}}`),
		cfg("com.x.ssh", `{"domain":"security.ssh","settings":{"password_authentication":false}}`),
	}}
	if err := s.PutProfile(ctx, tenant, p); err != nil {
		t.Fatal(err)
	}
	if p.Declarations[0].Version != 1 || p.Declarations[0].ServerToken == "" {
		t.Fatalf("first put: %+v", p.Declarations[0])
	}

	// Same content (different whitespace/key order) keeps the version; changed content bumps it.
	p2 := &Profile{Name: "baseline", Enforcement: EnforceRemediate, Declarations: []declaration.Declaration{
		cfg("com.x.fw", `{ "settings": {"enabled": true}, "domain": "security.firewall" }`),
		cfg("com.x.ssh", `{"domain":"security.ssh","settings":{"password_authentication":true}}`),
	}}
	if err := s.PutProfile(ctx, tenant, p2); err != nil {
		t.Fatal(err)
	}
	vers := map[string]uint64{}
	for _, d := range p2.Declarations {
		vers[d.Identifier] = d.Version
	}
	if vers["com.x.fw"] != 1 || vers["com.x.ssh"] != 2 {
		t.Fatalf("versions after update: %v", vers)
	}

	// Removing and re-adding never reuses a version.
	s.PutProfile(ctx, tenant, &Profile{Name: "baseline", Enforcement: EnforceRemediate, Declarations: []declaration.Declaration{cfg("com.x.fw", `{"domain":"security.firewall","settings":{"enabled":true}}`)}})
	p3 := &Profile{Name: "baseline", Enforcement: EnforceRemediate, Declarations: []declaration.Declaration{
		cfg("com.x.fw", `{"domain":"security.firewall","settings":{"enabled":true}}`),
		cfg("com.x.ssh", `{"domain":"security.ssh","settings":{"password_authentication":true}}`),
	}}
	s.PutProfile(ctx, tenant, p3)
	for _, d := range p3.Declarations {
		if d.Identifier == "com.x.ssh" && d.Version != 3 {
			t.Fatalf("re-added declaration got version %d, want 3", d.Version)
		}
	}

	// An identifier can't belong to two profiles.
	err := s.PutProfile(ctx, tenant, &Profile{Name: "other", Enforcement: EnforceReport, Declarations: []declaration.Declaration{cfg("com.x.fw", `{"domain":"security.firewall","settings":{}}`)}})
	if !errors.Is(err, ErrIdentifierOwned) {
		t.Fatalf("owned identifier: %v", err)
	}

	// Assignment.
	if got, _ := s.DeviceDeclarations(ctx, tenant, dev.ID); len(got) != 0 {
		t.Fatalf("unassigned device has declarations: %v", got)
	}
	if err := s.SetAssignments(ctx, tenant, "baseline", Scope{Targets: []string{AssignAll}}); err != nil {
		t.Fatal(err)
	}
	got, err := s.DeviceDeclarations(ctx, tenant, dev.ID)
	if err != nil || len(got) != 2 || got[0].Enforcement != EnforceRemediate || got[0].Profile != "baseline" {
		t.Fatalf("assigned declarations: %+v %v", got, err)
	}
	if err := s.SetAssignments(ctx, tenant, "baseline", Scope{Targets: []string{"someone-else"}}); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.DeviceDeclarations(ctx, tenant, dev.ID); len(got) != 0 {
		t.Fatal("device still assigned after reassignment")
	}
	if err := s.SetAssignments(ctx, tenant, "missing", Scope{Targets: []string{AssignAll}}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("assign missing profile: %v", err)
	}
	pr, err := s.GetProfile(ctx, tenant, "baseline")
	if err != nil || len(pr.Targets) != 1 || pr.Targets[0] != "someone-else" || len(pr.Declarations) != 2 {
		t.Fatalf("get profile: %+v %v", pr, err)
	}

	// Status and inventory.
	if err := s.PutDeclarationStatus(ctx, dev.ID, []DeclarationStatus{{Identifier: "com.x.fw", Version: 1, State: "applied"}}); err != nil {
		t.Fatal(err)
	}
	s.PutDeclarationStatus(ctx, dev.ID, []DeclarationStatus{{Identifier: "com.x.fw", Version: 1, State: "drifted", Reason: "ufw inactive"}})
	st, _ := s.ListDeclarationStatus(ctx, dev.ID)
	if len(st) != 1 || st[0].State != "drifted" || st[0].Reason != "ufw inactive" {
		t.Fatalf("status: %+v", st)
	}
	if err := s.PutStatusItems(ctx, dev.ID, []StatusItem{{Key: "os.id", Value: json.RawMessage(`"debian"`)}, {Key: "firewall.active", Value: json.RawMessage(`true`)}}); err != nil {
		t.Fatal(err)
	}
	items, _ := s.ListStatusItems(ctx, dev.ID)
	if len(items) != 2 || items[0].Key != "firewall.active" {
		t.Fatalf("items: %+v", items)
	}
	if err := s.PutStatusItems(ctx, "no-such-device", []StatusItem{{Key: "a", Value: json.RawMessage(`1`)}}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("status items for missing device: %v", err)
	}

	if err := s.DeleteProfile(ctx, tenant, "baseline"); err != nil {
		t.Fatal(err)
	}
	if ps, _ := s.ListProfiles(ctx, tenant); len(ps) != 0 {
		t.Fatalf("profiles after delete: %v", ps)
	}
}
