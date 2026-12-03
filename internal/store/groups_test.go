package store

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/mr-mish/linux-mdm/internal/declaration"
	"github.com/mr-mish/linux-mdm/internal/groups"
)

func testGroups(t *testing.T, s Store) {
	ctx := context.Background()
	tenant := fmt.Sprintf("g-%d", time.Now().UnixNano())
	if err := s.EnsureTenant(ctx, tenant, "G"); err != nil {
		t.Fatal(err)
	}
	var devs []string
	for i := 0; i < 3; i++ {
		tok := HashToken(fmt.Sprintf("%s-%d", tenant, i))
		s.CreateEnrollmentToken(ctx, tenant, tok, "", time.Now().Add(time.Hour))
		d := &Device{ID: fmt.Sprintf("%s-d%d", tenant, i), CertSerial: "1"}
		if err := s.EnrollDevice(ctx, tok, d); err != nil {
			t.Fatal(err)
		}
		devs = append(devs, d.ID)
	}

	// Static group: unknown devices are dropped.
	g := &Group{Name: "lab", Description: "Lab machines", Members: []string{devs[0], devs[1], "nope"}}
	if err := s.PutGroup(ctx, tenant, g); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(g.Members, []string{devs[0], devs[1]}) || g.UpdatedAt.IsZero() {
		t.Fatalf("static group: %+v", g)
	}
	// Smart group: members come from SetGroupMembers, not PutGroup.
	sg := &Group{Name: "arm", Smart: true, Criteria: []groups.Criterion{{Field: "os.arch", Operator: groups.Is, Value: "arm64"}}, Members: []string{devs[0]}}
	if err := s.PutGroup(ctx, tenant, sg); err != nil {
		t.Fatal(err)
	}
	if len(sg.Members) != 0 || len(sg.Criteria) != 1 {
		t.Fatalf("smart group: %+v", sg)
	}
	if err := s.SetGroupMembers(ctx, tenant, "arm", []string{devs[1], devs[2]}); err != nil {
		t.Fatal(err)
	}
	if err := s.SetGroupMembers(ctx, tenant, "missing", nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("members of missing group: %v", err)
	}
	gs, _ := s.ListGroups(ctx, tenant)
	if len(gs) != 2 || gs[0].Name != "arm" || len(gs[0].Members) != 2 || gs[0].Criteria[0].Value != "arm64" {
		t.Fatalf("list groups: %+v", gs)
	}

	// Scope: the lab group, except the arm group.
	p := &Profile{Name: "lab-only", Enforcement: EnforceReport, Declarations: []declaration.Declaration{cfg("com.g.fw", `{"domain":"security.firewall","settings":{}}`)}}
	if err := s.PutProfile(ctx, tenant, p); err != nil {
		t.Fatal(err)
	}
	if err := s.SetAssignments(ctx, tenant, "lab-only", Scope{Targets: []string{GroupTarget("lab")}, Exclusions: []string{GroupTarget("arm")}}); err != nil {
		t.Fatal(err)
	}
	want := map[string]int{devs[0]: 1, devs[1]: 0, devs[2]: 0}
	for id, n := range want {
		if got, _ := s.DeviceDeclarations(ctx, tenant, id); len(got) != n {
			t.Fatalf("%s: %d declarations, want %d", id, len(got), n)
		}
	}
	pr, _ := s.GetProfile(ctx, tenant, "lab-only")
	if !slices.Equal(pr.Targets, []string{"group:lab"}) || !slices.Equal(pr.Exclusions, []string{"group:arm"}) {
		t.Fatalf("scope: %+v / %+v", pr.Targets, pr.Exclusions)
	}
	// Excluding one device directly.
	s.SetAssignments(ctx, tenant, "lab-only", Scope{Targets: []string{AssignAll}, Exclusions: []string{devs[2]}})
	if got, _ := s.DeviceDeclarations(ctx, tenant, devs[1]); len(got) != 1 {
		t.Fatal("all-minus-one should include d1")
	}
	if got, _ := s.DeviceDeclarations(ctx, tenant, devs[2]); len(got) != 0 {
		t.Fatal("excluded device got declarations")
	}

	if err := s.DeleteGroup(ctx, tenant, "lab"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetGroup(ctx, tenant, "lab"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleted group: %v", err)
	}

	// Extension attributes.
	a := &Attribute{Name: "department", DataType: AttrString, InputType: InputPopup, Choices: []string{"eng", "sales"}, Enabled: true}
	if err := s.PutAttribute(ctx, tenant, a); err != nil {
		t.Fatal(err)
	}
	s.PutAttribute(ctx, tenant, &Attribute{Name: "ram_gb", DataType: AttrInteger, InputType: InputScript, Script: "#!/bin/sh\necho 8", Enabled: true})
	as, _ := s.ListAttributes(ctx, tenant)
	if len(as) != 2 || as[0].Name != "department" || len(as[0].Choices) != 2 || as[1].Script == "" {
		t.Fatalf("attributes: %+v", as)
	}
	got, err := s.GetAttribute(ctx, tenant, "ram_gb")
	if err != nil || got.DataType != AttrInteger || got.Key() != "ea.ram_gb" {
		t.Fatalf("get attribute: %+v %v", got, err)
	}
	if err := s.DeleteAttribute(ctx, tenant, "ram_gb"); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteAttribute(ctx, tenant, "ram_gb"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second delete: %v", err)
	}
}
