package e2e

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"sort"
	"testing"
	"time"

	"github.com/mr-mish/linux-mdm/internal/groups"
	"github.com/mr-mish/linux-mdm/internal/server"
	"github.com/mr-mish/linux-mdm/internal/store"
)

func (e *env) group(t *testing.T, name string) server.GroupView {
	t.Helper()
	var g server.GroupView
	if code := e.admin(t, "GET", "/v1/admin/groups/"+name, nil, &g); code != http.StatusOK {
		t.Fatalf("get group %s: %d", name, code)
	}
	return g
}

// waitMembers polls until a group has exactly the given members.
func (e *env) waitMembers(t *testing.T, name string, want ...string) {
	t.Helper()
	sort.Strings(want)
	deadline := time.Now().Add(10 * time.Second)
	var got []string
	for time.Now().Before(deadline) {
		got = e.group(t, name).Members
		if slices.Equal(got, want) {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("group %s: members %v, want %v", name, got, want)
}

// waitBundle polls until a device's bundle has n test.value declarations.
func waitBundle(t *testing.T, d *device, n int) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	count := -1
	for time.Now().Before(deadline) {
		count = 0
		if b := d.engine.Current(); b != nil {
			for _, it := range b.Items {
				if it.Type == "configuration" {
					count++
				}
			}
		}
		if count == n {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("device %s has %d configurations, want %d", d.id, count, n)
}

// waitValue waits for the device to apply value: the bundle arrives
// before the engine has applied it.
func waitValue(t *testing.T, d *device, want string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		v, _ := d.plugin.get()
		if v == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s value %q, want %q", d.id, v, want)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestGroupsScopeAndAttributes(t *testing.T) {
	e := newEnv(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	lab1 := startDevice(t, ctx, e, e, "lab-1")
	lab2 := startDevice(t, ctx, e, e, "lab-2")
	office := startDevice(t, ctx, e, e, "office-1")

	// Smart group from inventory, static group by hostname.
	var g server.GroupView
	code := e.admin(t, "PUT", "/v1/admin/groups/lab", server.GroupRequest{Smart: true, Criteria: []groups.Criterion{
		{Field: "device.hostname", Operator: groups.Like, Value: "lab-"},
	}}, &g)
	if code != http.StatusOK || len(g.Members) != 2 {
		t.Fatalf("smart group: %d %+v", code, g)
	}
	if code := e.admin(t, "PUT", "/v1/admin/groups/pinned", server.GroupRequest{Members: []string{"lab-2"}}, &g); code != http.StatusOK || !slices.Equal(g.Members, []string{lab2.id}) {
		t.Fatalf("static group: %d %+v", code, g)
	}
	if code := e.admin(t, "PUT", "/v1/admin/groups/bad", server.GroupRequest{Smart: true, Criteria: []groups.Criterion{{Field: "os.id", Operator: "equals", Value: "x"}}}, nil); code != http.StatusBadRequest {
		t.Fatalf("bad criteria accepted: %d", code)
	}

	// Lab devices except the pinned one.
	e.putProfile(t, "lab-value", "remediate", "lab")
	if code := e.admin(t, "PUT", "/v1/admin/profiles/lab-value/assignments", server.AssignRequest{
		Targets: []string{"group:lab"}, Exclusions: []string{"group:pinned"},
	}, nil); code != http.StatusOK {
		t.Fatalf("assign to group: %d", code)
	}
	if code := e.admin(t, "PUT", "/v1/admin/profiles/lab-value/assignments", server.AssignRequest{Targets: []string{"group:nope"}}, nil); code != http.StatusBadRequest {
		t.Fatalf("unknown group accepted: %d", code)
	}
	waitBundle(t, lab1, 1)
	waitBundle(t, lab2, 0)
	waitBundle(t, office, 0)
	waitValue(t, lab1, "lab")
	var st server.DeviceStatusView
	e.admin(t, "GET", "/v1/admin/devices/"+lab2.id+"/status", nil, &st)
	if !slices.Equal(st.Groups, []string{"lab", "pinned"}) {
		t.Fatalf("lab-2 groups: %v", st.Groups)
	}

	// A group in use can't be deleted.
	if code := e.admin(t, "DELETE", "/v1/admin/groups/pinned", nil, nil); code != http.StatusConflict {
		t.Fatalf("delete group in use: %d", code)
	}

	// Pop-up attribute set by an admin drives a smart group.
	if code := e.admin(t, "PUT", "/v1/admin/attributes/team", server.AttributeRequest{InputType: store.InputPopup, Choices: []string{"qa", "dev"}}, nil); code != http.StatusOK {
		t.Fatalf("put attribute: %d", code)
	}
	if code := e.admin(t, "PUT", "/v1/admin/groups/qa", server.GroupRequest{Smart: true, Criteria: []groups.Criterion{
		{Field: "ea.team", Operator: groups.Is, Value: "qa"},
	}}, nil); code != http.StatusOK {
		t.Fatalf("qa group: %d", code)
	}
	if code := e.admin(t, "PUT", "/v1/admin/devices/"+office.id+"/attributes/team", server.AttributeValueRequest{Value: "sales"}, nil); code != http.StatusBadRequest {
		t.Fatalf("value outside the choices accepted: %d", code)
	}
	e.admin(t, "PUT", "/v1/admin/devices/"+office.id+"/attributes/team", server.AttributeValueRequest{Value: "qa"}, nil)
	e.waitMembers(t, "qa", office.id)
	if code := e.admin(t, "DELETE", "/v1/admin/attributes/team", nil, nil); code != http.StatusConflict {
		t.Fatalf("delete attribute in use: %d", code)
	}

	// Script attribute: every device runs it and reports the value.
	script := "#!/bin/sh\necho \"<result>blue</result>\"\n"
	if code := e.admin(t, "PUT", "/v1/admin/attributes/flavor", server.AttributeRequest{InputType: store.InputScript, Script: script}, nil); code != http.StatusOK {
		t.Fatalf("script attribute: %d", code)
	}
	e.admin(t, "PUT", "/v1/admin/groups/blue", server.GroupRequest{Smart: true, Criteria: []groups.Criterion{
		{Field: "ea.flavor", Operator: groups.Is, Value: "blue"},
	}}, nil)
	e.waitMembers(t, "blue", lab1.id, lab2.id, office.id)
	// The inventory profile stays out of the admin's view.
	var ps []json.RawMessage
	e.admin(t, "GET", "/v1/admin/profiles", nil, &ps)
	if len(ps) != 1 {
		t.Fatalf("profiles visible: %d", len(ps))
	}

	// Two profiles that meet only through smart groups: the device keeps
	// one and reports the other as a conflict.
	body := server.ProfileRequest{Declarations: []server.ConfigDeclaration{{Identifier: "com.linuxmdm.test.other", Domain: "test.value", Settings: json.RawMessage(`{"value":"other"}`)}}}
	e.admin(t, "PUT", "/v1/admin/profiles/b-other", body, nil)
	if code := e.admin(t, "PUT", "/v1/admin/profiles/b-other/assignments", server.AssignRequest{Targets: []string{"group:qa"}}, nil); code != http.StatusOK {
		t.Fatalf("non-overlapping assignment: %d", code)
	}
	waitBundle(t, office, 1)
	if code := e.admin(t, "PUT", "/v1/admin/profiles/b-other/assignments", server.AssignRequest{Targets: []string{"group:lab"}}, nil); code != http.StatusConflict {
		t.Fatalf("overlapping assignment accepted: %d", code)
	}
	e.admin(t, "PUT", "/v1/admin/devices/"+lab1.id+"/attributes/team", server.AttributeValueRequest{Value: "qa"}, nil)
	e.waitMembers(t, "qa", lab1.id, office.id)
	waitBundle(t, lab1, 1)
	deadline := time.Now().Add(10 * time.Second)
	for {
		e.admin(t, "GET", "/v1/admin/devices/"+lab1.id+"/status", nil, &st)
		states := map[string]string{}
		for _, d := range st.Declarations {
			states[d.Profile] = d.State
		}
		if states["b-other"] == "applied" && states["lab-value"] == "conflict" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("conflict not reported: %+v", st.Declarations)
		}
		time.Sleep(50 * time.Millisecond)
	}
	waitValue(t, lab1, "other") // the winning profile's

	// Inventory fields include device fields and attributes.
	var fields []server.InventoryField
	e.admin(t, "GET", "/v1/admin/inventory/fields", nil, &fields)
	types := map[string]string{}
	for _, f := range fields {
		types[f.Key] = f.Type
	}
	if types["device.last_check_in"] != "date" || types["ea.team"] != "string" || types["ea.flavor"] != "string" || types["test.value"] != "string" {
		t.Fatalf("fields: %v", types)
	}
}
