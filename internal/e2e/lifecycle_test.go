package e2e

import (
	"context"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/mr-mish/linux-mdm/internal/agent"
	"github.com/mr-mish/linux-mdm/internal/protocol"
	"github.com/mr-mish/linux-mdm/internal/server"
	"github.com/mr-mish/linux-mdm/internal/store"
)

// enrollOnly enrolls a device without running its agent.
func (e *env) enrollOnly(t *testing.T, di protocol.DeviceInfo) string {
	t.Helper()
	enr, err := agent.Enroll(context.Background(), e.token(t), t.TempDir(), di)
	if err != nil {
		t.Fatal(err)
	}
	return enr.DeviceID
}

func (e *env) device(t *testing.T, id string) server.DeviceView {
	t.Helper()
	var v server.DeviceView
	if code := e.admin(t, "GET", "/v1/admin/devices/"+id, nil, &v); code != http.StatusOK {
		t.Fatalf("get device %s: %d", id, code)
	}
	return v
}

func (e *env) mkUser(t *testing.T, req server.UserRequest) server.UserView {
	t.Helper()
	var u server.UserView
	if code := e.admin(t, "POST", "/v1/admin/users", req, &u); code != http.StatusCreated {
		t.Fatalf("create user %s: %d", req.UserName, code)
	}
	return u
}

func actions(tl server.TimelineView) []string {
	var out []string
	for _, ev := range tl.Events {
		out = append(out, ev.Action)
	}
	return out
}

func TestPrestageClaimedOnEnroll(t *testing.T) {
	e := newEnv(t)
	ann := e.mkUser(t, server.UserRequest{UserName: "ann", Email: "ann@example.com"})
	if code := e.admin(t, "PUT", "/v1/admin/groups/finance", server.GroupRequest{Members: []string{}}, nil); code != http.StatusOK {
		t.Fatalf("group: %d", code)
	}
	var pre server.PrestageView
	code := e.admin(t, "POST", "/v1/admin/prestage", server.PrestageRequest{
		Serial: "SN-123", User: "ann@example.com", Ownership: "shared", AssetTag: "A-1", Groups: []string{"finance"},
	}, &pre)
	if code != http.StatusCreated || pre.State != store.DevicePrestaged || pre.Owner == nil || pre.Owner.ID != ann.ID {
		t.Fatalf("create prestage: %d %+v", code, pre)
	}
	// The same device can't be pre-staged twice.
	if code := e.admin(t, "POST", "/v1/admin/prestage", server.PrestageRequest{Serial: "sn-123"}, nil); code != http.StatusBadRequest {
		t.Fatalf("duplicate prestage: %d", code)
	}
	// A device that does not match stays unassigned.
	other := e.enrollOnly(t, protocol.DeviceInfo{Hostname: "other", Serial: "SN-999"})
	if v := e.device(t, other); v.User != nil || v.PrestageID != "" || v.Ownership != store.OwnershipCompany {
		t.Fatalf("unmatched device: %+v", v)
	}

	id := e.enrollOnly(t, protocol.DeviceInfo{Hostname: "fin-laptop", Serial: "SN-123", MachineID: "m-fin"})
	v := e.device(t, id)
	if v.User == nil || v.User.ID != ann.ID || v.Ownership != "shared" || v.AssetTag != "A-1" || v.PrestageID != pre.ID || v.Serial != "SN-123" {
		t.Fatalf("claimed device: %+v", v)
	}
	if g := e.group(t, "finance"); !slices.Contains(g.Members, id) {
		t.Fatalf("finance members: %v", g.Members)
	}
	e.admin(t, "GET", "/v1/admin/prestage/"+pre.ID, nil, &pre)
	if pre.State != store.DeviceEnrolled || pre.ClaimedBy != id {
		t.Fatalf("prestage after claim: %+v", pre)
	}
	// A claimed record can't be edited.
	if code := e.admin(t, "PUT", "/v1/admin/prestage/"+pre.ID, server.PrestageRequest{Serial: "x"}, nil); code != http.StatusConflict {
		t.Fatalf("edit claimed: %d", code)
	}
	var tl server.TimelineView
	e.admin(t, "GET", "/v1/admin/devices/"+id+"/timeline", nil, &tl)
	if got := actions(tl); !slices.Contains(got, "device.prestage_claimed") || !slices.Contains(got, "device.enrolled") {
		t.Fatalf("timeline: %v", got)
	}

	// CSV import: a dry run changes nothing and reports each row.
	csv := "serial,hostname,user,ownership,groups\nSN-200,,ann,company,finance\n,pi-7,nobody,,\nSN-123,,,,\n"
	var res server.ImportResult
	e.admin(t, "POST", "/v1/admin/prestage/import", server.ImportRequest{CSV: csv, DryRun: true}, &res)
	if res.Done != 2 || res.Failed != 1 || res.Rows[1].OK || res.Rows[1].Line != 3 {
		t.Fatalf("dry run: %+v", res)
	}
	var list []server.PrestageView
	e.admin(t, "GET", "/v1/admin/prestage", nil, &list)
	if len(list) != 1 {
		t.Fatalf("dry run created records: %d", len(list))
	}
	e.admin(t, "POST", "/v1/admin/prestage/import", server.ImportRequest{CSV: csv}, &res)
	e.admin(t, "GET", "/v1/admin/prestage", nil, &list)
	if res.Done != 2 || len(list) != 3 {
		t.Fatalf("import: %+v, %d records", res, len(list))
	}
}

func TestReenrollAdoptsOldRecordAndDelete(t *testing.T) {
	e := newEnv(t)
	bob := e.mkUser(t, server.UserRequest{UserName: "bob"})
	e.admin(t, "PUT", "/v1/admin/groups/lab", server.GroupRequest{Members: []string{}}, nil)
	first := e.enrollOnly(t, protocol.DeviceInfo{Hostname: "lab-1", MachineID: "machine-A"})
	e.admin(t, "PUT", "/v1/admin/groups/lab", server.GroupRequest{Members: []string{first}}, nil)
	if code := e.admin(t, "PUT", "/v1/admin/devices/"+first+"/user", server.DeviceUserRequest{UserID: bob.ID}, nil); code != http.StatusNoContent {
		t.Fatalf("assign: %d", code)
	}
	own := "personal"
	tag := "T-9"
	if code := e.admin(t, "PUT", "/v1/admin/devices/"+first+"/details", server.DeviceDetailsRequest{Ownership: &own, AssetTag: &tag}, nil); code != http.StatusOK {
		t.Fatalf("details: %d", code)
	}
	// A managed device can't be deleted.
	if code := e.admin(t, "DELETE", "/v1/admin/devices/"+first, nil, nil); code != http.StatusConflict {
		t.Fatalf("delete managed: %d", code)
	}

	// The machine is reinstalled and enrolls again.
	second := e.enrollOnly(t, protocol.DeviceInfo{Hostname: "lab-1", MachineID: "machine-A"})
	old, cur := e.device(t, first), e.device(t, second)
	if old.State != store.DeviceReplaced || old.ReplacedBy != second || old.RevokedAt == nil {
		t.Fatalf("old record: %+v", old)
	}
	if cur.State != store.DeviceEnrolled || cur.User == nil || cur.User.ID != bob.ID || cur.Ownership != "personal" || cur.AssetTag != "T-9" {
		t.Fatalf("new record: %+v", cur)
	}
	if g := e.group(t, "lab"); !slices.Contains(g.Members, second) {
		t.Fatalf("lab members: %v", g.Members)
	}
	var tl server.TimelineView
	e.admin(t, "GET", "/v1/admin/devices/"+second+"/timeline", nil, &tl)
	got := actions(tl)
	if len(tl.Records) != 2 || !slices.Contains(got, "device.reenrolled") || !slices.Contains(got, "device.user_assigned") || !slices.Contains(got, "device.details_changed") {
		t.Fatalf("timeline %v: %v", tl.Records, got)
	}
	// Actions on the old record are refused; it can be deleted now.
	if code := e.admin(t, "POST", "/v1/admin/devices/"+first+"/actions", server.ActionRequest{Action: "lock"}, nil); code != http.StatusConflict {
		t.Fatalf("lock replaced: %d", code)
	}
	if code := e.admin(t, "DELETE", "/v1/admin/devices/"+first, nil, nil); code != http.StatusNoContent {
		t.Fatalf("delete replaced: %d", code)
	}
	if code := e.admin(t, "GET", "/v1/admin/devices/"+first, nil, nil); code != http.StatusNotFound {
		t.Fatalf("deleted device still there: %d", code)
	}
	var audit []store.AuditEntry
	e.admin(t, "GET", "/v1/admin/audit", nil, &audit)
	if audit[0].Action != "device.deleted" || audit[0].Target != first {
		t.Fatalf("audit: %+v", audit[0])
	}

	// With reenroll_keep_user off, the next record starts unassigned.
	var l server.LifecycleSettings
	if code := e.admin(t, "PUT", "/v1/admin/settings/lifecycle", map[string]any{"reenroll_keep_user": false}, &l); code != http.StatusOK || l.ReenrollKeepUser || l.InactiveDays != 14 {
		t.Fatalf("settings: %d %+v", code, l)
	}
	third := e.enrollOnly(t, protocol.DeviceInfo{Hostname: "lab-1", MachineID: "machine-A"})
	if v := e.device(t, third); v.User != nil || v.Ownership != "personal" {
		t.Fatalf("third record: %+v", v)
	}
}

func TestLostModeAndInactive(t *testing.T) {
	e := newEnv(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	d := startDevice(t, ctx, e, e, "laptop-lost")
	e.waitOnline(t, d.id, true)

	var c store.Command
	if code := e.admin(t, "POST", "/v1/admin/devices/"+d.id+"/actions", server.ActionRequest{Action: store.ActionLostMode, Phone: "+1 555 0100"}, &c); code != http.StatusAccepted {
		t.Fatalf("lost mode: %d", code)
	}
	v := e.device(t, d.id)
	if v.State != store.DeviceLost || v.LostMessage == "" || v.LostPhone != "+1 555 0100" {
		t.Fatalf("lost device: %+v", v)
	}
	// This test agent predates Lost mode, so it reports the action as unknown.
	if c := e.waitCommand(t, d.id, c.ID); c.Action != store.ActionLostMode {
		t.Fatalf("command: %+v", c)
	}
	if code := e.admin(t, "POST", "/v1/admin/devices/"+d.id+"/actions", server.ActionRequest{Action: store.ActionClearLostMode}, &c); code != http.StatusAccepted {
		t.Fatalf("clear lost mode: %d", code)
	}
	if v := e.device(t, d.id); v.State != store.DeviceEnrolled || v.LostAt != nil {
		t.Fatalf("after clear: %+v", v)
	}
	if code := e.admin(t, "POST", "/v1/admin/devices/"+d.id+"/actions", server.ActionRequest{Action: store.ActionClearLostMode}, nil); code != http.StatusConflict {
		t.Fatalf("clear twice: %d", code)
	}

	// A device that never checked in for longer than inactive_days is inactive.
	stale := e.enrollOnly(t, protocol.DeviceInfo{Hostname: "old-pi"})
	if err := e.st.TouchDevice(context.Background(), stale, time.Now().Add(-20*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if v := e.device(t, stale); v.State != store.DeviceInactive {
		t.Fatalf("stale device: %s", v.State)
	}
	e.admin(t, "PUT", "/v1/admin/settings/lifecycle", map[string]any{"inactive_days": 30}, nil)
	if v := e.device(t, stale); v.State != store.DeviceEnrolled {
		t.Fatalf("stale device with 30 days: %s", v.State)
	}
}

func TestUserLifecycleAndOffboarding(t *testing.T) {
	e := newEnv(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// Invite: the user sets their own password and is signed in.
	var carl server.UserView
	if code := e.admin(t, "POST", "/v1/admin/users", server.UserRequest{UserName: "carl", Role: store.RoleViewer, Invite: true}, &carl); code != http.StatusCreated {
		t.Fatalf("create: %d", code)
	}
	if carl.State != store.UserInvited || carl.Invite == nil || carl.Invite.Token == "" {
		t.Fatalf("invited user: %+v", carl)
	}
	var lr server.LoginResponse
	if code := e.call(t, "", "POST", "/v1/auth/invite", "", server.AcceptInviteRequest{Token: carl.Invite.Token, Password: "short"}, nil); code != http.StatusBadRequest {
		t.Fatalf("weak password: %d", code)
	}
	if code := e.call(t, "", "POST", "/v1/auth/invite", "", server.AcceptInviteRequest{Token: carl.Invite.Token, Password: "carl-password-1"}, &lr); code != http.StatusOK || lr.Token == "" {
		t.Fatalf("accept: %d %+v", code, lr)
	}
	if code := e.call(t, "", "POST", "/v1/auth/invite", "", server.AcceptInviteRequest{Token: carl.Invite.Token, Password: "carl-password-2"}, nil); code != http.StatusForbidden {
		t.Fatalf("invite reused: %d", code)
	}
	e.admin(t, "GET", "/v1/admin/users/"+carl.ID, nil, &carl)
	if carl.State != store.UserActive || !carl.HasPassword {
		t.Fatalf("after accept: %+v", carl)
	}

	// Suspend ends sessions and blocks sign-in; activate undoes it.
	if code := e.admin(t, "POST", "/v1/admin/users/"+carl.ID+"/suspend", nil, &carl); code != http.StatusOK || carl.State != store.UserSuspended || carl.Active {
		t.Fatalf("suspend: %d %+v", code, carl)
	}
	if code := e.call(t, lr.Token, "GET", "/v1/admin/me", "", nil, nil); code != http.StatusUnauthorized {
		t.Fatalf("session after suspend: %d", code)
	}
	if _, code := e.login(t, "carl", "carl-password-1"); code != http.StatusForbidden {
		t.Fatalf("login while suspended: %d", code)
	}
	if code := e.admin(t, "POST", "/v1/admin/users/"+carl.ID+"/activate", nil, &carl); code != http.StatusOK || carl.State != store.UserActive {
		t.Fatalf("activate: %d %+v", code, carl)
	}
	if _, code := e.login(t, "carl", "carl-password-1"); code != http.StatusOK {
		t.Fatalf("login after activate: %d", code)
	}

	// Deprovisioning flags the user's devices (default rule) ...
	dana := e.mkUser(t, server.UserRequest{UserName: "dana"})
	dev := startDevice(t, ctx, e, e, "dana-laptop")
	e.waitOnline(t, dev.id, true)
	e.admin(t, "PUT", "/v1/admin/devices/"+dev.id+"/user", server.DeviceUserRequest{UserID: dana.ID}, nil)
	if code := e.admin(t, "POST", "/v1/admin/users/"+dana.ID+"/deprovision", nil, &dana); code != http.StatusOK || dana.State != store.UserDeprovisioned || dana.DeprovisionedAt == nil {
		t.Fatalf("deprovision: %d %+v", code, dana)
	}
	v := e.device(t, dev.id)
	if v.ReviewReason == "" || v.User == nil || v.User.State != store.UserDeprovisioned {
		t.Fatalf("device after offboarding: %+v", v)
	}
	// ... can't be given new devices, and can't be deleted while they own one.
	other := e.enrollOnly(t, protocol.DeviceInfo{Hostname: "spare"})
	if code := e.admin(t, "PUT", "/v1/admin/devices/"+other+"/user", server.DeviceUserRequest{UserID: dana.ID}, nil); code != http.StatusConflict {
		t.Fatalf("assign to deprovisioned: %d", code)
	}
	if code := e.admin(t, "DELETE", "/v1/admin/users/"+dana.ID, nil, nil); code != http.StatusConflict {
		t.Fatalf("delete with devices: %d", code)
	}
	// Reassigning the device clears the review flag.
	e.admin(t, "PUT", "/v1/admin/devices/"+dev.id+"/user", server.DeviceUserRequest{UserID: carl.ID}, nil)
	if v := e.device(t, dev.id); v.ReviewReason != "" || v.User.ID != carl.ID {
		t.Fatalf("after reassign: %+v", v)
	}
	var tl server.TimelineView
	e.admin(t, "GET", "/v1/admin/users/"+dana.ID+"/timeline", nil, &tl)
	got := actions(tl)
	if !slices.Contains(got, "user.deprovisioned") || !slices.Contains(got, "device.offboarding.flag") || slices.Index(got, "device.user_assigned") < 0 {
		t.Fatalf("user timeline: %v", got)
	}
	if code := e.admin(t, "DELETE", "/v1/admin/users/"+dana.ID, nil, nil); code != http.StatusNoContent {
		t.Fatalf("delete: %d", code)
	}

	// With the lost_mode rule, deprovisioning puts the devices in Lost mode.
	e.admin(t, "PUT", "/v1/admin/settings/lifecycle", map[string]any{"offboarding": "lost_mode"}, nil)
	if code := e.admin(t, "PUT", "/v1/admin/settings/lifecycle", map[string]any{"offboarding": "wipe"}, nil); code != http.StatusBadRequest {
		t.Fatalf("bad rule: %d", code)
	}
	ed := e.mkUser(t, server.UserRequest{UserName: "ed"})
	e.admin(t, "PUT", "/v1/admin/devices/"+other+"/user", server.DeviceUserRequest{UserID: ed.ID}, nil)
	e.admin(t, "POST", "/v1/admin/users/"+ed.ID+"/deprovision", nil, nil)
	if v := e.device(t, other); v.State != store.DeviceLost || v.ReviewReason == "" {
		t.Fatalf("device after lost_mode offboarding: %+v", v)
	}

	// Bulk assignment by CSV.
	fay := e.mkUser(t, server.UserRequest{UserName: "fay", Email: "fay@example.com"})
	var res server.ImportResult
	csv := "device,user,ownership,asset_tag\ndana-laptop,fay@example.com,personal,Z-1\nspare,ed,,\nnope,fay,,\n"
	e.admin(t, "POST", "/v1/admin/assignments/import", server.ImportRequest{CSV: csv}, &res)
	if res.Done != 1 || res.Failed != 2 {
		t.Fatalf("assignment import: %+v", res)
	}
	if v := e.device(t, dev.id); v.User == nil || v.User.ID != fay.ID || v.Ownership != "personal" || v.AssetTag != "Z-1" {
		t.Fatalf("after import: %+v", v)
	}
}
