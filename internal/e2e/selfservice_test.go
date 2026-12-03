package e2e

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/mr-mish/linux-mdm/internal/protocol"
	"github.com/mr-mish/linux-mdm/internal/server"
	"github.com/mr-mish/linux-mdm/internal/store"
)

// hasDecl reports whether a device's bundle has a declaration.
func hasDecl(d *device, id string) bool {
	b := d.engine.Current()
	if b == nil {
		return false
	}
	for _, it := range b.Items {
		if it.Identifier == id {
			return true
		}
	}
	return false
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func TestSelfService(t *testing.T) {
	e := newEnv(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	lab := startDevice(t, ctx, e, e, "lab-1")
	other := startDevice(t, ctx, e, e, "lab-2")

	// A Self Service profile reaches no device until its user installs it.
	ss := &protocol.SelfService{Name: "Dark theme", Description: "Turns on the dark theme.", Category: "Look and feel"}
	body := server.ProfileRequest{Enforcement: store.EnforceRemediate, SelfService: ss, Declarations: []server.ConfigDeclaration{{
		Identifier: "com.linuxmdm.dark.value", Domain: "test.value", Settings: json.RawMessage(`{"value":"dark"}`),
	}}}
	if code := e.admin(t, "PUT", "/v1/admin/profiles/dark", body, nil); code != http.StatusOK {
		t.Fatalf("put profile: %d", code)
	}
	e.assign(t, "dark", store.AssignAll)
	var pv server.ProfileView
	if e.admin(t, "GET", "/v1/admin/profiles/dark", nil, &pv); pv.SelfService == nil || pv.SelfService.Name != "Dark theme" {
		t.Fatalf("profile view: %+v", pv)
	}
	waitFor(t, "the offer", func() bool {
		b := lab.engine.Current()
		return b != nil && len(b.SelfService) == 1 && b.SelfService[0].Profile == "dark" && !b.SelfService[0].Installed
	})
	if hasDecl(lab, "com.linuxmdm.dark.value") {
		t.Fatal("self service profile delivered before install")
	}
	var st server.DeviceStatusView
	e.admin(t, "GET", "/v1/admin/devices/"+lab.id+"/status", nil, &st)
	if len(st.Declarations) != 0 || len(st.SelfService) != 1 {
		t.Fatalf("device view before install: %+v %+v", st.Declarations, st.SelfService)
	}

	if err := lab.engine.RequestProfile("nope", true, "ann"); err == nil {
		t.Fatal("unknown profile accepted")
	}
	if err := lab.engine.RequestProfile("dark", true, "ann"); err != nil {
		t.Fatal(err)
	}
	if _, profs := lab.engine.SelfServiceItems(); len(profs) != 1 || profs[0].Pending != "install" {
		t.Fatalf("pending install: %+v", profs)
	}
	waitFor(t, "the install", func() bool { return hasDecl(lab, "com.linuxmdm.dark.value") })
	if _, profs := lab.engine.SelfServiceItems(); profs[0].Pending != "" || !profs[0].Installed {
		t.Fatalf("after install: %+v", profs)
	}
	time.Sleep(300 * time.Millisecond)
	if hasDecl(other, "com.linuxmdm.dark.value") {
		t.Fatal("install on one device reached another")
	}
	// Removing it takes it off again.
	lab.engine.RequestProfile("dark", false, "ann")
	waitFor(t, "the removal", func() bool { return !hasDecl(lab, "com.linuxmdm.dark.value") })

	// Taking the profile out of Self Service makes it a normal profile.
	body.SelfService = nil
	e.admin(t, "PUT", "/v1/admin/profiles/dark", body, nil)
	waitFor(t, "the normal profile", func() bool { return hasDecl(other, "com.linuxmdm.dark.value") })

	// A Self Service policy needs no trigger and runs on request, as often
	// as the user likes.
	pol := server.PolicyRequest{Targets: []string{store.AssignAll}, SelfService: &protocol.SelfService{Name: "Fix printing", Button: "Fix"},
		PolicySpec: store.PolicySpec{Files: &protocol.PolicyFiles{Command: "echo fixed"}}}
	if code := e.admin(t, "PUT", "/v1/admin/policies/fix-printing", pol, nil); code != http.StatusOK {
		t.Fatalf("put self service policy: %d", code)
	}
	waitPolicy(t, lab, "fix-printing", func(p protocol.PolicyDeclaration) bool { return p.SelfService != nil })
	for i := 0; i < 2; i++ {
		run, err := lab.engine.RunSelfService(ctx, "fix-printing", "ann")
		if err != nil || run.Status != protocol.RunSucceeded || run.Trigger != protocol.TriggerSelfService || run.User != "ann" {
			t.Fatalf("self service run %d: %+v %v", i, run, err)
		}
	}
	e.waitRuns(t, lab.id, "fix-printing", 2)
	if _, err := lab.engine.RunSelfService(ctx, "nightly", "ann"); err == nil {
		t.Fatal("ran a policy that isn't in Self Service")
	}
}
