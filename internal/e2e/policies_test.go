package e2e

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mr-mish/linux-mdm/internal/declaration"
	"github.com/mr-mish/linux-mdm/internal/protocol"
	"github.com/mr-mish/linux-mdm/internal/server"
	"github.com/mr-mish/linux-mdm/internal/store"
)

// waitPolicy polls until a device's bundle has the named policy and cond
// holds for it (nil cond: the policy is absent).
func waitPolicy(t *testing.T, d *device, name string, cond func(protocol.PolicyDeclaration) bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		var found *protocol.PolicyDeclaration
		if b := d.engine.Current(); b != nil {
			for _, it := range b.Items {
				var p protocol.PolicyDeclaration
				if it.Type == declaration.TypeManagement && json.Unmarshal(it.Payload, &p) == nil && p.Kind == protocol.KindPolicy && p.Name == name {
					found = &p
				}
			}
		}
		if (cond == nil && found == nil) || (cond != nil && found != nil && cond(*found)) {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("device %s: policy %s never reached the expected state", d.id, name)
}

func has(protocol.PolicyDeclaration) bool { return true }

// waitRuns polls until the server has n runs of a policy on a device.
func (e *env) waitRuns(t *testing.T, deviceID, policy string, n int) []store.PolicyRun {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	var mine []store.PolicyRun
	for time.Now().Before(deadline) {
		var runs []store.PolicyRun
		e.admin(t, "GET", "/v1/admin/devices/"+deviceID+"/policy-runs", nil, &runs)
		mine = mine[:0]
		for _, r := range runs {
			if r.Policy == policy {
				mine = append(mine, r)
			}
		}
		if len(mine) == n {
			return mine
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("device %s: %d runs of %s, want %d", deviceID, len(mine), policy, n)
	return nil
}

func TestPoliciesScriptsAndRunLogs(t *testing.T) {
	e := newEnv(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	lab := startDevice(t, ctx, e, e, "lab-1")
	kiosk := startDevice(t, ctx, e, e, "kiosk-1")

	// Script library.
	body := "#!/bin/sh\necho \"hello $4 from $2\"\n"
	if code := e.admin(t, "PUT", "/v1/admin/scripts/hello", server.ScriptRequest{Body: body, Parameters: []string{"Greeting"}}, nil); code != http.StatusOK {
		t.Fatalf("put script: %d", code)
	}
	if code := e.admin(t, "PUT", "/v1/admin/scripts/bad", server.ScriptRequest{Body: "  "}, nil); code != http.StatusBadRequest {
		t.Fatalf("empty script: %d", code)
	}
	e.admin(t, "PUT", "/v1/admin/groups/kiosks", server.GroupRequest{Members: []string{"kiosk-1"}}, nil)

	var pv0 server.PolicyView
	// Validation.
	for _, bad := range []server.PolicyRequest{
		{Triggers: []string{"custom"}, PolicySpec: store.PolicySpec{Scripts: []store.PolicyScriptRef{{Name: "hello"}}}},    // no event name
		{Triggers: []string{"sometimes"}, PolicySpec: store.PolicySpec{Scripts: []store.PolicyScriptRef{{Name: "hello"}}}}, // unknown trigger
		{Triggers: []string{"check_in"}}, // does nothing
		{Triggers: []string{"check_in"}, PolicySpec: store.PolicySpec{Scripts: []store.PolicyScriptRef{{Name: "nope"}}}},                               // unknown script
		{Triggers: []string{"check_in"}, PolicySpec: store.PolicySpec{Files: &protocol.PolicyFiles{DeleteFiles: []string{"/"}}}},                       // delete /
		{Triggers: []string{"check_in"}, Targets: []string{"group:nope"}, PolicySpec: store.PolicySpec{Files: &protocol.PolicyFiles{Command: "true"}}}, // unknown group
		{Triggers: []string{"check_in"}, Retry: &protocol.PolicyRetry{Attempts: 11}, PolicySpec: store.PolicySpec{Files: &protocol.PolicyFiles{Command: "true"}}},
		{Triggers: []string{"check_in"}, Frequency: "ongoing", Retry: &protocol.PolicyRetry{Attempts: 2}, PolicySpec: store.PolicySpec{Files: &protocol.PolicyFiles{Command: "true"}}},
		{Triggers: []string{"check_in"}, Limits: &protocol.PolicyLimits{Days: []string{"someday"}}, PolicySpec: store.PolicySpec{Files: &protocol.PolicyFiles{Command: "true"}}},
		{Triggers: []string{"check_in"}, Limits: &protocol.PolicyLimits{Start: "25:00"}, PolicySpec: store.PolicySpec{Files: &protocol.PolicyFiles{Command: "true"}}},
		{Triggers: []string{"check_in"}, Limits: &protocol.PolicyLimits{Networks: []string{"10.0.0.0/33"}}, PolicySpec: store.PolicySpec{Files: &protocol.PolicyFiles{Command: "true"}}},
		{Triggers: []string{"check_in"}, Limits: &protocol.PolicyLimits{ActiveFrom: time.Now(), ActiveUntil: time.Now().Add(-time.Hour)}, PolicySpec: store.PolicySpec{Files: &protocol.PolicyFiles{Command: "true"}}},
		{Triggers: []string{"check_in"}, PolicySpec: store.PolicySpec{Scripts: []store.PolicyScriptRef{{Name: "hello", Priority: "whenever"}}}},
		{Triggers: []string{"check_in"}, UserInteraction: &protocol.PolicyUserInteraction{DeferHours: 4}, PolicySpec: store.PolicySpec{Files: &protocol.PolicyFiles{Command: "true"}}},
		{Triggers: []string{"check_in"}, UserInteraction: &protocol.PolicyUserInteraction{Message: "x", DeferHours: 1000}, PolicySpec: store.PolicySpec{Files: &protocol.PolicyFiles{Command: "true"}}},
		{PolicySpec: store.PolicySpec{Files: &protocol.PolicyFiles{Command: "true"}}}, // no trigger and not in Self Service
	} {
		if code := e.admin(t, "PUT", "/v1/admin/policies/bad", bad, nil); code != http.StatusBadRequest {
			t.Fatalf("bad policy %+v accepted: %d", bad, code)
		}
	}

	// Retry and limits are cleaned up and reach the device.
	limited := server.PolicyRequest{
		Triggers: []string{protocol.TriggerCheckIn}, Targets: []string{"kiosk-1"},
		Retry:           &protocol.PolicyRetry{Attempts: 3},
		UserInteraction: &protocol.PolicyUserInteraction{Message: "  Restarting soon. ", DeferHours: 4},
		Limits:          &protocol.PolicyLimits{Days: []string{"Monday", "fri", "mon"}, Start: "9:00", Networks: []string{"10.1.2.3/16"}},
		PolicySpec:      store.PolicySpec{Scripts: []store.PolicyScriptRef{{Name: "hello", Priority: protocol.PriorityReboot}}},
	}
	if code := e.admin(t, "PUT", "/v1/admin/policies/limited", limited, &pv0); code != http.StatusOK {
		t.Fatalf("put limited policy: %d", code)
	}
	waitPolicy(t, kiosk, "limited", func(p protocol.PolicyDeclaration) bool {
		return p.Retry != nil && p.Retry.On == protocol.RetryCheckIn && p.Limits != nil && slices.Equal(p.Limits.Days, []string{"mon", "fri"}) &&
			p.Limits.Start == "09:00" && slices.Equal(p.Limits.Networks, []string{"10.1.0.0/16"}) && p.Scripts[0].Priority == protocol.PriorityReboot &&
			p.UserInteraction != nil && p.UserInteraction.Message == "Restarting soon." && p.UserInteraction.DeferHours == 4
	})
	e.admin(t, "DELETE", "/v1/admin/policies/limited", nil, nil)

	// A policy for everyone except the kiosks, run by a custom event,
	// once per computer.
	pol := server.PolicyRequest{
		Triggers: []string{protocol.TriggerCustom}, CustomEvent: "greet", Targets: []string{store.AssignAll}, Exclusions: []string{"group:kiosks"},
		PolicySpec: store.PolicySpec{Scripts: []store.PolicyScriptRef{{Name: "hello", Parameters: []string{"world"}}}},
	}
	var pv server.PolicyView
	if code := e.admin(t, "PUT", "/v1/admin/policies/greet", pol, &pv); code != http.StatusOK || pv.Frequency != protocol.FrequencyOncePerComputer || pv.Devices != 1 || !pv.Enabled {
		t.Fatalf("put policy: %d %+v", code, pv)
	}
	waitPolicy(t, lab, "greet", func(p protocol.PolicyDeclaration) bool { return len(p.Scripts) == 1 && p.Scripts[0].Body == body })
	waitPolicy(t, kiosk, "greet", nil)

	runs := lab.engine.FirePolicies(ctx, protocol.TriggerCustom, "greet", "")
	if len(runs) != 1 || runs[0].Status != protocol.RunSucceeded {
		t.Fatalf("runs: %+v", runs)
	}
	got := e.waitRuns(t, lab.id, "greet", 1)
	if !strings.Contains(got[0].Output, "hello world from") || got[0].Trigger != protocol.TriggerCustom || got[0].Version != pv.Version {
		t.Fatalf("stored run: %+v", got[0])
	}
	var st server.DeviceStatusView
	e.admin(t, "GET", "/v1/admin/devices/"+lab.id+"/status", nil, &st)
	if len(st.Policies) != 1 || st.Policies[0].Name != "greet" || st.Policies[0].LastRun == nil || st.Policies[0].LastRun.Status != protocol.RunSucceeded {
		t.Fatalf("device policies: %+v", st.Policies)
	}
	// Once per computer.
	if runs := lab.engine.FirePolicies(ctx, protocol.TriggerCustom, "greet", ""); len(runs) != 0 {
		t.Fatalf("ran twice: %+v", runs)
	}

	// In use: the script and the group can't be deleted.
	if code := e.admin(t, "DELETE", "/v1/admin/scripts/hello", nil, nil); code != http.StatusConflict {
		t.Fatalf("delete script in use: %d", code)
	}
	if code := e.admin(t, "DELETE", "/v1/admin/groups/kiosks", nil, nil); code != http.StatusConflict {
		t.Fatalf("delete group in use: %d", code)
	}

	// A script change reaches devices without a policy change.
	body2 := "#!/bin/sh\necho \"hi $4\"\n"
	e.admin(t, "PUT", "/v1/admin/scripts/hello", server.ScriptRequest{Body: body2, Parameters: []string{"Greeting"}}, nil)
	waitPolicy(t, lab, "greet", func(p protocol.PolicyDeclaration) bool { return len(p.Scripts) == 1 && p.Scripts[0].Body == body2 })

	// Flushing the device's history lets it run again.
	if code := e.admin(t, "POST", "/v1/admin/policies/greet/flush", server.FlushRequest{Device: "lab-1"}, nil); code != http.StatusNoContent {
		t.Fatalf("flush: %d", code)
	}
	e.waitRuns(t, lab.id, "greet", 0)
	waitPolicy(t, lab, "greet", func(p protocol.PolicyDeclaration) bool { return p.ResetAt > 0 })
	if runs := lab.engine.FirePolicies(ctx, protocol.TriggerCustom, "greet", ""); len(runs) != 1 || !strings.Contains(runs[0].Output, "hi world") {
		t.Fatalf("after flush: %+v", runs)
	}
	e.waitRuns(t, lab.id, "greet", 1)

	// Once per user, across computers: after ann's run on the lab
	// machine, the kiosk knows she is done.
	once := server.PolicyRequest{
		Triggers: []string{protocol.TriggerLogin}, Frequency: protocol.FrequencyOncePerUser, Targets: []string{store.AssignAll},
		PolicySpec: store.PolicySpec{Files: &protocol.PolicyFiles{Command: "echo first login"}},
	}
	if code := e.admin(t, "PUT", "/v1/admin/policies/first-login", once, nil); code != http.StatusOK {
		t.Fatalf("once per user: %d", code)
	}
	waitPolicy(t, lab, "first-login", has)
	waitPolicy(t, kiosk, "first-login", has)
	if runs := lab.engine.FirePolicies(ctx, protocol.TriggerLogin, "", "ann"); len(runs) != 1 {
		t.Fatalf("ann on lab: %+v", runs)
	}
	waitPolicy(t, kiosk, "first-login", func(p protocol.PolicyDeclaration) bool { return slices.Contains(p.DoneUsers, "ann") })
	if runs := kiosk.engine.FirePolicies(ctx, protocol.TriggerLogin, "", "ann"); len(runs) != 0 {
		t.Fatalf("ann ran again on the kiosk: %+v", runs)
	}
	if runs := kiosk.engine.FirePolicies(ctx, protocol.TriggerLogin, "", "bob"); len(runs) != 1 {
		t.Fatalf("bob on kiosk: %+v", runs)
	}

	// Enrollment: a newly enrolled device runs it by itself.
	welcome := server.PolicyRequest{
		Triggers: []string{protocol.TriggerEnrollment}, Targets: []string{store.AssignAll},
		PolicySpec: store.PolicySpec{Files: &protocol.PolicyFiles{Command: "echo welcome"}},
	}
	e.admin(t, "PUT", "/v1/admin/policies/welcome", welcome, nil)
	fresh := startDevice(t, ctx, e, e, "fresh-1")
	if r := e.waitRuns(t, fresh.id, "welcome", 1); r[0].Trigger != protocol.TriggerEnrollment || !strings.Contains(r[0].Output, "welcome") {
		t.Fatalf("enrollment run: %+v", r[0])
	}

	// Disabled and deleted policies leave the bundle; a re-created
	// policy gets a higher version so devices accept it.
	disabled := false
	pol.Enabled = &disabled
	e.admin(t, "PUT", "/v1/admin/policies/greet", pol, nil)
	waitPolicy(t, lab, "greet", nil)
	e.admin(t, "DELETE", "/v1/admin/policies/greet", nil, nil)
	pol.Enabled = nil
	var again server.PolicyView
	e.admin(t, "PUT", "/v1/admin/policies/greet", pol, &again)
	if again.Version <= pv.Version {
		t.Fatalf("re-created version %d, was %d", again.Version, pv.Version)
	}
	waitPolicy(t, lab, "greet", has)

	var list []server.PolicyView
	e.admin(t, "GET", "/v1/admin/policies", nil, &list)
	if len(list) != 3 {
		t.Fatalf("policies: %d", len(list))
	}
}
