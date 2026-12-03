package agent

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mr-mish/linux-mdm/internal/declaration"
	"github.com/mr-mish/linux-mdm/internal/protocol"
	"github.com/mr-mish/linux-mdm/internal/sys"
)

func TestDue(t *testing.T) {
	now := time.Now()
	day := 24 * time.Hour
	for _, c := range []struct {
		freq string
		en   ledgerEntry
		user string
		done []string
		want bool
	}{
		{protocol.FrequencyOngoing, ledgerEntry{LastSuccess: now}, "", nil, true},
		{protocol.FrequencyOncePerComputer, ledgerEntry{}, "", nil, true},
		{protocol.FrequencyOncePerComputer, ledgerEntry{LastSuccess: now.Add(-100 * day)}, "", nil, false},
		{protocol.FrequencyOncePerUserPerComputer, ledgerEntry{}, "", nil, false},
		{protocol.FrequencyOncePerUserPerComputer, ledgerEntry{Users: map[string]time.Time{"ann": now}}, "bob", nil, true},
		{protocol.FrequencyOncePerUserPerComputer, ledgerEntry{Users: map[string]time.Time{"ann": now}}, "ann", nil, false},
		{protocol.FrequencyOncePerUser, ledgerEntry{}, "ann", []string{"ann"}, false},
		{protocol.FrequencyOncePerUser, ledgerEntry{}, "bob", []string{"ann"}, true},
		{protocol.FrequencyDaily, ledgerEntry{LastSuccess: now.Add(-23 * time.Hour)}, "", nil, false},
		{protocol.FrequencyDaily, ledgerEntry{LastSuccess: now.Add(-25 * time.Hour)}, "", nil, true},
		{protocol.FrequencyWeekly, ledgerEntry{LastSuccess: now.Add(-6 * day)}, "", nil, false},
		{protocol.FrequencyMonthly, ledgerEntry{LastSuccess: now.Add(-31 * day)}, "", nil, true},
		{"sometimes", ledgerEntry{}, "", nil, false},
	} {
		p := &policyItem{PolicyDeclaration: protocol.PolicyDeclaration{Frequency: c.freq, DoneUsers: c.done}}
		if got, why := due(p, &c.en, c.user, now); got != c.want {
			t.Errorf("%s user=%q: due=%v (%s), want %v", c.freq, c.user, got, why, c.want)
		}
	}
}

// policyEngine returns an engine holding the given policies, as if a
// bundle with them had arrived.
func policyEngine(t *testing.T, host sys.Host, ps ...protocol.PolicyDeclaration) *Engine {
	t.Helper()
	e, err := NewEngine(&Engine{
		Dir:   t.TempDir(),
		Host:  host,
		Log:   slog.New(slog.NewTextHandler(io.Discard, nil)),
		Facts: func() map[string]any { return map[string]any{"os.id": "ubuntu", "device.hostname": "lab-1"} },
	})
	if err != nil {
		t.Fatal(err)
	}
	setPolicies(e, ps...)
	return e
}

func setPolicies(e *Engine, ps ...protocol.PolicyDeclaration) {
	b := &protocol.Bundle{}
	for _, p := range ps {
		p.Kind = protocol.KindPolicy
		raw, _ := json.Marshal(p)
		b.Items = append(b.Items, protocol.BundleItem{Declaration: declaration.Declaration{
			Identifier: "com.linuxmdm.policy." + p.Name, Type: declaration.TypeManagement, Version: 7, Payload: raw,
		}})
	}
	e.mu.Lock()
	e.bundle = b
	e.mu.Unlock()
}

func TestPolicyRunsPayloadsInOrder(t *testing.T) {
	f := sys.NewFake(t, "dpkg-query", "apt-get", "pkill")
	os.MkdirAll(filepath.Join(f.Root, "etc"), 0o755)
	os.WriteFile(filepath.Join(f.Root, "etc/os-release"), []byte("ID=ubuntu\nID_LIKE=debian\n"), 0o644)
	f.On("dpkg-query", func([]string) (string, error) { return "", sys.Fail(1, "not installed") })
	f.On("pkill", func([]string) (string, error) { return "", sys.Fail(1, "") })
	os.MkdirAll(filepath.Join(f.Root, "tmp/junk"), 0o755)

	e := policyEngine(t, f, protocol.PolicyDeclaration{
		Name: "setup", Triggers: []string{protocol.TriggerCheckIn}, Frequency: protocol.FrequencyOncePerComputer,
		Scripts: []protocol.PolicyScript{
			{Name: "after", Priority: protocol.PriorityAfter, Body: "echo after $4", Parameters: []string{"four"}, TimeoutSeconds: 10},
			{Name: "before", Priority: protocol.PriorityBefore, Body: "#!/bin/sh\necho \"before $1 $2 $3 $4 ${11}\"\necho oops >&2\n", Parameters: []string{"p4", "", "", "", "", "", "", "p11"}, TimeoutSeconds: 10},
			{Name: "fedora-only", Priority: protocol.PriorityAfter, Body: "exit 1", OSIDs: []string{"fedora"}},
		},
		Packages:    []protocol.PolicyPackages{{Action: "install", Names: []string{"curl"}, ByFamily: map[string][]string{"debian": {"vim"}, "fedora": {"vim-enhanced"}}}},
		Files:       &protocol.PolicyFiles{DeleteFiles: []string{"/tmp/junk"}, KillProcesses: []string{"firefox"}, Command: "echo cmd"},
		Maintenance: &protocol.PolicyMaint{UpdateInventory: true},
	})
	ctx := context.Background()
	runs := e.FirePolicies(ctx, protocol.TriggerCheckIn, "", "ann")
	if len(runs) != 1 || runs[0].Status != protocol.RunSucceeded || runs[0].Version != 7 || runs[0].User != "ann" {
		t.Fatalf("runs: %+v", runs)
	}
	out := runs[0].Output
	order := []string{"before / lab-1 ann p4 p11", "oops", "== Packages: install curl vim", "== Delete /tmp/junk", "No process named firefox", "cmd", "after four", "skipped: it is limited to fedora", "== Update inventory"}
	at := 0
	for _, want := range order {
		i := strings.Index(out[at:], want)
		if i < 0 {
			t.Fatalf("output lacks %q after position %d:\n%s", want, at, out)
		}
		at += i
	}
	if !f.Ran("apt-get install -y -q --no-install-recommends curl vim") {
		t.Fatalf("calls: %v", f.Calls)
	}
	if _, err := os.Stat(filepath.Join(f.Root, "tmp/junk")); !os.IsNotExist(err) {
		t.Fatalf("junk not deleted: %v", err)
	}
	if rep := e.TakeReport(); rep == nil || len(rep.PolicyRuns) != 1 {
		t.Fatalf("report: %+v", rep)
	}

	// Once per computer: it doesn't run again, even after a restart.
	if runs := e.FirePolicies(ctx, protocol.TriggerCheckIn, "", ""); len(runs) != 0 {
		t.Fatalf("ran twice: %+v", runs)
	}
	e2 := policyEngine(t, f)
	e2.Dir = e.Dir
	setPolicies(e2, policyFrom(e, "setup"))
	if runs := e2.FirePolicies(ctx, protocol.TriggerCheckIn, "", ""); len(runs) != 0 {
		t.Fatalf("ran again after restart: %+v", runs)
	}
	// A flush on the server (a newer reset time) lets it run again.
	p := policyFrom(e, "setup")
	p.ResetAt = time.Now().Unix()
	setPolicies(e2, p)
	if runs := e2.FirePolicies(ctx, protocol.TriggerCheckIn, "", ""); len(runs) != 1 {
		t.Fatalf("flushed policy did not run: %+v", runs)
	}
}

func policyFrom(e *Engine, name string) protocol.PolicyDeclaration {
	for _, p := range e.policies() {
		if p.Name == name {
			return p.PolicyDeclaration
		}
	}
	return protocol.PolicyDeclaration{}
}

func TestPolicyFailureAndTriggers(t *testing.T) {
	e := policyEngine(t, sys.NewFake(t),
		protocol.PolicyDeclaration{Name: "broken", Triggers: []string{protocol.TriggerLogin}, Frequency: protocol.FrequencyOncePerUserPerComputer,
			Scripts: []protocol.PolicyScript{{Name: "fail", Priority: protocol.PriorityAfter, Body: "echo partial; exit 3", TimeoutSeconds: 10}}},
		protocol.PolicyDeclaration{Name: "named", Triggers: []string{protocol.TriggerCustom}, CustomEvent: "vpn-up", Frequency: protocol.FrequencyOngoing,
			Files: &protocol.PolicyFiles{Command: "true"}},
	)
	ctx := context.Background()
	runs := e.FirePolicies(ctx, protocol.TriggerLogin, "", "ann")
	if len(runs) != 1 || runs[0].Status != protocol.RunFailed || !strings.Contains(runs[0].Output, "partial") || !strings.Contains(runs[0].Output, "exit status 3") {
		t.Fatalf("failed run: %+v", runs)
	}
	// A failed run doesn't count: it runs again at the next login.
	if runs := e.FirePolicies(ctx, protocol.TriggerLogin, "", "ann"); len(runs) != 1 {
		t.Fatalf("failed policy did not retry: %+v", runs)
	}
	// Custom events match by name only.
	if runs := e.FirePolicies(ctx, protocol.TriggerCustom, "other", ""); len(runs) != 0 {
		t.Fatalf("wrong event ran: %+v", runs)
	}
	if runs := e.FirePolicies(ctx, protocol.TriggerCustom, "vpn-up", ""); len(runs) != 1 || runs[0].Status != protocol.RunSucceeded {
		t.Fatalf("event: %+v", runs)
	}
	// Retire stops policies.
	e.Retire(ctx)
	if runs := e.FirePolicies(ctx, protocol.TriggerCustom, "vpn-up", ""); len(runs) != 0 {
		t.Fatalf("ran after retire: %+v", runs)
	}
}

func TestEnrollmentTriggerRunsOnce(t *testing.T) {
	e := policyEngine(t, sys.NewFake(t), protocol.PolicyDeclaration{Name: "welcome", Triggers: []string{protocol.TriggerEnrollment}, Frequency: protocol.FrequencyOngoing,
		Files: &protocol.PolicyFiles{Command: "true"}})
	ctx := context.Background()
	e.EnrolledAt = time.Now().Add(-48 * time.Hour)
	e.fireEnrollment(ctx)
	if rep := e.TakeReport(); rep != nil {
		t.Fatalf("ran outside the enrollment window: %+v", rep)
	}
	e.EnrolledAt = time.Now()
	e.fireEnrollment(ctx)
	e.fireEnrollment(ctx)
	if rep := e.TakeReport(); rep == nil || len(rep.PolicyRuns) != 1 {
		t.Fatalf("enrollment runs: %+v", rep)
	}
}

func TestControlSocket(t *testing.T) {
	e := policyEngine(t, sys.NewFake(t), protocol.PolicyDeclaration{Name: "hello", Triggers: []string{protocol.TriggerCustom}, CustomEvent: "hi", Frequency: protocol.FrequencyOngoing,
		Files: &protocol.PolicyFiles{Command: "echo hello"}})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go e.ServeControl(ctx)
	var resp *ControlResponse
	var err error
	for i := 0; i < 100; i++ {
		if resp, err = SendControl(ctx, e.Dir, ControlRequest{Event: "hi"}); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err != nil || len(resp.Runs) != 1 || !strings.Contains(resp.Runs[0].Output, "hello") {
		t.Fatalf("control: %+v %v", resp, err)
	}
	// While a policy runs, events are queued rather than deadlocking.
	e.pol.mu.Lock()
	resp, err = SendControl(ctx, e.Dir, ControlRequest{Event: "hi"})
	e.pol.mu.Unlock()
	if err != nil || !resp.Queued {
		t.Fatalf("queued: %+v %v", resp, err)
	}
	if ev := <-e.pol.events; ev != "hi" {
		t.Fatalf("queued event %q", ev)
	}
}
