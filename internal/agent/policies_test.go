package agent

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/netip"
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
	// Without retries, a failed run counts as a run, as in Jamf.
	if runs := e.FirePolicies(ctx, protocol.TriggerLogin, "", "ann"); len(runs) != 0 {
		t.Fatalf("failed policy ran again without retries: %+v", runs)
	}
	if runs := e.FirePolicies(ctx, protocol.TriggerLogin, "", "bob"); len(runs) != 1 {
		t.Fatalf("policy did not run for another user: %+v", runs)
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

func TestPolicyRetry(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "tries")
	body := "echo x >> " + marker + "; [ $(wc -l < " + marker + ") -ge 3 ]"
	e := policyEngine(t, sys.NewFake(t),
		protocol.PolicyDeclaration{Name: "flaky", Triggers: []string{protocol.TriggerLogin}, Frequency: protocol.FrequencyOncePerComputer,
			Retry:   &protocol.PolicyRetry{Attempts: 2, On: protocol.RetryCheckIn},
			Scripts: []protocol.PolicyScript{{Name: "flaky", Priority: protocol.PriorityAfter, Body: body, TimeoutSeconds: 10}}},
		protocol.PolicyDeclaration{Name: "hopeless", Triggers: []string{protocol.TriggerCheckIn}, Frequency: protocol.FrequencyDaily,
			Retry: &protocol.PolicyRetry{Attempts: 1, On: protocol.RetryTrigger}, Files: &protocol.PolicyFiles{Command: "false"}},
	)
	ctx := context.Background()
	runs := e.FirePolicies(ctx, protocol.TriggerLogin, "", "ann")
	if len(runs) != 1 || runs[0].Status != protocol.RunFailed || !strings.Contains(runs[0].Output, "Attempt 1 of 3 failed; trying again at the next check-in") {
		t.Fatalf("first attempt: %+v", runs)
	}
	// The check-in retries the login policy; "hopeless" fails twice and
	// then waits a day.
	runs = e.FirePolicies(ctx, protocol.TriggerCheckIn, "", "")
	if len(runs) != 2 || runs[0].Policy != "flaky" || runs[0].Status != protocol.RunFailed || runs[1].Policy != "hopeless" {
		t.Fatalf("second check-in: %+v", runs)
	}
	runs = e.FirePolicies(ctx, protocol.TriggerCheckIn, "", "")
	if len(runs) != 2 || runs[0].Status != protocol.RunSucceeded || !strings.Contains(runs[1].Output, "Giving up after 2 attempts") {
		t.Fatalf("third check-in: %+v", runs)
	}
	if runs := e.FirePolicies(ctx, protocol.TriggerCheckIn, "", ""); len(runs) != 0 {
		t.Fatalf("ran after success / giving up: %+v", runs)
	}
	if en := e.loadLedger().Policies["flaky"]; en.Failures != 0 || en.LastSuccess.IsZero() {
		t.Fatalf("ledger after success: %+v", en)
	}
}

func TestPolicyLimits(t *testing.T) {
	// Wednesday 2026-12-02, 14:30 local.
	wed := time.Date(2026, 12, 2, 14, 30, 0, 0, time.Local)
	net := func() NetInfo { return NetInfo{Addrs: []netip.Addr{netip.MustParseAddr("10.1.2.3")}} }
	for _, c := range []struct {
		l    protocol.PolicyLimits
		want bool
	}{
		{protocol.PolicyLimits{}, true},
		{protocol.PolicyLimits{Days: []string{"mon", "wed"}}, true},
		{protocol.PolicyLimits{Days: []string{"sat", "sun"}}, false},
		{protocol.PolicyLimits{Start: "09:00", End: "17:00"}, true},
		{protocol.PolicyLimits{Start: "18:00", End: "06:00"}, false},
		{protocol.PolicyLimits{Start: "14:00", End: "02:00"}, true},
		{protocol.PolicyLimits{Start: "15:00"}, false},
		{protocol.PolicyLimits{End: "15:00"}, true},
		{protocol.PolicyLimits{ActiveFrom: wed.Add(time.Hour)}, false},
		{protocol.PolicyLimits{ActiveUntil: wed}, false},
		{protocol.PolicyLimits{ActiveFrom: wed.Add(-time.Hour), ActiveUntil: wed.Add(time.Hour)}, true},
		{protocol.PolicyLimits{Networks: []string{"10.1.0.0/16"}}, true},
		{protocol.PolicyLimits{Networks: []string{"192.168.0.0/16"}}, false},
		{protocol.PolicyLimits{WiredOnly: true}, false},
	} {
		if got, why := allowed(&c.l, wed, net); got != c.want {
			t.Errorf("%+v: allowed=%v (%s), want %v", c.l, got, why, c.want)
		}
	}
	if ok, _ := allowed(&protocol.PolicyLimits{WiredOnly: true}, wed, nil); ok {
		t.Error("network limit passed without network info")
	}
	// A policy outside its limits doesn't run and isn't marked as run.
	e := policyEngine(t, sys.NewFake(t), protocol.PolicyDeclaration{Name: "weekend", Triggers: []string{protocol.TriggerCheckIn}, Frequency: protocol.FrequencyOncePerComputer,
		Limits: &protocol.PolicyLimits{ActiveUntil: time.Now().Add(-time.Minute)}, Files: &protocol.PolicyFiles{Command: "true"}})
	if runs := e.FirePolicies(context.Background(), protocol.TriggerCheckIn, "", ""); len(runs) != 0 {
		t.Fatalf("expired policy ran: %+v", runs)
	}
}

func TestRebootScripts(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "rebooted")
	e := policyEngine(t, sys.NewFake(t), protocol.PolicyDeclaration{Name: "kernel", Triggers: []string{protocol.TriggerCheckIn}, Frequency: protocol.FrequencyOncePerComputer,
		Scripts: []protocol.PolicyScript{
			{Name: "now", Priority: protocol.PriorityAfter, Body: "true", TimeoutSeconds: 10},
			{Name: "later", Priority: protocol.PriorityReboot, Body: "echo $3 > " + marker, TimeoutSeconds: 10},
		}})
	boot := "boot-1"
	e.BootID = func() string { return boot }
	ctx := context.Background()
	runs := e.FirePolicies(ctx, protocol.TriggerCheckIn, "", "ann")
	if len(runs) != 1 || !strings.Contains(runs[0].Output, "== Script later will run at the next startup") {
		t.Fatalf("policy run: %+v", runs)
	}
	e.TakeReport()
	e.runRebootScripts(ctx)
	if _, err := os.Stat(marker); err == nil || e.TakeReport() != nil {
		t.Fatal("reboot script ran before a reboot")
	}
	// The queue survives an agent restart.
	e.pol.ledger = nil
	boot = "boot-2"
	e.runRebootScripts(ctx)
	if b, _ := os.ReadFile(marker); string(b) != "ann\n" {
		t.Fatalf("reboot script output: %q", b)
	}
	rep := e.TakeReport()
	if rep == nil || len(rep.PolicyRuns) != 1 || rep.PolicyRuns[0].Trigger != protocol.TriggerStartup || rep.PolicyRuns[0].Status != protocol.RunSucceeded {
		t.Fatalf("reboot run report: %+v", rep)
	}
	e.runRebootScripts(ctx)
	if e.TakeReport() != nil || len(e.loadLedger().Reboot) != 0 {
		t.Fatal("reboot script ran twice")
	}
}

type fakePrompter struct {
	answers  []bool // answers to Ask, in order; none left means not shown
	asked    []string
	notified []string
}

func (f *fakePrompter) Ask(_ context.Context, user, title, msg, yes, no string, _ time.Duration) (bool, bool) {
	f.asked = append(f.asked, user+": "+msg)
	if len(f.answers) == 0 {
		return false, false
	}
	a := f.answers[0]
	f.answers = f.answers[1:]
	return a, true
}

func (f *fakePrompter) Notify(_ context.Context, user, title, msg string) {
	f.notified = append(f.notified, user+": "+msg)
}

func TestPolicyPromptAndDeferral(t *testing.T) {
	e := policyEngine(t, sys.NewFake(t), protocol.PolicyDeclaration{Name: "upgrade", Triggers: []string{protocol.TriggerCheckIn}, Frequency: protocol.FrequencyOngoing,
		UserInteraction: &protocol.PolicyUserInteraction{Message: "Firefox will restart.", DeferHours: 24, FinishMessage: "All done."},
		Files:           &protocol.PolicyFiles{Command: "true"}})
	fp := &fakePrompter{answers: []bool{false, true}}
	e.Prompt = fp
	ctx := context.Background()
	// Nobody logged in: runs without asking.
	if runs := e.FirePolicies(ctx, protocol.TriggerCheckIn, "", ""); len(runs) != 1 || len(fp.asked) != 0 {
		t.Fatalf("no user: %+v %v", runs, fp.asked)
	}
	// The user says later: not run, and not asked again for an hour.
	if runs := e.FirePolicies(ctx, protocol.TriggerCheckIn, "", "ann"); len(runs) != 0 || len(fp.asked) != 1 || !strings.Contains(fp.asked[0], "You can put this off until") {
		t.Fatalf("deferred: %+v %v", runs, fp.asked)
	}
	if runs := e.FirePolicies(ctx, protocol.TriggerCheckIn, "", "ann"); len(runs) != 0 || len(fp.asked) != 1 {
		t.Fatalf("asked again too soon: %+v %v", runs, fp.asked)
	}
	en := e.loadLedger().Policies["upgrade"]
	since := en.DeferredSince
	en.DeferredUntil = time.Now().Add(-time.Second)
	// Asked again; "Run now" runs it and shows the finish message.
	if runs := e.FirePolicies(ctx, protocol.TriggerCheckIn, "", "ann"); len(runs) != 1 || len(fp.asked) != 2 || len(fp.notified) != 1 || fp.notified[0] != "ann: All done." {
		t.Fatalf("run now: %+v %v %v", runs, fp.asked, fp.notified)
	}
	if !en.DeferredSince.IsZero() || since.IsZero() {
		t.Fatalf("deferral not reset: %+v", en)
	}
	// Once the deferral time is used up it runs after a notice.
	en.DeferredSince = time.Now().Add(-25 * time.Hour)
	if runs := e.FirePolicies(ctx, protocol.TriggerCheckIn, "", "ann"); len(runs) != 1 || len(fp.asked) != 2 || fp.notified[1] != "ann: Firefox will restart." {
		t.Fatalf("deadline: %+v %v %v", runs, fp.asked, fp.notified)
	}
	// No dialog could be shown: runs.
	if runs := e.FirePolicies(ctx, protocol.TriggerCheckIn, "", "ann"); len(runs) != 1 || len(fp.asked) != 3 {
		t.Fatalf("not shown: %+v %v", runs, fp.asked)
	}
}
