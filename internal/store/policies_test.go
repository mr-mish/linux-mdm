package store

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/mr-mish/linux-mdm/internal/protocol"
)

func testPolicies(t *testing.T, s Store) {
	ctx := context.Background()
	tenant := fmt.Sprintf("p-%d", time.Now().UnixNano())
	if err := s.EnsureTenant(ctx, tenant, "P"); err != nil {
		t.Fatal(err)
	}
	var devs []string
	for i := 0; i < 2; i++ {
		tok := HashToken(fmt.Sprintf("%s-%d", tenant, i))
		s.CreateEnrollmentToken(ctx, tenant, tok, "", time.Now().Add(time.Hour))
		d := &Device{ID: fmt.Sprintf("%s-d%d", tenant, i), CertSerial: "1"}
		if err := s.EnrollDevice(ctx, tok, d); err != nil {
			t.Fatal(err)
		}
		devs = append(devs, d.ID)
	}

	// Scripts.
	sc := &Script{Name: "hello", Body: "#!/bin/sh\necho hi\n", Parameters: []string{"Greeting"}, OSIDs: []string{"ubuntu"}, TimeoutSeconds: 60}
	if err := s.PutScript(ctx, tenant, sc); err != nil || sc.UpdatedAt.IsZero() {
		t.Fatalf("put script: %v", err)
	}
	got, err := s.GetScript(ctx, tenant, "hello")
	if err != nil || got.Body != sc.Body || got.Parameters[0] != "Greeting" || got.OSIDs[0] != "ubuntu" || got.TimeoutSeconds != 60 {
		t.Fatalf("get script: %+v %v", got, err)
	}
	if ss, _ := s.ListScripts(ctx, tenant); len(ss) != 1 {
		t.Fatalf("list scripts: %d", len(ss))
	}

	// Policies: the version stays put for an identical save, goes up for
	// a change, and never goes back after delete and re-create.
	p := &Policy{Name: "nightly", Enabled: true, Triggers: []string{protocol.TriggerCheckIn}, Frequency: protocol.FrequencyDaily,
		Targets: []string{AssignAll}, Spec: PolicySpec{Scripts: []PolicyScriptRef{{Name: "hello", Priority: protocol.PriorityAfter, Parameters: []string{"x"}}}}}
	if err := s.PutPolicy(ctx, tenant, p); err != nil || p.Version == 0 {
		t.Fatalf("put policy: %v %d", err, p.Version)
	}
	v1 := p.Version
	same := clonePolicy(p)
	if err := s.PutPolicy(ctx, tenant, &same); err != nil || same.Version != v1 {
		t.Fatalf("unchanged policy got version %d, want %d", same.Version, v1)
	}
	p.Frequency = protocol.FrequencyOngoing
	if err := s.PutPolicy(ctx, tenant, p); err != nil || p.Version <= v1 {
		t.Fatalf("changed policy version %d after %d", p.Version, v1)
	}
	v2 := p.Version
	gp, err := s.GetPolicy(ctx, tenant, "nightly")
	if err != nil || gp.Version != v2 || gp.Spec.Scripts[0].Parameters[0] != "x" || gp.Frequency != protocol.FrequencyOngoing {
		t.Fatalf("get policy: %+v %v", gp, err)
	}
	if err := s.DeletePolicy(ctx, tenant, "nightly"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetPolicy(ctx, tenant, "nightly"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleted policy: %v", err)
	}
	p2 := &Policy{Name: "nightly", Frequency: protocol.FrequencyDaily}
	if err := s.PutPolicy(ctx, tenant, p2); err != nil || p2.Version <= v2 {
		t.Fatalf("re-created policy version %d, had %d", p2.Version, v2)
	}

	// Runs and flushes.
	now := time.Now().UTC().Truncate(time.Millisecond)
	for _, d := range devs {
		if err := s.AddPolicyRuns(ctx, tenant, d, []PolicyRun{
			{Policy: "nightly", Version: 1, Trigger: "check_in", Status: "succeeded", Output: "ok", StartedAt: now, FinishedAt: now},
			{Policy: "other", Version: 1, Trigger: "login", User: "ann", Status: "failed", StartedAt: now, FinishedAt: now},
		}); err != nil {
			t.Fatal(err)
		}
	}
	runs, err := s.ListPolicyRuns(ctx, tenant, RunFilter{DeviceID: devs[0]})
	if err != nil || len(runs) != 2 || runs[0].Policy != "other" || runs[0].User != "ann" || runs[1].Output != "ok" {
		t.Fatalf("device runs: %+v %v", runs, err)
	}
	if runs, _ := s.ListPolicyRuns(ctx, tenant, RunFilter{Policy: "nightly"}); len(runs) != 2 {
		t.Fatalf("policy runs: %d", len(runs))
	}
	if err := s.FlushPolicy(ctx, tenant, "nightly", devs[0], now); err != nil {
		t.Fatal(err)
	}
	if runs, _ := s.ListPolicyRuns(ctx, tenant, RunFilter{Policy: "nightly"}); len(runs) != 1 || runs[0].DeviceID != devs[1] {
		t.Fatalf("after device flush: %+v", runs)
	}
	if err := s.FlushPolicy(ctx, tenant, "nightly", "", now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if runs, _ := s.ListPolicyRuns(ctx, tenant, RunFilter{Policy: "nightly"}); len(runs) != 0 {
		t.Fatalf("after flush: %+v", runs)
	}
	fl, err := s.PolicyFlushes(ctx, tenant, "nightly")
	if err != nil || len(fl) != 2 || !fl[""].Equal(now.Add(time.Second)) || !fl[devs[0]].Equal(now) {
		t.Fatalf("flushes: %v %v", fl, err)
	}
	if err := s.DeleteScript(ctx, tenant, "hello"); err != nil {
		t.Fatal(err)
	}
}
