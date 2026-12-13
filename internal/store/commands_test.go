package store

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"
)

func testCommands(t *testing.T, s Store) {
	ctx := context.Background()
	tenant := fmt.Sprintf("c-%d", time.Now().UnixNano())
	s.EnsureTenant(ctx, tenant, "C")
	tok := HashToken(tenant)
	s.CreateEnrollmentToken(ctx, tenant, tok, "", time.Now().Add(time.Hour))
	d := &Device{ID: tenant + "-d", CertSerial: "aa"}
	if err := s.EnrollDevice(ctx, tok, d); err != nil {
		t.Fatal(err)
	}
	c1 := &Command{ID: tenant + "-1", TenantID: tenant, DeviceID: d.ID, Action: ActionLock}
	if err := s.CreateCommand(ctx, c1); err != nil {
		t.Fatal(err)
	}
	time.Sleep(2 * time.Millisecond)
	c2 := &Command{ID: tenant + "-2", TenantID: tenant, DeviceID: d.ID, Action: ActionRetire}
	s.CreateCommand(ctx, c2)
	if c1.State != CmdPending || c1.CreatedAt.IsZero() {
		t.Fatalf("created: %+v", c1)
	}
	if err := s.CreateCommand(ctx, &Command{ID: tenant + "-x", TenantID: tenant, DeviceID: "nope", Action: ActionLock}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("command for missing device: %v", err)
	}
	s.UpdateCommand(ctx, c1.ID, CmdSucceeded, "locked 2 sessions")
	// A late "sent" (the agent answered first) must not reopen it.
	if err := s.UpdateCommand(ctx, c1.ID, CmdSent, ""); err != nil {
		t.Fatal(err)
	}
	open, _ := s.ListCommands(ctx, d.ID, true)
	if len(open) != 1 || open[0].ID != c2.ID {
		t.Fatalf("open: %+v", open)
	}
	all, _ := s.ListCommands(ctx, d.ID, false)
	if len(all) != 2 || all[0].Detail != "locked 2 sessions" {
		t.Fatalf("all: %+v", all)
	}
	if err := s.SetDeviceCert(ctx, d.ID, "bb"); err != nil {
		t.Fatal(err)
	}
	if err := s.RetireDevice(ctx, d.ID, time.Now()); err != nil {
		t.Fatal(err)
	}
	got, _ := s.GetDevice(ctx, d.ID)
	if got.CertSerial != "bb" || got.RetiredAt == nil || got.RevokedAt == nil {
		t.Fatalf("device: %+v", got)
	}
}
