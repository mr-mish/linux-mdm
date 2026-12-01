package e2e

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/mr-mish/linux-mdm/internal/agent"
	"github.com/mr-mish/linux-mdm/internal/protocol"
	"github.com/mr-mish/linux-mdm/internal/server"
	"github.com/mr-mish/linux-mdm/internal/store"
)

func (e *env) action(t *testing.T, deviceID, action string) store.Command {
	t.Helper()
	var c store.Command
	if code := e.admin(t, "POST", "/v1/admin/devices/"+deviceID+"/actions", server.ActionRequest{Action: action}, &c); code != http.StatusAccepted {
		t.Fatalf("%s: status %d", action, code)
	}
	return c
}

// waitCommand polls until the command reaches a final state.
func (e *env) waitCommand(t *testing.T, deviceID, id string) store.Command {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		var cs []store.Command
		e.admin(t, "GET", "/v1/admin/devices/"+deviceID+"/commands", nil, &cs)
		for _, c := range cs {
			if c.ID == id && !c.Open() {
				return c
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("command %s never finished", id)
	return store.Command{}
}

func (e *env) waitOnline(t *testing.T, deviceID string, want bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		var v server.DeviceView
		e.admin(t, "GET", "/v1/admin/devices/"+deviceID, nil, &v)
		if v.Online == want {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("device %s online != %v", deviceID, want)
}

func TestRemoteLock(t *testing.T) {
	e := newEnv(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	d := startDevice(t, ctx, e, e, "laptop-1")
	e.waitOnline(t, d.id, true)

	c := e.waitCommand(t, d.id, e.action(t, d.id, store.ActionLock).ID)
	if c.State != store.CmdSucceeded || d.locks.Load() != 1 {
		t.Fatalf("lock: %+v, locks=%d", c, d.locks.Load())
	}
	// Reconnecting re-delivers nothing that has finished, and a repeat of
	// the same command would not lock twice.
	e.waitOnline(t, d.id, true)
	time.Sleep(200 * time.Millisecond)
	if n := d.locks.Load(); n != 1 {
		t.Fatalf("locked %d times", n)
	}
}

func TestLockQueuedWhileOffline(t *testing.T) {
	e := newEnv(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	dctx, stop := context.WithCancel(ctx)
	defer cancel()
	d := startDevice(t, dctx, e, e, "vm-1")
	e.waitOnline(t, d.id, true)
	stop()
	<-d.runErr
	e.waitOnline(t, d.id, false)

	c := e.action(t, d.id, store.ActionLock)
	if c.State != store.CmdPending {
		t.Fatalf("offline command state: %s", c.State)
	}
	// The same device comes back: the queued command is delivered.
	id, err := agent.LoadIdentity(d.dir)
	if err != nil {
		t.Fatal(err)
	}
	a := &agent.Agent{ID: id, Info: info("vm-1", "ubuntu", "amd64"), Engine: d.engine, Dir: d.dir, MaxBackoff: 200 * time.Millisecond,
		Lock: func(context.Context) error { d.locks.Add(1); return nil }}
	go a.Run(ctx)
	if got := e.waitCommand(t, d.id, c.ID); got.State != store.CmdSucceeded {
		t.Fatalf("queued lock: %+v", got)
	}
	if n := d.locks.Load(); n != 1 {
		t.Fatalf("locked %d times", n)
	}
}

func TestReenrollRotatesCertificate(t *testing.T) {
	e := newEnv(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	d := startDevice(t, ctx, e, e, "pi-2")
	e.waitOnline(t, d.id, true)

	var before server.DeviceView
	e.admin(t, "GET", "/v1/admin/devices/"+d.id, nil, &before)
	oldCert, _ := os.ReadFile(filepath.Join(d.dir, "device.crt"))

	c := e.waitCommand(t, d.id, e.action(t, d.id, store.ActionReenroll).ID)
	if c.State != store.CmdSucceeded {
		t.Fatalf("reenroll: %+v", c)
	}
	var after server.DeviceView
	e.admin(t, "GET", "/v1/admin/devices/"+d.id, nil, &after)
	if after.CertSerial == before.CertSerial {
		t.Fatal("certificate serial did not change")
	}
	newCert, _ := os.ReadFile(filepath.Join(d.dir, "device.crt"))
	if string(newCert) == string(oldCert) {
		t.Fatal("certificate on disk did not change")
	}
	// The device keeps working with its new identity, and stays connected
	// after the old connection is dropped.
	time.Sleep(2500 * time.Millisecond)
	e.waitOnline(t, d.id, true)
	if id, err := agent.LoadIdentity(d.dir); err != nil || id.DeviceID != d.id {
		t.Fatalf("identity after reenroll: %v", err)
	}
	// Policy still flows to it.
	e.putProfile(t, "baseline", "remediate", "on")
	e.assign(t, "baseline", "all")
	e.waitState(t, d.id, protocol.StateApplied, 1)
}

func TestRetireRemovesConfigAndEnrollment(t *testing.T) {
	e := newEnv(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	d := startDevice(t, ctx, e, e, "laptop-2")
	e.putProfile(t, "baseline", "remediate", "on")
	e.assign(t, "baseline", "all")
	e.waitState(t, d.id, protocol.StateApplied, 1)

	c := e.waitCommand(t, d.id, e.action(t, d.id, store.ActionRetire).ID)
	if c.State != store.CmdSucceeded {
		t.Fatalf("retire: %+v", c)
	}
	select {
	case err := <-d.runErr:
		if !errors.Is(err, agent.ErrRetired) {
			t.Fatalf("agent exited with %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("agent did not stop after retire")
	}
	if v, _ := d.plugin.get(); v != "" || !d.plugin.removed {
		t.Fatalf("managed config not removed: %q", v)
	}
	if agent.IsEnrolled(d.dir) {
		t.Fatal("enrollment still on disk")
	}
	e.waitOnline(t, d.id, false)
	var v server.DeviceView
	e.admin(t, "GET", "/v1/admin/devices/"+d.id, nil, &v)
	if v.RetiredAt == nil || v.RevokedAt == nil {
		t.Fatalf("server view after retire: %+v", v)
	}
	// No further actions on a retired device.
	if code := e.admin(t, "POST", "/v1/admin/devices/"+d.id+"/actions", server.ActionRequest{Action: "lock"}, nil); code != http.StatusConflict {
		t.Fatalf("lock after retire: %d", code)
	}
}
