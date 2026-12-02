package services

import (
	"context"
	"encoding/json"
	"os"
	"testing"

	"github.com/mr-mish/linux-mdm/internal/plugin"
	"github.com/mr-mish/linux-mdm/internal/sys"
)

var ctx = context.Background()

func TestDisableAndMask(t *testing.T) {
	f := sys.NewFake(t, "systemctl")
	os.MkdirAll(f.Path("/run/systemd/system"), 0o755)
	state := map[string][2]string{ // unit -> enabled, active
		"cups.service":         {"enabled", "active"},
		"avahi-daemon.service": {"enabled", "active"},
	}
	f.On("systemctl list-unit-files", func(a []string) (string, error) {
		if _, ok := state[a[2]]; ok {
			return a[2] + " enabled enabled\n", nil
		}
		return "", nil
	})
	f.On("systemctl is-enabled", func(a []string) (string, error) { return state[a[1]][0] + "\n", nil })
	f.On("systemctl is-active", func(a []string) (string, error) { return state[a[1]][1] + "\n", nil })
	f.On("systemctl disable", func(a []string) (string, error) { state[a[2]] = [2]string{"disabled", "inactive"}; return "", nil })
	f.On("systemctl mask", func(a []string) (string, error) { state[a[2]] = [2]string{"masked", "inactive"}; return "", nil })
	p := New(f)
	s := json.RawMessage(`{"disabled": ["cups"], "masked": ["avahi-daemon", "not-installed"]}`)
	if r := p.Check(ctx, s); r.State != plugin.Drifted {
		t.Fatalf("check: %+v", r)
	}
	if r := p.Apply(ctx, s); r.State != plugin.OK {
		t.Fatalf("apply: %+v", r)
	}
	if !f.Ran("systemctl mask --now avahi-daemon.service") || !f.Ran("systemctl disable --now cups.service") || f.Ran("systemctl mask --now not-installed.service") {
		t.Fatalf("calls: %v", f.Calls)
	}
}

func TestProtectedUnits(t *testing.T) {
	for _, u := range []string{"ssh", "sshd.service", "mdm-agent", "getty@tty1.service", "NetworkManager"} {
		if err := Validate(json.RawMessage(`{"masked": ["` + u + `"]}`)); err == nil {
			t.Errorf("%s accepted", u)
		}
	}
	if err := Validate(json.RawMessage(`{"disabled": ["cups"], "masked": ["cups.service"]}`)); err == nil {
		t.Error("duplicate accepted")
	}
}
