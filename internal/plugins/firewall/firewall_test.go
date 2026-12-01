package firewall

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/mr-mish/linux-mdm/internal/plugin"
	"github.com/mr-mish/linux-mdm/internal/sys"
)

// fakeUFW simulates ufw state.
type fakeUFW struct {
	active bool
	defIn  string
	rules  []string
}

func (u *fakeUFW) install(f *sys.Fake) {
	f.Commands["ufw"] = true
	f.On("ufw status", func([]string) (string, error) {
		if !u.active {
			return "Status: inactive\n", nil
		}
		var b strings.Builder
		fmt.Fprintf(&b, "Status: active\nLogging: on (low)\nDefault: %s (incoming), allow (outgoing), disabled (routed)\nNew profiles: skip\n\nTo                         Action      From\n--                         ------      ----\n", u.defIn)
		for _, r := range u.rules {
			fmt.Fprintf(&b, "%-26s ALLOW IN    Anywhere\n%-26s ALLOW IN    Anywhere (v6)\n", r, r+" (v6)")
		}
		return b.String(), nil
	})
	f.On("ufw default", func(a []string) (string, error) { u.defIn = a[1]; return "", nil })
	f.On("ufw --force enable", func([]string) (string, error) { u.active = true; return "Firewall is active", nil })
	f.On("ufw disable", func([]string) (string, error) { u.active = false; return "", nil })
	f.On("ufw allow", func(a []string) (string, error) {
		if !slices.Contains(u.rules, a[1]) {
			u.rules = append(u.rules, a[1])
		}
		return "Rule added", nil
	})
	f.On("ufw delete allow", func(a []string) (string, error) {
		u.rules = slices.DeleteFunc(u.rules, func(r string) bool { return r == a[2] })
		return "", nil
	})
}

func debianHost(t *testing.T, cmds ...string) *sys.Fake {
	f := sys.NewFake(t, cmds...)
	os.MkdirAll(filepath.Join(f.Root, "etc"), 0o755)
	os.WriteFile(filepath.Join(f.Root, "etc/os-release"), []byte("ID=debian\n"), 0o644)
	return f
}

var ctx = context.Background()

func TestUFWEnableAndAllow(t *testing.T) {
	f := debianHost(t)
	u := &fakeUFW{defIn: "allow"}
	u.install(f)
	p := New(f, nil)
	s := json.RawMessage(`{"enabled":true,"allow":["8443/tcp"]}`)
	if r := p.Check(ctx, s); r.State != plugin.Drifted {
		t.Fatalf("check: %+v", r)
	}
	if r := p.Apply(ctx, s); r.State != plugin.OK {
		t.Fatalf("apply: %+v (calls %v)", r, f.Calls)
	}
	if !u.active || u.defIn != "deny" || !slices.Contains(u.rules, "22/tcp") || !slices.Contains(u.rules, "8443/tcp") {
		t.Fatalf("state: %+v", u)
	}
	// SSH is allowed before the firewall is enabled.
	sshAt, enableAt := slices.Index(f.Calls, "ufw allow 22/tcp"), slices.Index(f.Calls, "ufw --force enable")
	if sshAt < 0 || sshAt > enableAt {
		t.Fatalf("ssh not opened before enable: %v", f.Calls)
	}
	// Idempotent.
	n := len(f.Calls)
	if r := p.Apply(ctx, s); r.State != plugin.OK || slices.ContainsFunc(f.Calls[n:], func(c string) bool { return strings.HasPrefix(c, "ufw allow") }) {
		t.Fatalf("second apply changed things: %+v %v", r, f.Calls[n:])
	}
}

func TestUFWDriftAfterUserDisables(t *testing.T) {
	f := debianHost(t)
	u := &fakeUFW{active: true, defIn: "deny", rules: []string{"22/tcp"}}
	u.install(f)
	p := New(f, nil)
	s := json.RawMessage(`{"enabled":true}`)
	if r := p.Check(ctx, s); r.State != plugin.OK {
		t.Fatalf("%+v", r)
	}
	u.active = false
	if r := p.Check(ctx, s); r.State != plugin.Drifted || !strings.Contains(r.Reason, "not active") {
		t.Fatalf("%+v", r)
	}
}

func TestRollbackWhenServerUnreachable(t *testing.T) {
	f := debianHost(t)
	u := &fakeUFW{defIn: "allow"}
	u.install(f)
	p := New(f, func(context.Context) error { return errors.New("timeout") })
	p.ProbeDelay = 0
	r := p.Apply(ctx, json.RawMessage(`{"enabled":true,"allow":["8443/tcp"]}`))
	if r.State != plugin.Failed || !strings.Contains(r.Reason, "rolled back") {
		t.Fatalf("%+v", r)
	}
	if u.active || len(u.rules) != 0 {
		t.Fatalf("not rolled back: %+v", u)
	}
}

func TestInstallsUFWOnDebianWithoutFirewall(t *testing.T) {
	f := debianHost(t, "dpkg-query", "apt-get")
	u := &fakeUFW{defIn: "deny"}
	f.On("dpkg-query", func([]string) (string, error) { return "", sys.Fail(1, "") })
	f.On("apt-get install", func([]string) (string, error) { u.install(f); return "", nil })
	if r := New(f, nil).Check(ctx, json.RawMessage(`{"enabled":true}`)); r.State != plugin.Drifted {
		t.Fatalf("check: %+v", r)
	}
	if r := New(f, nil).Apply(ctx, json.RawMessage(`{"enabled":true}`)); r.State != plugin.OK {
		t.Fatalf("apply: %+v %v", r, f.Calls)
	}
}

func TestFirewalld(t *testing.T) {
	f := sys.NewFake(t, "firewall-cmd", "systemctl")
	running := false
	ports := []string{}
	f.On("firewall-cmd --state", func([]string) (string, error) {
		if running {
			return "running\n", nil
		}
		return "not running\n", sys.Fail(252, "not running")
	})
	f.On("firewall-cmd --list-ports", func([]string) (string, error) { return strings.Join(ports, " ") + "\n", nil })
	f.On("firewall-cmd --list-services", func([]string) (string, error) { return "dhcpv6-client ssh\n", nil })
	f.On("firewall-cmd --permanent", func(a []string) (string, error) {
		ports = append(ports, strings.TrimPrefix(a[1], "--add-port="))
		return "success", nil
	})
	f.On("systemctl enable", func([]string) (string, error) { running = true; return "", nil })
	p := New(f, nil)
	s := json.RawMessage(`{"enabled":true,"allow":["60000:61000/udp"]}`)
	if r := p.Apply(ctx, s); r.State != plugin.OK {
		t.Fatalf("apply: %+v %v", r, f.Calls)
	}
	// Ranges use firewalld syntax.
	if !slices.Contains(ports, "60000-61000/udp") {
		t.Fatalf("ports: %v", ports)
	}
	if r := p.Check(ctx, json.RawMessage(`{"enabled":true,"default_incoming":"allow"}`)); r.State != plugin.Failed {
		t.Fatalf("allow-all on firewalld: %+v", r)
	}
}

func TestValidation(t *testing.T) {
	f := debianHost(t)
	(&fakeUFW{}).install(f)
	for _, s := range []string{`{"enabled":true,"allow":["ssh"]}`, `{"enabled":true,"allow":["22"]}`, `{"enabled":true,"default_incoming":"maybe"}`, `{"enable":true}`} {
		if r := New(f, nil).Check(ctx, json.RawMessage(s)); r.State != plugin.Failed {
			t.Errorf("%s: %+v", s, r)
		}
	}
}
