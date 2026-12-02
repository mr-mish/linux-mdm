package updates

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mr-mish/linux-mdm/internal/plugin"
	"github.com/mr-mish/linux-mdm/internal/sys"
)

var ctx = context.Background()

func write(f *sys.Fake, p, c string) {
	os.MkdirAll(filepath.Dir(f.Path(p)), 0o755)
	os.WriteFile(f.Path(p), []byte(c), 0o644)
}

func TestDebian(t *testing.T) {
	f := sys.NewFake(t, "dpkg-query", "apt-get", "systemctl")
	os.MkdirAll(f.Path("/run/systemd/system"), 0o755)
	write(f, "/etc/os-release", "ID=debian\n")
	installed, enabled := false, true
	f.On("dpkg-query", func([]string) (string, error) {
		if installed {
			return "install ok installed", nil
		}
		return "", sys.Fail(1, "not installed")
	})
	f.On("apt-get install", func([]string) (string, error) { installed = true; return "", nil })
	f.On("systemctl is-enabled", func([]string) (string, error) {
		if enabled {
			return "enabled\n", nil
		}
		return "disabled\n", nil
	})
	p := New(f)
	s := json.RawMessage(`{"automatic_security_updates": true, "auto_reboot": true, "update_time": "03:30"}`)
	if r := p.Check(ctx, s); r.State != plugin.Drifted {
		t.Fatalf("check: %+v", r)
	}
	if r := p.Apply(ctx, s); r.State != plugin.OK {
		t.Fatalf("apply: %+v", r)
	}
	b, _ := os.ReadFile(f.Path(aptPeriodic))
	if !strings.Contains(string(b), `APT::Periodic::Unattended-Upgrade "1";`) {
		t.Errorf("20auto-upgrades:\n%s", b)
	}
	b, _ = os.ReadFile(f.Path(aptUnattend))
	if !strings.Contains(string(b), `Automatic-Reboot "true"`) {
		t.Errorf("unattended:\n%s", b)
	}
	b, _ = os.ReadFile(f.Path(overridePath(aptTimer)))
	if !strings.Contains(string(b), "OnCalendar=*-*-* 03:30") {
		t.Errorf("timer override:\n%s", b)
	}
	// Dropping the time removes the override.
	s = json.RawMessage(`{"automatic_security_updates": true}`)
	if r := p.Apply(ctx, s); r.State != plugin.OK {
		t.Fatalf("apply 2: %+v", r)
	}
	if _, err := os.Stat(f.Path(overridePath(aptTimer))); !os.IsNotExist(err) {
		t.Error("override left behind")
	}
}

func TestFedoraFindsDnf5Timer(t *testing.T) {
	f := sys.NewFake(t, "rpm", "dnf", "systemctl")
	os.MkdirAll(f.Path("/run/systemd/system"), 0o755)
	write(f, "/etc/os-release", "ID=fedora\n")
	enabled := false
	f.On("systemctl list-unit-files", func(a []string) (string, error) {
		if a[2] == "dnf5-automatic.timer" {
			return "dnf5-automatic.timer disabled disabled\n", nil
		}
		return "", nil
	})
	f.On("systemctl is-enabled", func([]string) (string, error) {
		if enabled {
			return "enabled\n", nil
		}
		return "disabled\n", nil
	})
	f.On("systemctl enable", func([]string) (string, error) { enabled = true; return "", nil })
	r := New(f).Apply(ctx, json.RawMessage(`{"automatic_security_updates": true}`))
	if r.State != plugin.OK {
		t.Fatalf("apply: %+v", r)
	}
	if !f.Ran("systemctl enable --now dnf5-automatic.timer") {
		t.Fatal(f.Calls)
	}
	b, _ := os.ReadFile(f.Path(dnfConf))
	if !strings.Contains(string(b), "apply_updates = yes") || !strings.Contains(string(b), "upgrade_type = security") {
		t.Errorf("automatic.conf:\n%s", b)
	}
}
