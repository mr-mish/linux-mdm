package agent

import (
	"context"
	"strings"
	"testing"

	"github.com/mr-mish/linux-mdm/internal/sys"
)

func TestUpdaterTargetsAndInstallCommands(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		cmds         []string
		format, arch string
		install      string
	}{
		{[]string{"dpkg", "apt-get", "systemd-run", "systemctl"}, "deb", "arm64", "apt-get install -y -q -o DPkg::Lock::Timeout=300"},
		{[]string{"dpkg", "systemd-run", "systemctl"}, "deb", "arm64", "dpkg -i '/x/p.deb'"},
		{[]string{"rpm", "dnf", "uname", "systemd-run", "systemctl"}, "rpm", "aarch64", "dnf install -y '/x/p.deb'"},
		{[]string{"rpm", "uname", "systemd-run", "systemctl"}, "rpm", "aarch64", "rpm -U --replacepkgs"},
	}
	for _, c := range cases {
		h := sys.NewFake(t, c.cmds...)
		h.On("dpkg --print-architecture", func([]string) (string, error) { return "arm64\n", nil })
		h.On("uname -m", func([]string) (string, error) { return "aarch64\n", nil })
		u := &Updater{Host: h, Current: "0.8.0"}
		f, a, err := u.Target(ctx)
		if err != nil || f != c.format || a != c.arch {
			t.Fatalf("%v: target %s %s %v", c.cmds, f, a, err)
		}
		if err := u.Start(ctx, f, "/x/p.deb", "/x/install.log"); err != nil {
			t.Fatal(err)
		}
		var run string
		for _, l := range h.Calls {
			if strings.HasPrefix(l, "systemd-run") {
				run = l
			}
		}
		if !strings.Contains(run, "--unit="+UpdateUnit) || !strings.Contains(run, "--collect") ||
			!strings.Contains(run, c.install) || !strings.Contains(run, "systemctl restart mdm-agent.service") {
			t.Fatalf("%v: systemd-run call %q", c.cmds, run)
		}
	}
}

func TestUpdaterNeedsSystemd(t *testing.T) {
	u := &Updater{Host: sys.NewFake(t, "dpkg"), Current: "0.8.0"}
	if err := u.Start(context.Background(), "deb", "/x/p.deb", "/x/l"); err == nil || !strings.Contains(err.Error(), "systemd") {
		t.Fatalf("got %v", err)
	}
}
