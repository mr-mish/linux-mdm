//go:build distro

// Package distrotest applies the restriction plugins to a real distro, as
// root, inside a throwaway container (see scripts/ci-restrictions-test.sh).
// Never run it on a machine you care about: it changes PAM, login.defs
// and installed packages.
package distrotest

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/mr-mish/linux-mdm/internal/plugin"
	"github.com/mr-mish/linux-mdm/internal/plugins/packages"
	"github.com/mr-mish/linux-mdm/internal/plugins/registry"
	"github.com/mr-mish/linux-mdm/internal/sys"
)

var ctx = context.Background()

func run(t *testing.T, stdin string, name string, args ...string) (string, error) {
	t.Helper()
	cmd := exec.Command(name, args...)
	cmd.Stdin = strings.NewReader(stdin)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func must(t *testing.T, name string, args ...string) {
	t.Helper()
	if out, err := run(t, "", name, args...); err != nil {
		t.Fatalf("%s %v: %v\n%s", name, args, err, out)
	}
}

func apply(t *testing.T, domain, settings string) plugin.Result {
	t.Helper()
	if os.Getuid() != 0 {
		t.Skip("needs root in a throwaway container")
	}
	if err := registry.Validate(domain, json.RawMessage(settings)); err != nil {
		t.Fatalf("settings: %v", err)
	}
	e, _ := registry.Lookup(domain)
	p := e.New(sys.Real{}, nil)
	r := p.Apply(ctx, json.RawMessage(settings))
	t.Logf("%s apply: %s %s", domain, r.State, r.Reason)
	if c := p.Check(ctx, json.RawMessage(settings)); c.State != r.State {
		t.Errorf("%s: check after apply is %s (%s), apply said %s", domain, c.State, c.Reason, r.State)
	}
	return r
}

func family() string { return packages.NewManager(sys.Real{}).Family }

func install(t *testing.T, pkgs ...string) {
	t.Helper()
	m := packages.NewManager(sys.Real{})
	if err := m.Install(ctx, pkgs...); err != nil {
		t.Fatalf("install %v: %v", pkgs, err)
	}
}

func TestPasswords(t *testing.T) {
	if family() == "fedora" {
		install(t, "authselect", "passwd")
		must(t, "authselect", "select", "local", "--force")
	}
	must(t, "useradd", "-m", "carol")
	if _, err := run(t, "carol:Correct-Horse-9-Battery\n", "chpasswd"); err != nil {
		t.Fatal(err)
	}
	r := apply(t, "security.passwords", `{"min_length": 14, "min_character_classes": 3, "dictionary_check": true, "max_age_days": 90, "warn_days": 7, "apply_to_existing_users": true}`)
	if r.State != plugin.OK {
		t.Fatalf("%+v", r)
	}
	out, _ := run(t, "", "chage", "-l", "carol")
	if !strings.Contains(out, "Maximum number of days between password change\t\t: 90") {
		t.Errorf("chage -l carol:\n%s", out)
	}
	if family() == "fedora" {
		install(t, "libpwquality")
	} else {
		install(t, "libpwquality-tools")
	}
	if out, err := run(t, "Tr0ub4dor&3-Horse-Staple\n", "pwscore"); err != nil {
		t.Errorf("a strong password failed the policy: %v %s", err, out)
	}
	// pwscore applies the system policy: a short password must fail.
	if _, err := run(t, "Short1!\n", "pwscore"); err == nil {
		t.Error("a 7-character password passed the policy")
	}
}

// login runs pamtester against the shared auth stack the plugin changes
// (system-auth on Fedora, common-auth on Debian): true if PAM accepts.
// Container images may lack /etc/pam.d/login.
func login(t *testing.T, user, password string) bool {
	svc := "common-auth"
	if family() == "fedora" {
		svc = "system-auth"
	}
	out, err := run(t, password+"\n", "pamtester", svc, user, "authenticate")
	if err != nil {
		t.Logf("pamtester %s %s: %v %s", svc, user, err, strings.TrimSpace(out))
	}
	return err == nil
}

func TestLockout(t *testing.T) {
	if family() == "fedora" {
		install(t, "authselect", "pamtester", "passwd")
		must(t, "authselect", "select", "local", "--force")
	} else {
		install(t, "pamtester")
	}
	must(t, "useradd", "-m", "alice")
	if _, err := run(t, "alice:Right-Pass-123\n", "chpasswd"); err != nil {
		t.Fatal(err)
	}
	if !login(t, "alice", "Right-Pass-123") {
		t.Fatal("alice can't log in before the policy")
	}
	r := apply(t, "security.lockout", `{"max_attempts": 3, "unlock_after_minutes": 10}`)
	if r.State != plugin.OK {
		t.Fatalf("%+v", r)
	}
	for i := 0; i < 3; i++ {
		if login(t, "alice", "wrong") {
			t.Fatal("wrong password accepted")
		}
	}
	if login(t, "alice", "Right-Pass-123") {
		t.Fatal("alice could still log in after 3 failures: lockout isn't working")
	}
	out, _ := run(t, "", "faillock", "--user", "alice")
	t.Logf("faillock:\n%s", out)
	must(t, "faillock", "--user", "alice", "--reset")
	if !login(t, "alice", "Right-Pass-123") {
		t.Fatal("alice can't log in after an admin reset")
	}
	// Retire takes it off again.
	e, _ := registry.Lookup("security.lockout")
	if rr := e.New(sys.Real{}, nil).(plugin.Remover).Remove(ctx); rr.State != plugin.OK {
		t.Fatalf("remove: %+v", rr)
	}
	for i := 0; i < 4; i++ {
		login(t, "alice", "wrong")
	}
	if !login(t, "alice", "Right-Pass-123") {
		t.Fatal("still locking after remove")
	}
}

func TestBanner(t *testing.T) {
	if r := apply(t, "system.banner", `{"message": "Authorized use only.\nC:\\ paths are fine.", "console": true, "after_login": true, "ssh": true}`); r.State != plugin.OK {
		t.Fatalf("%+v", r)
	}
}

func TestBlockedPackages(t *testing.T) {
	install(t, "telnet")
	if r := apply(t, "packages.blocked", `{"blocked": ["telnet"]}`); r.State != plugin.OK {
		t.Fatalf("%+v", r)
	}
	if packages.NewManager(sys.Real{}).Installed(ctx, "telnet") {
		t.Fatal("telnet still installed")
	}
}

func TestUpdates(t *testing.T) {
	if r := apply(t, "system.updates", `{"automatic_security_updates": true, "auto_reboot": true, "update_time": "03:30"}`); r.State != plugin.OK {
		t.Fatalf("%+v", r)
	}
	if family() == "fedora" {
		out, _ := run(t, "", "sh", "-c", "rpm -q --whatprovides dnf-automatic; rpm -ql $(rpm -q --whatprovides dnf-automatic) | grep -iE 'systemd|timer'")
		t.Logf("dnf automatic units: %s", out)
		if !strings.Contains(out, "automatic.timer") {
			t.Error("no dnf automatic timer installed")
		}
	}
}

func TestPeripherals(t *testing.T) {
	r := apply(t, "devices.peripherals", `{"block_usb_storage": true, "block_bluetooth": true, "block_webcam": true}`)
	if r.State == plugin.Failed {
		t.Fatalf("%+v", r)
	}
	b, _ := os.ReadFile("/etc/modprobe.d/linux-mdm-peripherals.conf")
	if !strings.Contains(string(b), "install usb_storage /bin/false") {
		t.Fatalf("conf:\n%s", b)
	}
	if _, err := os.Stat("/bin/false"); err != nil {
		t.Fatal("/bin/false is missing")
	}
}

// Checks that only report must never fail outright in a container.
func TestReportOnly(t *testing.T) {
	for d, s := range map[string]string{
		"compliance.encryption": `{"require_root_encrypted": true}`,
		"security.mac":          `{"require_enforcing": true}`,
		"security.kernel":       `{"restrict_kernel_logs": true}`,
		"system.services":       `{"masked": ["avahi-daemon"]}`,
	} {
		e, _ := registry.Lookup(d)
		r := e.New(sys.Real{}, nil).Check(ctx, json.RawMessage(s))
		t.Logf("%s check: %s %s", d, r.State, r.Reason)
		if r.State == plugin.Failed {
			t.Errorf("%s failed: %s", d, r.Reason)
		}
	}
}
