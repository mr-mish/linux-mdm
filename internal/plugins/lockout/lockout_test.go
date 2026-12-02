package lockout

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

func TestDebianEnablesFaillock(t *testing.T) {
	f := sys.NewFake(t, "pam-auth-update")
	write(f, "/etc/os-release", "ID=ubuntu\nID_LIKE=debian\n")
	write(f, confPath, "# deny = 3\n")
	write(f, commonAuth, "auth [success=1 default=ignore] pam_unix.so nullok\n")
	f.On("pam-auth-update", func(a []string) (string, error) {
		if _, err := os.Stat(f.Path(profileDir + profileFail)); err == nil {
			write(f, commonAuth, "auth requisite pam_faillock.so preauth\nauth [success=2 default=ignore] pam_unix.so nullok\nauth [default=die] pam_faillock.so authfail\n")
		} else {
			write(f, commonAuth, "auth [success=1 default=ignore] pam_unix.so nullok\n")
		}
		return "", nil
	})
	p := New(f)
	s := json.RawMessage(`{"max_attempts": 5, "unlock_after_minutes": 10, "include_root": true}`)
	if r := p.Check(ctx, s); r.State != plugin.Drifted {
		t.Fatalf("check: %+v", r)
	}
	if r := p.Apply(ctx, s); r.State != plugin.OK {
		t.Fatalf("apply: %+v", r)
	}
	c, _ := os.ReadFile(f.Path(confPath))
	for _, want := range []string{"deny = 5", "unlock_time = 600", "fail_interval = 900", "\neven_deny_root\n"} {
		if !strings.Contains(string(c), want) {
			t.Errorf("faillock.conf lacks %q:\n%s", want, c)
		}
	}
	if !f.Ran("pam-auth-update --package --enable " + profileFail + " " + profileNotify) {
		t.Errorf("calls: %v", f.Calls)
	}
	if r := p.Remove(ctx); r.State != plugin.OK || p.pamEnabled() {
		t.Fatalf("remove: %+v, enabled=%v", r, p.pamEnabled())
	}
}

func TestFedoraUsesAuthselect(t *testing.T) {
	f := sys.NewFake(t, "authselect")
	write(f, "/etc/os-release", "ID=fedora\n")
	write(f, systemAuth, "auth sufficient pam_unix.so\n")
	f.On("authselect enable-feature", func([]string) (string, error) {
		write(f, systemAuth, "auth required pam_faillock.so preauth silent\nauth sufficient pam_unix.so\nauth required pam_faillock.so authfail\n")
		return "", nil
	})
	if r := New(f).Apply(ctx, json.RawMessage(`{"max_attempts": 3}`)); r.State != plugin.OK {
		t.Fatalf("apply: %+v", r)
	}
	if !f.Ran("authselect enable-feature with-faillock") {
		t.Fatal(f.Calls)
	}
}
