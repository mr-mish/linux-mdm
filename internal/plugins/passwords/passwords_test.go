package passwords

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

func host(t *testing.T, family string) *sys.Fake {
	f := sys.NewFake(t, "dpkg-query", "apt-get", "chage", "pam-auth-update")
	w := func(p, c string) {
		os.MkdirAll(filepath.Dir(f.Path(p)), 0o755)
		os.WriteFile(f.Path(p), []byte(c), 0o644)
	}
	w("/etc/os-release", "ID="+family+"\n")
	w(loginDefsPath, "PASS_MAX_DAYS\t99999\nPASS_MIN_DAYS\t0\nUID_MIN 1000\n")
	w(passwdPath, "root:x:0:0::/root:/bin/bash\nmike:x:1000:1000::/home/mike:/bin/bash\nsvc:x:998:998::/:/usr/sbin/nologin\nnopw:x:1001:1001::/home/nopw:/bin/bash\n")
	w(shadowPath, "root:$6$x:20000:0:99999:7:::\nmike:$6$y:20000:0:99999:7:::\nsvc:!*:20000::::::\nnopw:!:20000:0:99999:7:::\n")
	return f
}

func TestInstallsPwqualityAndSetsPolicy(t *testing.T) {
	f := host(t, "debian")
	f.On("apt-get install", func(a []string) (string, error) {
		if a[len(a)-1] == "cracklib-runtime" {
			os.MkdirAll(f.Path("/var/cache/cracklib"), 0o755)
			return "", os.WriteFile(f.Path(dictionaries[0]), nil, 0o644)
		}
		// The package ships the config and enables itself in PAM.
		os.MkdirAll(f.Path("/etc/pam.d"), 0o755)
		os.WriteFile(f.Path(pwqualityPath), []byte("# minlen = 8\n"), 0o644)
		os.WriteFile(f.Path("/etc/pam.d/common-password"), []byte("password requisite pam_pwquality.so retry=3\n"), 0o644)
		return "", nil
	})
	var chaged []string
	f.On("chage", func(a []string) (string, error) {
		chaged = append(chaged, a[len(a)-1])
		// Reflect the change in /etc/shadow.
		b, _ := os.ReadFile(f.Path(shadowPath))
		s := strings.Replace(string(b), a[len(a)-1]+":$6$y:20000:0:99999:7", a[len(a)-1]+":$6$y:20000:0:90:14", 1)
		os.WriteFile(f.Path(shadowPath), []byte(s), 0o640)
		return "", nil
	})
	p := New(f)
	s := json.RawMessage(`{"min_length": 12, "require_digit": true, "dictionary_check": true, "enforce_for_root": true, "max_age_days": 90, "warn_days": 14, "apply_to_existing_users": true}`)
	if r := p.Check(ctx, s); r.State != plugin.Drifted {
		t.Fatalf("check: %+v", r)
	}
	if r := p.Apply(ctx, s); r.State != plugin.OK {
		t.Fatalf("apply: %+v", r)
	}
	q, _ := os.ReadFile(f.Path(pwqualityPath))
	for _, want := range []string{"minlen = 12", "dcredit = -1", "dictcheck = 1", "\nenforce_for_root\n"} {
		if !strings.Contains(string(q), want) {
			t.Errorf("pwquality.conf lacks %q:\n%s", want, q)
		}
	}
	d, _ := os.ReadFile(f.Path(loginDefsPath))
	if !strings.Contains(string(d), "PASS_MAX_DAYS\t90") || !strings.Contains(string(d), "# PASS_MAX_DAYS\t99999") {
		t.Errorf("login.defs:\n%s", d)
	}
	if strings.Join(chaged, ",") != "mike" {
		t.Errorf("chage ran for %v, want only mike (root, system and password-less accounts are skipped)", chaged)
	}
	if !f.Ran("apt-get install -y -q --no-install-recommends cracklib-runtime") {
		t.Error("the cracklib dictionary wasn't installed")
	}
	if r := p.Remove(ctx); r.State != plugin.OK {
		t.Fatal(r)
	}
	if q, _ := os.ReadFile(f.Path(pwqualityPath)); strings.Contains(string(q), "minlen = 12") {
		t.Errorf("not removed:\n%s", q)
	}
}

func TestValidation(t *testing.T) {
	for _, bad := range []string{`{}`, `{"min_length": 3}`, `{"min_age_days": 30, "max_age_days": 10}`, `{"apply_to_existing_users": true, "min_length": 10}`} {
		if Validate(json.RawMessage(bad)) == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}
