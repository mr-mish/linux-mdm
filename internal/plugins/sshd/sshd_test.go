package sshd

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

// sshdHost simulates sshd -T by reading drop-ins in order, first value wins.
func sshdHost(t *testing.T, extraDropIns map[string]string) *sys.Fake {
	f := sys.NewFake(t, "sshd", "systemctl")
	os.MkdirAll(filepath.Join(f.Root, "etc/ssh/sshd_config.d"), 0o755)
	os.WriteFile(filepath.Join(f.Root, mainConfig), []byte("Include /etc/ssh/sshd_config.d/*.conf\nPasswordAuthentication yes\n"), 0o644)
	for name, c := range extraDropIns {
		os.WriteFile(filepath.Join(f.Root, "etc/ssh/sshd_config.d", name), []byte(c), 0o644)
	}
	f.On("sshd -T", func([]string) (string, error) {
		eff := map[string]string{"passwordauthentication": "yes", "permitrootlogin": "prohibit-password", "kbdinteractiveauthentication": "no", "x11forwarding": "no", "maxauthtries": "6"}
		set := map[string]bool{}
		files, _ := filepath.Glob(filepath.Join(f.Root, "etc/ssh/sshd_config.d/*.conf"))
		for _, file := range files {
			b, _ := os.ReadFile(file)
			for _, line := range strings.Split(string(b), "\n") {
				k, v, ok := strings.Cut(strings.TrimSpace(line), " ")
				if !ok || strings.HasPrefix(k, "#") {
					continue
				}
				k = strings.ToLower(k)
				if !set[k] {
					eff[k], set[k] = v, true
				}
			}
		}
		var out strings.Builder
		for k, v := range eff {
			out.WriteString(k + " " + v + "\n")
		}
		return out.String(), nil
	})
	return f
}

func TestApply(t *testing.T) {
	f := sshdHost(t, map[string]string{"50-cloud-init.conf": "PasswordAuthentication yes\n"})
	p := New(f)
	s := json.RawMessage(`{"permit_root_login":"no","password_authentication":false}`)
	if r := p.Check(ctx, s); r.State != plugin.Drifted {
		t.Fatalf("check: %+v", r)
	}
	if r := p.Apply(ctx, s); r.State != plugin.OK {
		t.Fatalf("apply: %+v", r)
	}
	if !f.Ran("sshd -t") || !f.Ran("systemctl reload-or-restart ssh.service") {
		t.Fatalf("calls: %v", f.Calls)
	}
	b, _ := os.ReadFile(filepath.Join(f.Root, dropIn))
	if !strings.Contains(string(b), "PasswordAuthentication no\nKbdInteractiveAuthentication no") {
		t.Fatalf("drop-in:\n%s", b)
	}
}

func TestOverriddenByEarlierDropIn(t *testing.T) {
	f := sshdHost(t, map[string]string{"00-aaa-local.conf": "PermitRootLogin yes\n"})
	p := New(f)
	r := p.Apply(ctx, json.RawMessage(`{"permit_root_login":"no"}`))
	if r.State != plugin.Drifted || !strings.Contains(r.Reason, "overrides") {
		t.Fatalf("%+v", r)
	}
}

func TestRollbackOnInvalidConfig(t *testing.T) {
	f := sshdHost(t, nil)
	f.On("sshd -t", func([]string) (string, error) { return "", sys.Fail(255, "Bad configuration option") })
	r := New(f).Apply(ctx, json.RawMessage(`{"permit_root_login":"no"}`))
	if r.State != plugin.Failed || !strings.Contains(r.Reason, "rolled back") {
		t.Fatalf("%+v", r)
	}
	if _, err := os.Stat(filepath.Join(f.Root, dropIn)); !os.IsNotExist(err) {
		t.Fatal("invalid drop-in left in place")
	}
	if f.Ran("systemctl") {
		t.Fatal("reloaded sshd with invalid config")
	}
}

func TestNoSSHServer(t *testing.T) {
	f := sys.NewFake(t)
	if r := New(f).Check(ctx, json.RawMessage(`{"permit_root_login":"no"}`)); r.State != plugin.Unsupported {
		t.Fatalf("%+v", r)
	}
}

func TestMissingInclude(t *testing.T) {
	f := sshdHost(t, nil)
	os.WriteFile(filepath.Join(f.Root, mainConfig), []byte("PasswordAuthentication yes\n"), 0o644)
	if r := New(f).Check(ctx, json.RawMessage(`{"permit_root_login":"no"}`)); r.State != plugin.Failed {
		t.Fatalf("%+v", r)
	}
}
