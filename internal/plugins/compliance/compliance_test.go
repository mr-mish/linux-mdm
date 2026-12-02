package compliance

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/mr-mish/linux-mdm/internal/plugin"
	"github.com/mr-mish/linux-mdm/internal/sys"
)

var ctx = context.Background()

func TestEncryption(t *testing.T) {
	for _, c := range []struct {
		types string
		want  plugin.State
	}{{"lvm\ncrypt\npart\ndisk\n", plugin.OK}, {"part\ndisk\n", plugin.Drifted}} {
		f := sys.NewFake(t, "lsblk", "findmnt")
		f.On("findmnt", func([]string) (string, error) { return "/dev/mapper/vg-root\n", nil })
		f.On("lsblk", func([]string) (string, error) { return c.types, nil })
		p := NewEncryption(f)
		s := json.RawMessage(`{"require_root_encrypted": true}`)
		if r := p.Apply(ctx, s); r.State != c.want {
			t.Errorf("%q: %+v", c.types, r)
		}
		if p.StatusItems(ctx)["disk.root_encrypted"] != (c.want == plugin.OK) {
			t.Errorf("status item: %v", p.StatusItems(ctx))
		}
	}
}

func TestSELinuxPermissiveIsFixed(t *testing.T) {
	f := sys.NewFake(t, "getenforce", "setenforce")
	mode := "Permissive"
	f.On("getenforce", func([]string) (string, error) { return mode + "\n", nil })
	f.On("setenforce", func([]string) (string, error) { mode = "Enforcing"; return "", nil })
	os.MkdirAll(filepath.Dir(f.Path(selinuxConfig)), 0o755)
	os.WriteFile(f.Path(selinuxConfig), []byte("# comment\nSELINUX=permissive\nSELINUXTYPE=targeted\n"), 0o644)
	p := NewMAC(f)
	s := json.RawMessage(`{"require_enforcing": true}`)
	if r := p.Check(ctx, s); r.State != plugin.Drifted {
		t.Fatalf("check: %+v", r)
	}
	if r := p.Apply(ctx, s); r.State != plugin.OK {
		t.Fatalf("apply: %+v", r)
	}
	if b, _ := os.ReadFile(f.Path(selinuxConfig)); string(b) != "# comment\nSELINUX=enforcing\nSELINUXTYPE=targeted\n" {
		t.Fatalf("config: %q", b)
	}
}

func TestAppArmorDisabledIsReported(t *testing.T) {
	f := sys.NewFake(t)
	os.MkdirAll(f.Path("/sys/module/apparmor/parameters"), 0o755)
	os.WriteFile(f.Path("/sys/module/apparmor/parameters/enabled"), []byte("N\n"), 0o644)
	r := NewMAC(f).Apply(ctx, json.RawMessage(`{"require_enforcing": true}`))
	if r.State != plugin.Drifted {
		t.Fatalf("%+v", r)
	}
}
