package banner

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

func TestBannerEverywhereAndRestore(t *testing.T) {
	f := sys.NewFake(t, "sshd", "systemctl", "gnome-shell", "dconf")
	os.MkdirAll(f.Path("/etc"), 0o755)
	os.WriteFile(f.Path(issue), []byte("Ubuntu 24.04 \\n \\l\n"), 0o644)
	f.On("dconf update", func([]string) (string, error) {
		os.MkdirAll(f.Path("/etc/dconf/db"), 0o755)
		return "", os.WriteFile(f.Path("/etc/dconf/db/gdm"), nil, 0o644)
	})
	p := New(f)
	s := json.RawMessage(`{"message": "Authorized use only.\nC:\\ is not here.", "console": true, "ssh": true, "gnome_login": true, "after_login": true}`)
	if r := p.Check(ctx, s); r.State != plugin.Drifted {
		t.Fatalf("check: %+v", r)
	}
	if r := p.Apply(ctx, s); r.State != plugin.OK {
		t.Fatalf("apply: %+v", r)
	}
	b, _ := os.ReadFile(f.Path(issue))
	if !strings.Contains(string(b), `C:\\ is not here.`) {
		t.Errorf("/etc/issue must escape backslashes:\n%s", b)
	}
	b, _ = os.ReadFile(f.Path(sshDropIn))
	if !strings.Contains(string(b), "Banner /etc/issue.net") || !f.Ran("sshd -t") {
		t.Errorf("ssh drop-in:\n%s", b)
	}
	b, _ = os.ReadFile(f.Path(gdmKeyfile))
	if !strings.Contains(string(b), `banner-message-text='Authorized use only.\nC:\\ is not here.'`) {
		t.Errorf("gdm keyfile:\n%s", b)
	}
	b, _ = os.ReadFile(f.Path("/etc/dconf/profile/gdm"))
	if !strings.HasPrefix(string(b), "user-db:user\nsystem-db:gdm\n") {
		t.Errorf("gdm profile:\n%s", b)
	}
	if r := p.Remove(ctx); r.State != plugin.OK {
		t.Fatal(r)
	}
	if b, _ := os.ReadFile(f.Path(issue)); string(b) != "Ubuntu 24.04 \\n \\l\n" {
		t.Errorf("issue not restored: %q", b)
	}
	for _, gone := range []string{sshDropIn, gdmKeyfile} {
		if _, err := os.Stat(filepath.Join(f.Root, gone)); !os.IsNotExist(err) {
			t.Errorf("%s left behind", gone)
		}
	}
}

func TestSkipsWhatTheDeviceLacks(t *testing.T) {
	f := sys.NewFake(t)
	r := New(f).Apply(ctx, json.RawMessage(`{"message": "hi", "ssh": true, "gnome_login": true, "console": true}`))
	if r.State != plugin.OK || !strings.Contains(r.Reason, "no SSH server") || !strings.Contains(r.Reason, "no GNOME") {
		t.Fatalf("%+v", r)
	}
	if Validate(json.RawMessage(`{"message": "hi"}`)) == nil || Validate(json.RawMessage(`{"message": " ", "console": true}`)) == nil {
		t.Fatal("invalid banner accepted")
	}
}
