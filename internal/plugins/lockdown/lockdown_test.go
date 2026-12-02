package lockdown

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/mr-mish/linux-mdm/internal/plugin"
	"github.com/mr-mish/linux-mdm/internal/sys"
)

var ctx = context.Background()

func TestLockdown(t *testing.T) {
	f := sys.NewFake(t, "gnome-shell", "dconf")
	f.On("dconf update", func([]string) (string, error) {
		return "", os.WriteFile(f.Path("/etc/dconf/db/local"), nil, 0o644)
	})
	p := New(f)
	s := json.RawMessage(`{"disable_usb_automount": true, "disable_camera": true, "disable_printing": false}`)
	if r := p.Check(ctx, s); r.State != plugin.Drifted {
		t.Fatalf("check: %+v", r)
	}
	if r := p.Apply(ctx, s); r.State != plugin.OK {
		t.Fatalf("apply: %+v", r)
	}
	kf, _ := os.ReadFile(f.Path(keyfilePath))
	locks, _ := os.ReadFile(f.Path(locksPath))
	for _, want := range []string{"[org/gnome/desktop/media-handling]\nautomount=false\nautomount-open=false\nautorun-never=true", "[org/gnome/desktop/privacy]\ndisable-camera=true"} {
		if !strings.Contains(string(kf), want) {
			t.Errorf("keyfile lacks %q:\n%s", want, kf)
		}
	}
	if strings.Contains(string(kf), "printing") || !strings.Contains(string(locks), "/org/gnome/desktop/privacy/disable-camera\n") {
		t.Errorf("keyfile:\n%s\nlocks:\n%s", kf, locks)
	}
	// A user edits the system file: drift.
	os.WriteFile(f.Path(keyfilePath), []byte("tampered"), 0o644)
	if r := p.Check(ctx, s); r.State != plugin.Drifted {
		t.Fatalf("tampered: %+v", r)
	}
	if r := New(sys.NewFake(t)).Check(ctx, s); r.State != plugin.Unsupported {
		t.Fatalf("no GNOME: %+v", r)
	}
	if r := p.Remove(ctx); r.State != plugin.OK {
		t.Fatal(r)
	}
}
