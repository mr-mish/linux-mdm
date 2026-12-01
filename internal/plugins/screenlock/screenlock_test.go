package screenlock

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mr-mish/linux-mdm/internal/plugin"
	"github.com/mr-mish/linux-mdm/internal/sys"
)

var ctx = context.Background()

func gnomeHost(t *testing.T) *sys.Fake {
	f := sys.NewFake(t, "gnome-shell", "dconf")
	f.On("dconf update", func([]string) (string, error) {
		// Simulate compiling the database.
		p := filepath.Join(f.Root, dbPath)
		os.MkdirAll(filepath.Dir(p), 0o755)
		return "", os.WriteFile(p, []byte("gvdb"), 0o644)
	})
	return f
}

func TestApplyAndCheck(t *testing.T) {
	f := gnomeHost(t)
	p := New(f)
	s := json.RawMessage(`{"idle_delay_seconds":600}`)
	if r := p.Check(ctx, s); r.State != plugin.Drifted {
		t.Fatalf("check: %+v", r)
	}
	if r := p.Apply(ctx, s); r.State != plugin.OK {
		t.Fatalf("apply: %+v", r)
	}
	kf, _ := os.ReadFile(filepath.Join(f.Root, keyfilePath))
	if !strings.Contains(string(kf), "idle-delay=uint32 600") || !strings.Contains(string(kf), "lock-enabled=true") {
		t.Fatalf("keyfile:\n%s", kf)
	}
	prof, _ := os.ReadFile(filepath.Join(f.Root, profilePath))
	if string(prof) != "user-db:user\nsystem-db:local\n" {
		t.Fatalf("profile: %q", prof)
	}

	// Someone edits the keyfile: drift.
	time.Sleep(10 * time.Millisecond)
	os.WriteFile(filepath.Join(f.Root, keyfilePath), []byte("idle-delay=uint32 0\n"), 0o644)
	if r := p.Check(ctx, s); r.State != plugin.Drifted {
		t.Fatalf("after tamper: %+v", r)
	}
}

func TestKeepsExistingSystemDBs(t *testing.T) {
	f := gnomeHost(t)
	p := filepath.Join(f.Root, profilePath)
	os.MkdirAll(filepath.Dir(p), 0o755)
	os.WriteFile(p, []byte("user-db:user\nsystem-db:site\n"), 0o644)
	if r := New(f).Apply(ctx, json.RawMessage(`{}`)); r.State != plugin.OK {
		t.Fatalf("%+v", r)
	}
	got, _ := os.ReadFile(p)
	if string(got) != "user-db:user\nsystem-db:local\nsystem-db:site\n" {
		t.Fatalf("profile: %q", got)
	}
}

func TestNoGnomeIsUnsupported(t *testing.T) {
	f := sys.NewFake(t, "dconf") // e.g. Raspberry Pi OS Lite
	p := New(f)
	if r := p.Check(ctx, json.RawMessage(`{}`)); r.State != plugin.Unsupported {
		t.Fatalf("%+v", r)
	}
	if r := p.Apply(ctx, json.RawMessage(`{}`)); r.State != plugin.Unsupported || len(f.Calls) != 0 {
		t.Fatalf("%+v %v", r, f.Calls)
	}
}

func TestValidation(t *testing.T) {
	for _, s := range []string{`{"idle_delay_seconds":0}`, `{"idle_delay_seconds":99999}`, `{"idle":5}`} {
		if r := New(gnomeHost(t)).Check(ctx, json.RawMessage(s)); r.State != plugin.Failed {
			t.Errorf("%s: %+v", s, r)
		}
	}
}
