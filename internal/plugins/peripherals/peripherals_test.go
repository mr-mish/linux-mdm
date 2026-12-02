package peripherals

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

func TestBlockAndUnload(t *testing.T) {
	f := sys.NewFake(t, "modprobe", "systemctl")
	os.MkdirAll(f.Path("/run/systemd/system"), 0o755)
	os.MkdirAll(filepath.Join(f.Root, "proc"), 0o755)
	mods := filepath.Join(f.Root, "proc/modules")
	os.WriteFile(mods, []byte("usb_storage 81920 0 - Live 0x0\nuas 32768 0 - Live 0x0\next4 1 1 - Live 0x0\n"), 0o644)
	f.On("modprobe -r", func(args []string) (string, error) {
		b, _ := os.ReadFile(mods)
		var keep []string
		for _, l := range strings.Split(string(b), "\n") {
			if !strings.HasPrefix(l, args[1]+" ") {
				keep = append(keep, l)
			}
		}
		os.WriteFile(mods, []byte(strings.Join(keep, "\n")), 0o644)
		return "", nil
	})
	f.On("systemctl is-active", func([]string) (string, error) { return "inactive\n", sys.Fail(3, "inactive") })
	p := New(f)
	s := json.RawMessage(`{"block_usb_storage": true, "block_bluetooth": true, "block_webcam": false}`)
	if r := p.Check(ctx, s); r.State != plugin.Drifted {
		t.Fatalf("check: %+v", r)
	}
	if r := p.Apply(ctx, s); r.State != plugin.OK {
		t.Fatalf("apply: %+v", r)
	}
	conf, _ := os.ReadFile(f.Path(confPath))
	for _, want := range []string{"install usb_storage /bin/false", "blacklist uas", "install btusb /bin/false"} {
		if !strings.Contains(string(conf), want) {
			t.Errorf("conf lacks %q:\n%s", want, conf)
		}
	}
	if strings.Contains(string(conf), "uvcvideo") {
		t.Error("webcam blocked although false")
	}
	if !f.Ran("systemctl disable --now bluetooth.service") || !f.Ran("modprobe -r usb_storage") {
		t.Errorf("calls: %v", f.Calls)
	}
	if r := p.Remove(ctx); r.State != plugin.OK {
		t.Fatal(r)
	}
	if _, err := os.Stat(f.Path(confPath)); !os.IsNotExist(err) {
		t.Fatal("conf not removed")
	}
}

func TestModuleInUseIsReported(t *testing.T) {
	f := sys.NewFake(t, "modprobe")
	os.MkdirAll(filepath.Join(f.Root, "proc"), 0o755)
	os.WriteFile(filepath.Join(f.Root, "proc/modules"), []byte("usb_storage 81920 1 - Live 0x0\n"), 0o644)
	f.On("modprobe -r", func([]string) (string, error) { return "", sys.Fail(1, "in use") })
	r := New(f).Apply(ctx, json.RawMessage(`{"block_usb_storage": true}`))
	if r.State != plugin.Drifted || !strings.Contains(r.Reason, "still loaded: usb_storage") {
		t.Fatalf("%+v", r)
	}
}
