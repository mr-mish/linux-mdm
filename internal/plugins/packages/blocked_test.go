package packages

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/mr-mish/linux-mdm/internal/plugin"
	"github.com/mr-mish/linux-mdm/internal/sys"
)

func TestBlockedRemovesInstalled(t *testing.T) {
	f := sys.NewFake(t, "dpkg-query", "apt-get")
	os.MkdirAll(filepath.Join(f.Root, "etc"), 0o755)
	os.WriteFile(filepath.Join(f.Root, "etc/os-release"), []byte("ID=debian\n"), 0o644)
	installed := map[string]bool{"telnet": true, "nmap": false}
	f.On("dpkg-query", func(a []string) (string, error) {
		if installed[a[len(a)-1]] {
			return "install ok installed", nil
		}
		return "", sys.Fail(1, "no")
	})
	f.On("apt-get remove", func(a []string) (string, error) {
		for _, n := range a[3:] {
			installed[n] = false
		}
		return "", nil
	})
	p := NewBlocked(f)
	s := json.RawMessage(`{"blocked": ["telnet", "nmap"], "by_family": {"fedora": ["telnet-server"]}}`)
	if r := p.Check(context.Background(), s); r.State != plugin.Drifted {
		t.Fatalf("check: %+v", r)
	}
	if r := p.Apply(context.Background(), s); r.State != plugin.OK {
		t.Fatalf("apply: %+v", r)
	}
	if !f.Ran("apt-get remove -y -q telnet") {
		t.Fatal(f.Calls)
	}
}
