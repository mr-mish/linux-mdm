package packages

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

func host(t *testing.T, osRelease string, cmds ...string) *sys.Fake {
	f := sys.NewFake(t, cmds...)
	os.MkdirAll(filepath.Join(f.Root, "etc"), 0o755)
	os.WriteFile(filepath.Join(f.Root, "etc/os-release"), []byte(osRelease), 0o644)
	return f
}

func TestAptInstallsMissing(t *testing.T) {
	f := host(t, "ID=ubuntu\nID_LIKE=debian\n", "dpkg-query", "apt-get")
	installed := map[string]bool{"curl": true}
	f.On("dpkg-query", func(a []string) (string, error) {
		if installed[a[len(a)-1]] {
			return "install ok installed", nil
		}
		return "", sys.Fail(1, "no packages found")
	})
	f.On("apt-get install", func(a []string) (string, error) {
		for _, n := range a[4:] {
			installed[n] = true
		}
		return "", nil
	})
	p := New(f)
	s := json.RawMessage(`{"required":["curl","git"],"by_family":{"debian":["openssh-server"],"fedora":["openssh-server-x"]}}`)
	r := p.Check(context.Background(), s)
	if r.State != plugin.Drifted || !strings.Contains(r.Reason, "git, openssh-server") {
		t.Fatalf("check: %+v", r)
	}
	if r := p.Apply(context.Background(), s); r.State != plugin.OK {
		t.Fatalf("apply: %+v", r)
	}
	if !f.Ran("apt-get install -y -q --no-install-recommends git openssh-server") {
		t.Fatalf("calls: %v", f.Calls)
	}
}

func TestAptRefreshesListsOnFailure(t *testing.T) {
	f := host(t, "ID=debian\n", "dpkg-query", "apt-get")
	updated := false
	f.On("dpkg-query", func([]string) (string, error) { return "", sys.Fail(1, "") })
	f.On("apt-get update", func([]string) (string, error) { updated = true; return "", nil })
	f.On("apt-get install", func([]string) (string, error) {
		if !updated {
			return "", sys.Fail(100, "Unable to locate package git")
		}
		return "", nil
	})
	New(f).Apply(context.Background(), json.RawMessage(`{"required":["git"]}`))
	if !updated || strings.Count(strings.Join(f.Calls, "\n"), "apt-get install") != 2 {
		t.Fatalf("calls: %v", f.Calls)
	}
}

func TestDnf(t *testing.T) {
	f := host(t, "ID=fedora\n", "rpm", "dnf")
	f.On("rpm -q", func([]string) (string, error) { return "", sys.Fail(1, "not installed") })
	New(f).Apply(context.Background(), json.RawMessage(`{"required":["git"]}`))
	if !f.Ran("dnf install -y -q git") {
		t.Fatalf("calls: %v", f.Calls)
	}
}

func TestRejectsBadInput(t *testing.T) {
	f := host(t, "ID=debian\n", "dpkg-query", "apt-get")
	for _, s := range []string{`{"required":["git; rm -rf /"]}`, `{"require":["git"]}`} {
		if r := New(f).Check(context.Background(), json.RawMessage(s)); r.State != plugin.Failed {
			t.Errorf("%s: %+v", s, r)
		}
	}
}

func TestUnsupportedDistro(t *testing.T) {
	f := host(t, "ID=arch\n", "pacman")
	if r := New(f).Check(context.Background(), json.RawMessage(`{"required":["git"]}`)); r.State != plugin.Unsupported {
		t.Fatalf("%+v", r)
	}
}
