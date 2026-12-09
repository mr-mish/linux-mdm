package repositories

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

const testKey = "-----BEGIN PGP PUBLIC KEY BLOCK-----\nmQINBF\n-----END PGP PUBLIC KEY BLOCK-----"

func write(t *testing.T, f *sys.Fake, p, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(f.Path(p)), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.Path(p), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func read(f *sys.Fake, p string) (string, bool) {
	s, ok, _ := sys.ReadFileOr(f.Path(p))
	return s, ok
}

func ubuntu(t *testing.T) *sys.Fake {
	f := sys.NewFake(t, "apt-get")
	write(t, f, "/etc/os-release", "ID=ubuntu\nID_LIKE=debian\nVERSION_CODENAME=noble\n")
	write(t, f, aptList, "# Ubuntu sources have moved to ubuntu.sources\n")
	write(t, f, aptDir+"/ubuntu.sources", "Types: deb\nURIs: http://archive.ubuntu.com/ubuntu\n")
	write(t, f, aptDir+"/google-chrome.list", "deb https://dl.google.com/linux/chrome/deb/ stable main\n")
	return f
}

func fedora(t *testing.T) *sys.Fake {
	f := sys.NewFake(t, "dnf")
	write(t, f, "/etc/os-release", "ID=fedora\nVERSION_ID=41\n")
	write(t, f, dnfDir+"/fedora.repo", "[fedora]\nmetalink=x\n")
	write(t, f, dnfDir+"/docker-ce.repo", "[docker-ce-stable]\nbaseurl=x\n")
	return f
}

func mustApply(t *testing.T, p *Plugin, s string) {
	t.Helper()
	if r := p.Apply(ctx, json.RawMessage(s)); r.State != plugin.OK {
		t.Fatalf("apply: %+v", r)
	}
	if r := p.Check(ctx, json.RawMessage(s)); r.State != plugin.OK {
		t.Fatalf("check after apply: %+v", r)
	}
}

func TestAddAptRepositoryKeepsTheRest(t *testing.T) {
	f := ubuntu(t)
	p := New(f)
	s := `{"apt": [{"name": "company", "url": "https://apt.example.com/ubuntu", "suites": "{codename} {codename}-updates", "components": "main", "key": "` + strings.ReplaceAll(testKey, "\n", `\n`) + `"}]}`
	if r := p.Check(ctx, json.RawMessage(s)); r.State != plugin.Drifted {
		t.Fatalf("check before: %+v", r)
	}
	mustApply(t, p, s)
	got, _ := read(f, aptDir+"/linux-mdm-company.sources")
	for _, want := range []string{"URIs: https://apt.example.com/ubuntu", "Suites: noble noble-updates", "Components: main", "Signed-By: /etc/apt/keyrings/linux-mdm-company.asc"} {
		if !strings.Contains(got, want) {
			t.Errorf("sources file lacks %q:\n%s", want, got)
		}
	}
	if k, _ := read(f, aptKeyDir+"/linux-mdm-company.asc"); k != testKey+"\n" {
		t.Errorf("key: %q", k)
	}
	if _, ok := read(f, aptDir+"/google-chrome.list"); !ok {
		t.Error("add mode must keep other repositories")
	}
	if !f.Ran("apt-get update") {
		t.Error("apt-get update did not run")
	}
	// A second reconcile changes nothing and doesn't refresh again.
	f.Calls = nil
	mustApply(t, p, s)
	if f.Ran("apt-get update") {
		t.Error("refreshed although nothing changed")
	}
}

func TestDeleteOneRepositoryFromTheProfile(t *testing.T) {
	f := ubuntu(t)
	p := New(f)
	mustApply(t, p, `{"apt": [
		{"name": "a", "url": "https://a.example.com", "suites": "stable", "components": "main", "key": "`+strings.ReplaceAll(testKey, "\n", `\n`)+`"},
		{"name": "b", "url": "https://b.example.com", "suites": "./"}]}`)
	mustApply(t, p, `{"apt": [{"name": "b", "url": "https://b.example.com", "suites": "./"}]}`)
	if _, ok := read(f, aptDir+"/linux-mdm-a.sources"); ok {
		t.Error("repository a is still there")
	}
	if _, ok := read(f, aptKeyDir+"/linux-mdm-a.asc"); ok {
		t.Error("key of a is still there")
	}
	if got, _ := read(f, aptDir+"/linux-mdm-b.sources"); !strings.Contains(got, "Suites: ./") || strings.Contains(got, "Components") {
		t.Errorf("flat repository:\n%s", got)
	}
}

func TestRemoveExistingRepositoryAndPutItBack(t *testing.T) {
	f := ubuntu(t)
	p := New(f)
	mustApply(t, p, `{"remove": ["google-chrome.list"]}`)
	if _, ok := read(f, aptDir+"/google-chrome.list"); ok {
		t.Fatal("google-chrome.list was not removed")
	}
	// It comes back when it leaves the list.
	mustApply(t, p, `{"remove": ["vscode*"]}`)
	if got, _ := read(f, aptDir+"/google-chrome.list"); !strings.Contains(got, "dl.google.com") {
		t.Fatalf("google-chrome.list not put back: %q", got)
	}
	// A package that reinstalls it is drift.
	mustApply(t, p, `{"remove": ["google-*"]}`)
	write(t, f, aptDir+"/google-chrome.list", "deb new\n")
	if r := p.Check(ctx, json.RawMessage(`{"remove": ["google-*"]}`)); r.State != plugin.Drifted {
		t.Fatalf("reinstalled file must drift: %+v", r)
	}
	mustApply(t, p, `{"remove": ["google-*"]}`)
	// Profile removal restores the first original.
	if r := p.Remove(ctx); r.State != plugin.OK {
		t.Fatal(r)
	}
	if got, _ := read(f, aptDir+"/google-chrome.list"); !strings.Contains(got, "dl.google.com") {
		t.Fatalf("original not restored: %q", got)
	}
}

func TestReplaceWholeListAndRestore(t *testing.T) {
	f := ubuntu(t)
	p := New(f)
	s := `{"replace_existing": true, "apt": [{"name": "mirror", "url": "https://mirror.example.com/ubuntu", "suites": "{codename}", "components": "main universe", "signed_by": "/usr/share/keyrings/ubuntu-archive-keyring.gpg"}]}`
	mustApply(t, p, s)
	entries, _ := os.ReadDir(f.Path(aptDir))
	if len(entries) != 1 || entries[0].Name() != "linux-mdm-mirror.sources" {
		t.Fatalf("sources.list.d after replace: %v", entries)
	}
	if got, _ := read(f, aptList); !strings.HasPrefix(got, header) {
		t.Errorf("sources.list: %q", got)
	}
	// A repository added later by hand is drift and goes away.
	write(t, f, aptDir+"/extra.list", "deb x y z\n")
	if r := p.Check(ctx, json.RawMessage(s)); r.State != plugin.Drifted {
		t.Fatalf("extra repo must drift: %+v", r)
	}
	mustApply(t, p, s)
	// Back to add mode: the originals come back.
	add := `{"apt": [{"name": "mirror", "url": "https://mirror.example.com/ubuntu", "suites": "{codename}", "components": "main"}]}`
	mustApply(t, p, add)
	if _, ok := read(f, aptDir+"/ubuntu.sources"); !ok {
		t.Error("ubuntu.sources not put back")
	}
	if got, _ := read(f, aptList); !strings.Contains(got, "moved to ubuntu.sources") {
		t.Errorf("sources.list not put back: %q", got)
	}
	mustApply(t, p, s)
	if r := p.Remove(ctx); r.State != plugin.OK {
		t.Fatal(r)
	}
	entries, _ = os.ReadDir(f.Path(aptDir))
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	if strings.Join(names, ",") != "extra.list,google-chrome.list,ubuntu.sources" {
		t.Errorf("after remove: %v", names)
	}
	if got, _ := read(f, aptList); !strings.Contains(got, "moved to ubuntu.sources") {
		t.Errorf("sources.list not restored: %q", got)
	}
}

func TestRejectedRepositoryIsRolledBack(t *testing.T) {
	f := ubuntu(t)
	calls := 0
	f.On("apt-get update", func([]string) (string, error) {
		calls++
		if calls == 1 {
			return "E: The repository 'https://bad.example.com noble Release' is not signed.\n", sys.Fail(100, "")
		}
		return "", nil
	})
	p := New(f)
	r := p.Apply(ctx, json.RawMessage(`{"replace_existing": true, "apt": [{"name": "bad", "url": "https://bad.example.com", "suites": "noble", "components": "main"}]}`))
	if r.State != plugin.Failed || !strings.Contains(r.Reason, "not signed") {
		t.Fatalf("apply: %+v", r)
	}
	if _, ok := read(f, aptDir+"/linux-mdm-bad.sources"); ok {
		t.Error("rejected repository left in place")
	}
	for _, n := range []string{"ubuntu.sources", "google-chrome.list"} {
		if _, ok := read(f, aptDir+"/"+n); !ok {
			t.Errorf("%s not rolled back", n)
		}
	}
	if got, _ := read(f, aptList); !strings.Contains(got, "moved to") {
		t.Errorf("sources.list not rolled back: %q", got)
	}
}

func TestDnfRepositories(t *testing.T) {
	f := fedora(t)
	p := New(f)
	s := `{"replace_existing": true,
		"apt": [{"name": "ignored", "url": "https://x.example.com", "suites": "s", "components": "main"}],
		"dnf": [
			{"id": "fedora", "metalink": "https://mirrors.fedoraproject.org/metalink?repo=fedora-$releasever&arch=$basearch", "gpgkey_url": "file:///etc/pki/rpm-gpg/RPM-GPG-KEY-fedora-$releasever-$basearch"},
			{"id": "company", "name": "Company", "baseurl": "https://rpm.example.com/$releasever/$basearch", "key": "` + strings.ReplaceAll(testKey, "\n", `\n`) + `", "options": {"priority": 10}}]}`
	mustApply(t, p, s)
	got, _ := read(f, dnfDir+"/linux-mdm-company.repo")
	for _, want := range []string{"[company]", "name=Company", "baseurl=https://rpm.example.com/$releasever/$basearch", "gpgcheck=1", "gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-linux-mdm-company", "priority=10"} {
		if !strings.Contains(got, want) {
			t.Errorf(".repo lacks %q:\n%s", want, got)
		}
	}
	if _, ok := read(f, dnfDir+"/docker-ce.repo"); ok {
		t.Error("replace must remove docker-ce.repo")
	}
	if _, ok := read(f, aptDir+"/linux-mdm-ignored.sources"); ok {
		t.Error("APT repositories written on Fedora")
	}
	if !f.Ran("dnf makecache") {
		t.Error("dnf makecache did not run")
	}
	if r := p.Remove(ctx); r.State != plugin.OK {
		t.Fatal(r)
	}
	for _, n := range []string{"fedora.repo", "docker-ce.repo"} {
		if _, ok := read(f, dnfDir+"/"+n); !ok {
			t.Errorf("%s not restored", n)
		}
	}
	if _, ok := read(f, rpmKeyDir+"/RPM-GPG-KEY-linux-mdm-company"); ok {
		t.Error("key left behind")
	}
}

func TestReplaceSkipsFamilyWithoutRepositories(t *testing.T) {
	f := fedora(t)
	p := New(f)
	s := `{"replace_existing": true, "apt": [{"name": "a", "url": "https://a.example.com", "suites": "s", "components": "main"}]}`
	mustApply(t, p, s)
	if _, ok := read(f, dnfDir+"/fedora.repo"); !ok {
		t.Fatal("a Fedora device lost its repositories to an APT-only profile")
	}
}

func TestRemoveWithNothingAppliedIsNoop(t *testing.T) {
	f := ubuntu(t)
	if r := New(f).Remove(ctx); r.State != plugin.OK || f.Ran("apt-get update") {
		t.Fatalf("remove: %+v, calls %v", r, f.Calls)
	}
	if r := New(sys.NewFake(t)).Remove(ctx); r.State != plugin.OK {
		t.Fatalf("remove on unknown distro: %+v", r)
	}
}

func TestValidate(t *testing.T) {
	bad := map[string]string{
		"replace with nothing":   `{"replace_existing": true}`,
		"bad url":                `{"apt": [{"name": "a", "url": "not a url", "suites": "s", "components": "main"}]}`,
		"no components":          `{"apt": [{"name": "a", "url": "https://a", "suites": "s"}]}`,
		"flat with components":   `{"apt": [{"name": "a", "url": "https://a", "suites": "./", "components": "main"}]}`,
		"duplicate":              `{"apt": [{"name": "a", "url": "https://a", "suites": "s", "components": "m"}, {"name": "a", "url": "https://b", "suites": "s", "components": "m"}]}`,
		"not a key":              `{"apt": [{"name": "a", "url": "https://a", "suites": "s", "components": "m", "key": "hello"}]}`,
		"dnf no url":             `{"dnf": [{"id": "a", "gpgcheck": false}]}`,
		"dnf gpgcheck no key":    `{"dnf": [{"id": "a", "baseurl": "https://a"}]}`,
		"dnf reserved option":    `{"dnf": [{"id": "a", "baseurl": "https://a", "gpgcheck": false, "options": {"baseurl": "x"}}]}`,
		"remove everything":      `{"remove": ["*"]}`,
		"remove ours":            `{"remove": ["linux-mdm-a.sources"]}`,
		"remove path":            `{"remove": ["../../etc/passwd"]}`,
		"remove with replace":    `{"replace_existing": true, "remove": ["x.list"], "apt": [{"name": "a", "url": "https://a", "suites": "s", "components": "m"}]}`,
		"newline in suites":      `{"apt": [{"name": "a", "url": "https://a", "suites": "s\nX-Evil: 1", "components": "m"}]}`,
		"newline in dnf name":    `{"dnf": [{"id": "a", "name": "x\nbaseurl=evil", "baseurl": "https://a", "gpgcheck": false}]}`,
		"upper-case apt name":    `{"apt": [{"name": "A", "url": "https://a", "suites": "s", "components": "m"}]}`,
		"signed_by and key both": `{"apt": [{"name": "a", "url": "https://a", "suites": "s", "components": "m", "signed_by": "/k", "key": "` + strings.ReplaceAll(testKey, "\n", `\n`) + `"}]}`,
	}
	for name, s := range bad {
		if err := Validate(json.RawMessage(s)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if err := Validate(json.RawMessage(`{"remove": ["google-chrome.list", "docker*"]}`)); err != nil {
		t.Error(err)
	}
}
