package custom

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

func read(t *testing.T, f *sys.Fake, p string) string {
	t.Helper()
	b, err := os.ReadFile(f.Path(p))
	if err != nil {
		return "<missing>"
	}
	return string(b)
}

func write(t *testing.T, f *sys.Fake, p, content string) {
	t.Helper()
	os.MkdirAll(f.Path(p[:strings.LastIndex(p, "/")]), 0o755)
	if err := os.WriteFile(f.Path(p), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func apply(t *testing.T, p *Plugin, s string) {
	t.Helper()
	if r := p.Apply(ctx, json.RawMessage(s)); r.State != plugin.OK {
		t.Fatalf("apply %s: %+v", s, r)
	}
	if r := p.Check(ctx, json.RawMessage(s)); r.State != plugin.OK {
		t.Fatalf("check after apply: %+v", r)
	}
}

func TestFilesAndKeysComeBack(t *testing.T) {
	f := sys.NewFake(t)
	logind := "# logind\n[Login]\n#HandleLidSwitch=suspend\nKillUserProcesses=no\n"
	write(t, f, "/etc/systemd/logind.conf", logind)
	write(t, f, "/etc/motd.custom", "original\n")
	p := New(f)

	s := `{"files": [{"path": "/etc/profile.d/company.sh", "content": "export COMPANY=Example\n", "mode": "0755"},
	                 {"path": "/etc/motd.custom", "content": "managed\n"}],
	       "keys": [{"path": "/etc/systemd/logind.conf", "section": "Login", "key": "HandleLidSwitch", "value": "lock"},
	                {"path": "/etc/systemd/logind.conf", "section": "Login", "key": "KillUserProcesses", "value": "yes"},
	                {"path": "/etc/environment.d/50-company.conf", "key": "COMPANY", "value": "Example"}],
	       "firefox_policies": "{\"DisableTelemetry\": true}",
	       "chrome_policies": "{\"MetricsReportingEnabled\": false}"}`
	if r := p.Check(ctx, json.RawMessage(s)); r.State != plugin.Drifted {
		t.Fatalf("check before apply: %+v", r)
	}
	apply(t, p, s)

	if got := read(t, f, "/etc/systemd/logind.conf"); got != "# logind\n[Login]\n#HandleLidSwitch=suspend\nKillUserProcesses=yes\nHandleLidSwitch=lock\n" {
		t.Errorf("logind.conf:\n%s", got)
	}
	if st, _ := os.Stat(f.Path("/etc/profile.d/company.sh")); st == nil || st.Mode().Perm() != 0o755 {
		t.Errorf("company.sh mode: %v", st)
	}
	if got := read(t, f, firefoxFile); !strings.Contains(got, `"policies": {`) || !strings.Contains(got, `"DisableTelemetry": true`) {
		t.Errorf("firefox:\n%s", got)
	}
	for _, c := range chromeFiles {
		if got := read(t, f, c); !strings.Contains(got, `"MetricsReportingEnabled": false`) {
			t.Errorf("%s:\n%s", c, got)
		}
	}

	// A user edit is drift and gets fixed.
	write(t, f, "/etc/systemd/logind.conf", strings.Replace(read(t, f, "/etc/systemd/logind.conf"), "=lock", "=ignore", 1))
	if r := p.Check(ctx, json.RawMessage(s)); r.State != plugin.Drifted {
		t.Fatalf("edited key not noticed: %+v", r)
	}
	apply(t, p, s)

	// Dropping a key and a file from the profile puts them back.
	s2 := `{"files": [{"path": "/etc/profile.d/company.sh", "content": "export COMPANY=Example\n", "mode": "0755"}],
	        "keys": [{"path": "/etc/systemd/logind.conf", "section": "Login", "key": "HandleLidSwitch", "value": "lock"}]}`
	if r := p.Check(ctx, json.RawMessage(s2)); r.State != plugin.Drifted {
		t.Fatalf("removed entries not noticed: %+v", r)
	}
	apply(t, p, s2)
	if got := read(t, f, "/etc/motd.custom"); got != "original\n" {
		t.Errorf("motd.custom not put back: %q", got)
	}
	if got := read(t, f, "/etc/systemd/logind.conf"); got != "# logind\n[Login]\n#HandleLidSwitch=suspend\nKillUserProcesses=no\nHandleLidSwitch=lock\n" {
		t.Errorf("KillUserProcesses not put back:\n%s", got)
	}
	for _, gone := range append([]string{firefoxFile, "/etc/environment.d/50-company.conf"}, chromeFiles...) {
		if got := read(t, f, gone); got != "<missing>" {
			t.Errorf("%s left behind: %q", gone, got)
		}
	}

	// Removing the domain puts everything back.
	if r := p.Remove(ctx); r.State != plugin.OK {
		t.Fatal(r)
	}
	if got := read(t, f, "/etc/systemd/logind.conf"); got != logind {
		t.Errorf("logind.conf not restored:\n%s", got)
	}
	if got := read(t, f, "/etc/profile.d/company.sh"); got != "<missing>" {
		t.Errorf("company.sh left behind")
	}
	if o, _ := p.load(); len(o.Files)+len(o.Keys)+len(o.Created) != 0 {
		t.Errorf("originals not cleared: %+v", o)
	}
}

func TestDconfKeys(t *testing.T) {
	f := sys.NewFake(t, "gnome-shell", "dconf")
	f.On("dconf update", func([]string) (string, error) {
		os.MkdirAll(f.Path("/etc/dconf/db"), 0o755)
		return "", os.WriteFile(f.Path("/etc/dconf/db/local"), nil, 0o644)
	})
	p := New(f)
	apply(t, p, `{"dconf": [{"key": "/org/gnome/desktop/interface/clock-format", "value": "'24h'", "lock": true},
	                        {"key": "/org/gnome/desktop/interface/show-battery-percentage", "value": "true"}]}`)
	if got := read(t, f, dconfKeyfile); !strings.Contains(got, "[org/gnome/desktop/interface]\nclock-format='24h'\nshow-battery-percentage=true\n") {
		t.Errorf("keyfile:\n%s", got)
	}
	if got := read(t, f, dconfLocks); !strings.Contains(got, "/org/gnome/desktop/interface/clock-format\n") || strings.Contains(got, "battery") {
		t.Errorf("locks:\n%s", got)
	}
	apply(t, p, `{"dconf": [{"key": "/org/gnome/desktop/interface/clock-format", "value": "'12h'"}]}`)
	if got := read(t, f, dconfLocks); got != "<missing>" {
		t.Errorf("lock file left after unlocking: %q", got)
	}
	if r := p.Remove(ctx); r.State != plugin.OK || read(t, f, dconfKeyfile) != "<missing>" {
		t.Fatalf("remove: %+v", r)
	}

	// Without GNOME, dconf keys are skipped, not failed.
	r := New(sys.NewFake(t)).Apply(ctx, json.RawMessage(`{"dconf": [{"key": "/org/gnome/a/b", "value": "1"}]}`))
	if r.State != plugin.OK || !strings.Contains(r.Reason, "skipped") {
		t.Fatalf("no GNOME: %+v", r)
	}
}

func TestValidate(t *testing.T) {
	bad := map[string]string{
		`{}`: "at least one",
		`{"files": [{"path": "etc/x", "content": ""}]}`:                                                          "full path",
		`{"files": [{"path": "/etc/../x", "content": ""}]}`:                                                      "full path",
		`{"files": [{"path": "/proc/sys/x", "content": ""}]}`:                                                    "off limits",
		`{"files": [{"path": "/var/lib/linux-mdm/identity.json", "content": ""}]}`:                               "off limits",
		`{"files": [{"path": "/etc/x", "content": "", "mode": "rw"}]}`:                                           "octal",
		`{"files": [{"path": "/etc/x", "content": ""}, {"path": "/etc/x", "content": ""}]}`:                      "twice",
		`{"files": [{"path": "/etc/firefox/policies/policies.json", "content": "{}"}]}`:                          "browser",
		`{"files": [{"path": "/etc/x", "content": ""}], "keys": [{"path": "/etc/x", "key": "a", "value": "b"}]}`: "whole file",
		`{"keys": [{"path": "/etc/x", "key": "a b", "value": "b"}]}`:                                             "key name",
		`{"keys": [{"path": "/etc/x", "key": "a", "value": "b\nc"}]}`:                                            "single line",
		`{"dconf": [{"key": "clock-format", "value": "'24h'"}]}`:                                                 "full key path",
		`{"dconf": [{"key": "/org/gnome/a/b", "value": ""}]}`:                                                    "required",
		`{"firefox_policies": "[1]"}`:                                                                            "JSON object",
		`{"chrome_policies": "{nope"}`:                                                                           "JSON object",
		`{"nope": 1}`:                                                                                            "unknown",
	}
	for s, want := range bad {
		if err := Validate(json.RawMessage(s)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: got %v, want %q", s, err, want)
		}
	}
	// A full {"policies": ...} document is accepted as is.
	c, err := policyJSON("", `{"policies": {"DisableTelemetry": true}}`, true)
	if err != nil || strings.Count(c, "policies") != 1 {
		t.Fatalf("%q %v", c, err)
	}
}

func TestINI(t *testing.T) {
	cases := []struct{ in, section, key, value, want string }{
		{"", "", "A", "1", "A=1\n"},
		{"", "S", "A", "1", "[S]\nA=1\n"},
		{"# top\n[S]\nB=2\n", "", "A", "1", "# top\nA=1\n[S]\nB=2\n"},
		{"[S]\nA = 0\n\n[T]\nA=9\n", "S", "A", "1", "[S]\nA=1\n\n[T]\nA=9\n"},
		{"[S]\nB=2\n\n[T]\n", "S", "A", "1", "[S]\nB=2\nA=1\n\n[T]\n"},
		{"[S]\nB=2", "T", "A", "1", "[S]\nB=2\n\n[T]\nA=1\n"},
	}
	for _, c := range cases {
		if got := setKey(c.in, c.section, c.key, c.value); got != c.want {
			t.Errorf("setKey(%q, %q, %q):\n%q\nwant\n%q", c.in, c.section, c.key, got, c.want)
		}
		if v, ok := getKey(c.want, c.section, c.key); !ok || v != c.value {
			t.Errorf("getKey(%q) = %q %v", c.want, v, ok)
		}
	}
	if got := delKey("[S]\nA=1\nB=2\n[T]\nA=3\n", "S", "A"); got != "[S]\nB=2\n[T]\nA=3\n" {
		t.Errorf("delKey: %q", got)
	}
}
