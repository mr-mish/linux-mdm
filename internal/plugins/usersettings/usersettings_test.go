package usersettings

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"syscall"
	"testing"

	"github.com/mr-mish/linux-mdm/internal/plugin"
	"github.com/mr-mish/linux-mdm/internal/sys"
)

var ctx = context.Background()

// setup makes /etc/passwd with two people, a system account and a
// nologin account, and their homes.
func setup(t *testing.T) *sys.Fake {
	t.Helper()
	f := sys.NewFake(t, "runuser")
	os.MkdirAll(f.Path("/etc"), 0o755)
	passwd := "root:x:0:0:root:/root:/bin/bash\n" +
		"daemon:x:1:1::/usr/sbin:/usr/sbin/nologin\n" +
		"ana:x:1000:1000:Ana:/home/ana:/bin/bash\n" +
		"ben:x:1001:1001:Ben:/home/ben:/usr/bin/zsh\n" +
		"svc:x:1002:1002::/home/svc:/usr/sbin/nologin\n" +
		"gone:x:1003:1003::/home/gone:/bin/bash\n"
	if err := os.WriteFile(f.Path("/etc/passwd"), []byte(passwd), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, h := range []string{"/root", "/home/ana", "/home/ben", "/home/svc"} {
		os.MkdirAll(f.Path(h), 0o755)
	}
	return f
}

// Without root the agent can't give files away; ownership is checked
// only when the tests run as root.
func init() {
	if os.Geteuid() != 0 {
		fchown = func(int, int, int) error { return nil }
	}
}

func read(f *sys.Fake, p string) string {
	b, err := os.ReadFile(f.Path(p))
	if err != nil {
		return "<missing>"
	}
	return string(b)
}

func TestValidate(t *testing.T) {
	for _, bad := range []string{
		`{}`,
		`{"files": [{"path": "/etc/passwd", "content": "x"}]}`,
		`{"files": [{"path": "../other/.bashrc", "content": "x"}]}`,
		`{"files": [{"path": "..", "content": "x"}]}`,
		`{"files": [{"path": "a/../../b", "content": "x"}]}`,
		`{"files": [{"path": "a", "mode": "rwx"}]}`,
		`{"files": [{"path": "a"}, {"path": "~/a"}]}`,
		`{"dconf": [{"key": "color-scheme", "value": "'dark'"}]}`,
		`{"dconf": [{"key": "/org/gnome/x", "value": "a\nb"}]}`,
	} {
		if Validate(json.RawMessage(bad)) == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	if err := Validate(json.RawMessage(`{"files": [{"path": "~/.config/app.conf", "content": "x", "mode": "0600"}],
		"dconf": [{"key": "/org/gnome/desktop/interface/color-scheme", "value": "'prefer-dark'"}]}`)); err != nil {
		t.Fatal(err)
	}
}

func TestFilesInEveryHome(t *testing.T) {
	f := setup(t)
	os.MkdirAll(f.Path("/home/ben/.config"), 0o755)
	os.WriteFile(f.Path("/home/ben/.config/app.conf"), []byte("ben's own\n"), 0o600)
	p := New(f)

	s := `{"files": [{"path": ".config/app.conf", "content": "managed\n", "enforce": true},
	                 {"path": ".config/autostart/chat.desktop", "content": "[Desktop Entry]\n"}]}`
	if r := p.Check(ctx, json.RawMessage(s)); r.State != plugin.Drifted {
		t.Fatalf("check before apply: %+v", r)
	}
	if r := p.Apply(ctx, json.RawMessage(s)); r.State != plugin.OK {
		t.Fatalf("apply: %+v", r)
	}
	for _, h := range []string{"/home/ana", "/home/ben"} {
		if got := read(f, h+"/.config/app.conf"); got != "managed\n" {
			t.Errorf("%s app.conf = %q", h, got)
		}
		if got := read(f, h+"/.config/autostart/chat.desktop"); got != "[Desktop Entry]\n" {
			t.Errorf("%s chat.desktop = %q", h, got)
		}
	}
	for _, h := range []string{"/root", "/home/svc"} {
		if _, err := os.Stat(f.Path(h + "/.config")); err == nil {
			t.Errorf("wrote into %s", h)
		}
	}
	if os.Geteuid() == 0 {
		for _, p := range []string{"/home/ana/.config/autostart", "/home/ana/.config/autostart/chat.desktop"} {
			st, _ := os.Stat(f.Path(p))
			if uid := st.Sys().(*syscall.Stat_t).Uid; uid != 1000 {
				t.Errorf("%s owned by %d", p, uid)
			}
		}
	}

	// A file the user may change is left alone; an enforced one comes back.
	os.WriteFile(f.Path("/home/ana/.config/autostart/chat.desktop"), []byte("ana's edit\n"), 0o644)
	if r := p.Check(ctx, json.RawMessage(s)); r.State != plugin.OK {
		t.Fatalf("user edit of a starting-point file counts as drift: %+v", r)
	}
	os.WriteFile(f.Path("/home/ana/.config/app.conf"), []byte("changed\n"), 0o644)
	if r := p.Check(ctx, json.RawMessage(s)); r.State != plugin.Drifted {
		t.Fatalf("enforced file changed but check says %+v", r)
	}
	p.Apply(ctx, json.RawMessage(s))
	if got := read(f, "/home/ana/.config/app.conf"); got != "managed\n" {
		t.Errorf("enforced file not put back: %q", got)
	}

	// Removing: ben's own file comes back with its permissions, the
	// created file goes unless the user edited it.
	if r := p.Remove(ctx); r.State != plugin.OK {
		t.Fatalf("remove: %+v", r)
	}
	if got := read(f, "/home/ben/.config/app.conf"); got != "ben's own\n" {
		t.Errorf("ben's file = %q", got)
	}
	if st, _ := os.Stat(f.Path("/home/ben/.config/app.conf")); st.Mode().Perm() != 0o600 {
		t.Errorf("ben's file mode = %v", st.Mode())
	}
	if got := read(f, "/home/ana/.config/app.conf"); got != "<missing>" {
		t.Errorf("ana's created file stayed: %q", got)
	}
	if got := read(f, "/home/ben/.config/autostart/chat.desktop"); got != "<missing>" {
		t.Errorf("ben's created file stayed: %q", got)
	}
	if got := read(f, "/home/ana/.config/autostart/chat.desktop"); got != "ana's edit\n" {
		t.Errorf("ana's edited file was removed: %q", got)
	}
}

func TestFileLeavesProfile(t *testing.T) {
	f := setup(t)
	p := New(f)
	p.Apply(ctx, json.RawMessage(`{"files": [{"path": "a.txt", "content": "a"}, {"path": "b.txt", "content": "b"}]}`))
	s := `{"files": [{"path": "a.txt", "content": "a"}]}`
	if r := p.Check(ctx, json.RawMessage(s)); r.State != plugin.Drifted {
		t.Fatalf("dropped file not noticed: %+v", r)
	}
	if r := p.Apply(ctx, json.RawMessage(s)); r.State != plugin.OK {
		t.Fatalf("apply: %+v", r)
	}
	if read(f, "/home/ana/b.txt") != "<missing>" || read(f, "/home/ana/a.txt") != "a" {
		t.Error("dropped file not removed, or kept file lost")
	}
}

func TestLinksAreNotFollowed(t *testing.T) {
	f := setup(t)
	secret := f.Path("/etc/shadow")
	os.WriteFile(secret, []byte("root:secret\n"), 0o600)
	// ana points a folder and a file at system files.
	os.Symlink(f.Path("/etc"), f.Path("/home/ana/.config"))
	os.Symlink(secret, f.Path("/home/ana/notes.txt"))
	// ben hard-links the secret into his home.
	if err := os.Link(secret, f.Path("/home/ben/notes.txt")); err != nil {
		t.Skip("hard links not possible here:", err)
	}
	p := New(f)
	s := `{"files": [{"path": ".config/shadow", "content": "pwned\n", "enforce": true},
	                 {"path": "notes.txt", "content": "pwned\n", "enforce": true}]}`
	r := p.Apply(ctx, json.RawMessage(s))
	if r.State != plugin.Failed || !strings.Contains(r.Reason, "link") {
		t.Fatalf("apply through links: %+v", r)
	}
	if got := read(f, "/etc/shadow"); got != "root:secret\n" {
		t.Fatalf("system file changed through a link: %q", got)
	}
	// The secret wasn't recorded either, so no removal can hand it out.
	b, _ := os.ReadFile(f.Path(stateFile))
	if strings.Contains(string(b), "secret") {
		t.Fatalf("state file recorded the linked file: %s", b)
	}
	// ben's own .config still got its file.
	if got := read(f, "/home/ben/.config/shadow"); got != "pwned\n" {
		t.Errorf("ben's file = %q", got)
	}
}

func TestDconfPerUser(t *testing.T) {
	f := setup(t)
	// ana is logged in; ben isn't.
	os.MkdirAll(f.Path("/run/user/1000"), 0o700)
	os.WriteFile(f.Path("/run/user/1000/bus"), nil, 0o600)
	values := map[string]string{}
	f.On("runuser", func(args []string) (string, error) {
		if len(args) < 3 || args[0] != "-u" || args[1] != "ana" {
			t.Errorf("dconf run as %v", args)
		}
		i := len(args) - 1
		for args[i] != "dconf" {
			i--
		}
		switch args[i+1] {
		case "read":
			return values[args[i+2]], nil
		case "write":
			values[args[i+2]] = args[i+3]
		}
		return "", nil
	})
	p := New(f)
	s := `{"dconf": [{"key": "/org/gnome/desktop/interface/color-scheme", "value": "'prefer-dark'"},
	                 {"key": "/org/gnome/desktop/interface/clock-show-weekday", "value": "true", "enforce": true}]}`
	if r := p.Apply(ctx, json.RawMessage(s)); r.State != plugin.OK || !strings.Contains(r.Reason, "next login") {
		t.Fatalf("apply: %+v", r)
	}
	if values["/org/gnome/desktop/interface/color-scheme"] != "'prefer-dark'" {
		t.Fatalf("values = %v", values)
	}
	// ana changes both; only the enforced one counts as drift.
	values["/org/gnome/desktop/interface/color-scheme"] = "'default'"
	if r := p.Check(ctx, json.RawMessage(s)); r.State != plugin.OK {
		t.Fatalf("user's change to a set-once key is drift: %+v", r)
	}
	values["/org/gnome/desktop/interface/clock-show-weekday"] = "false"
	if r := p.Check(ctx, json.RawMessage(s)); r.State != plugin.Drifted {
		t.Fatalf("enforced key changed: %+v", r)
	}
	p.Apply(ctx, json.RawMessage(s))
	if values["/org/gnome/desktop/interface/clock-show-weekday"] != "true" || values["/org/gnome/desktop/interface/color-scheme"] != "'default'" {
		t.Fatalf("values = %v", values)
	}

	// ben logs in: his settings are set at the next run.
	os.MkdirAll(f.Path("/run/user/1001"), 0o700)
	os.WriteFile(f.Path("/run/user/1001/bus"), nil, 0o600)
	if r := p.Check(ctx, json.RawMessage(s)); r.State != plugin.Drifted {
		t.Fatalf("ben's login not noticed: %+v", r)
	}
	var benRan bool
	f.On("runuser -u ben", func(args []string) (string, error) { benRan = true; return "", nil })
	p.Apply(ctx, json.RawMessage(s))
	if !benRan {
		t.Fatal("ben's settings not set")
	}
}
