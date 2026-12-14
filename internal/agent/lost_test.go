package agent

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/mr-mish/linux-mdm/internal/sys"
)

func TestLostMode(t *testing.T) {
	h := sys.NewFake(t, "loginctl", "runuser", "notify-send")
	if err := os.MkdirAll(h.Path("/etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	l := &LostMode{Host: h, Dir: dir, Every: 10 * time.Millisecond, Sessions: func() []GraphicalSession {
		return []GraphicalSession{{User: "ann", UID: "1000"}}
	}}
	ctx := context.Background()
	if err := l.Enable(ctx, "Return to IT", "555"); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(h.Path("/etc/nologin"))
	if !strings.HasPrefix(string(b), nologinMark) || !strings.Contains(string(b), "Return to IT\nCall 555.") {
		t.Fatalf("nologin: %q", b)
	}
	if !h.Ran("loginctl lock-sessions") || !h.Ran("runuser -u ann -- notify-send") {
		t.Fatalf("calls: %v", h.Calls)
	}
	// A restarted agent picks Lost mode up from the state directory.
	l2 := &LostMode{Host: h, Dir: dir}
	if st := l2.State(); st == nil || st.Message != "Return to IT" {
		t.Fatalf("state after restart: %+v", st)
	}
	rctx, cancel := context.WithCancel(ctx)
	go l.Run(rctx)
	n := h.Count("loginctl lock-sessions")
	time.Sleep(100 * time.Millisecond)
	cancel()
	if h.Count("loginctl lock-sessions") <= n {
		t.Fatal("Run did not lock again")
	}
	if err := l.Disable(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(h.Path("/etc/nologin")); !os.IsNotExist(err) {
		t.Fatalf("nologin left: %v", err)
	}
	if l2 := (&LostMode{Host: h, Dir: dir}); l2.State() != nil {
		t.Fatal("state left after disable")
	}

	// Someone else's /etc/nologin is never touched.
	os.WriteFile(h.Path("/etc/nologin"), []byte("maintenance\n"), 0o644)
	if err := l.Enable(ctx, "x", ""); err != nil {
		t.Fatal(err)
	}
	if err := l.Disable(); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(h.Path("/etc/nologin")); string(b) != "maintenance\n" {
		t.Fatalf("foreign nologin changed: %q", b)
	}

	// Without a desktop, refusing logins is enough.
	h2 := sys.NewFake(t)
	os.MkdirAll(h2.Path("/etc"), 0o755)
	if err := (&LostMode{Host: h2, Dir: t.TempDir()}).Enable(ctx, "x", ""); err != nil {
		t.Fatalf("headless: %v", err)
	}
}

func TestLoginFacts(t *testing.T) {
	dir := t.TempDir()
	sessions := map[string]string{"3": "bob", "4": "ann", "5": "bob"}
	console := "ann"
	f := LoginFacts(dir, func() map[string]any { return map[string]any{"os.id": "debian"} },
		func() map[string]string { return sessions }, func() string { return console })
	m := f()
	if m["login.users"] != "ann, bob" || m["login.last_user"] != "ann" || m["os.id"] != "debian" {
		t.Fatalf("facts: %v", m)
	}
	// Nobody logged in: the last user is remembered, across restarts too.
	sessions, console = map[string]string{}, ""
	f = LoginFacts(dir, func() map[string]any { return nil }, func() map[string]string { return sessions }, func() string { return console })
	if m := f(); m["login.users"] != "" || m["login.last_user"] != "ann" {
		t.Fatalf("facts after logout: %v", m)
	}
}
