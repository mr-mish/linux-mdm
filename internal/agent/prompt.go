package agent

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"time"
)

// Prompter shows messages to the user at the console.
type Prompter interface {
	// Ask asks user a yes/no question. shown is false when nothing could
	// be shown (no graphical session, no dialog tool); a question nobody
	// answers within timeout counts as "no".
	Ask(ctx context.Context, user, title, message, yes, no string, timeout time.Duration) (answer, shown bool)
	// Notify shows a passing notification.
	Notify(ctx context.Context, user, title, message string)
}

// DesktopPrompter shows dialogs with zenity (or kdialog) and notifications
// with notify-send, in the user's graphical session.
type DesktopPrompter struct{}

// sessionEnv returns the environment to reach user's desktop session.
func sessionEnv(name string) (*user.User, []string, error) {
	u, err := user.Lookup(name)
	if err != nil {
		return nil, nil, err
	}
	rt := "/run/user/" + u.Uid
	if _, err := os.Stat(filepath.Join(rt, "bus")); err != nil {
		return nil, nil, errors.New("no desktop session")
	}
	env := []string{"HOME=" + u.HomeDir, "USER=" + u.Username, "LOGNAME=" + u.Username, "XDG_RUNTIME_DIR=" + rt,
		"DBUS_SESSION_BUS_ADDRESS=unix:path=" + rt + "/bus", "PATH=/usr/local/bin:/usr/bin:/bin"}
	if m, _ := filepath.Glob(filepath.Join(rt, "wayland-[0-9]")); len(m) > 0 {
		env = append(env, "WAYLAND_DISPLAY="+filepath.Base(m[0]))
	}
	display := ":0"
	if xs, _ := filepath.Glob("/tmp/.X11-unix/X*"); len(xs) > 0 {
		display = ":" + strings.TrimPrefix(filepath.Base(xs[0]), "X")
	}
	env = append(env, "DISPLAY="+display)
	return u, env, nil
}

// asUser runs a command as user in their session.
func asUser(ctx context.Context, name string, args ...string) (*exec.Cmd, error) {
	u, env, err := sessionEnv(name)
	if err != nil {
		return nil, err
	}
	runuser, err := exec.LookPath("runuser")
	if err != nil {
		return nil, err
	}
	if _, err := exec.LookPath(args[0]); err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, runuser, append([]string{"-u", u.Username, "--", "env"}, append(env, args...)...)...)
	cmd.Dir = "/"
	return cmd, nil
}

func (DesktopPrompter) Ask(ctx context.Context, name, title, message, yes, no string, timeout time.Duration) (bool, bool) {
	ctx, cancel := context.WithTimeout(ctx, timeout+10*time.Second)
	defer cancel()
	secs := fmt.Sprint(int(timeout / time.Second))
	cmd, err := asUser(ctx, name, "zenity", "--question", "--title="+title, "--text="+message, "--ok-label="+yes, "--cancel-label="+no, "--timeout="+secs, "--width=420", "--no-markup")
	if err != nil {
		cmd, err = asUser(ctx, name, "kdialog", "--title", title, "--yes-label", yes, "--no-label", no, "--yesno", message)
	}
	if err != nil {
		return false, false
	}
	if err := cmd.Run(); err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) && (ee.ExitCode() == 1 || ee.ExitCode() == 5) {
			return false, true // "no", or zenity's timeout
		}
		return false, false
	}
	return true, true
}

func (DesktopPrompter) Notify(ctx context.Context, name, title, message string) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if cmd, err := asUser(ctx, name, "notify-send", "--app-name=Device management", title, message); err == nil {
		_ = cmd.Run()
	}
}
