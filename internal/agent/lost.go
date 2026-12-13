package agent

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/mr-mish/linux-mdm/internal/signing"
	"github.com/mr-mish/linux-mdm/internal/sys"
)

// Lost mode keeps a lost device locked until the server turns it off:
// every desktop session is locked again within seconds of being unlocked,
// new logins are refused with the message (/etc/nologin, through
// pam_nologin), and desktop sessions get the message as a notification.
// Like every agent control it keeps honest users out, not root.

const (
	fileLost    = "lost.json"
	nologinPath = "/etc/nologin"
	// nologinMark starts the /etc/nologin the agent writes, so it only
	// ever removes its own.
	nologinMark = "This device is in Lost mode (linux-mdm)."
)

// LostState is what Lost mode shows; it is kept in the state directory.
type LostState struct {
	Message string    `json:"message"`
	Phone   string    `json:"phone,omitempty"`
	Since   time.Time `json:"since"`
}

// LostMode enforces Lost mode on the host.
type LostMode struct {
	Host sys.Host
	Dir  string
	Log  *slog.Logger
	// Every is how often sessions are locked again (default 5s); the
	// notification repeats every NotifyEvery (default 5m).
	Every       time.Duration
	NotifyEvery time.Duration
	// Sessions lists graphical sessions to notify (default: logind's).
	Sessions func() []GraphicalSession

	mu    sync.Mutex
	state *LostState
	wake  chan struct{}
}

// GraphicalSession is a logged-in desktop session.
type GraphicalSession struct {
	User string
	UID  string
}

func (l *LostMode) init() {
	if l.wake == nil {
		l.wake = make(chan struct{}, 1)
		var st LostState
		if err := signing.ReadJSON(filepath.Join(l.Dir, fileLost), &st); err == nil {
			l.state = &st
		}
	}
	if l.Every == 0 {
		l.Every = 5 * time.Second
	}
	if l.NotifyEvery == 0 {
		l.NotifyEvery = 5 * time.Minute
	}
	if l.Log == nil {
		l.Log = slog.Default()
	}
	if l.Sessions == nil {
		l.Sessions = graphicalSessions
	}
}

// State returns the current Lost mode, or nil.
func (l *LostMode) State() *LostState {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.init()
	if l.state == nil {
		return nil
	}
	c := *l.state
	return &c
}

// Text is what the device shows.
func (s *LostState) Text() string {
	t := strings.TrimSpace(s.Message)
	if t == "" {
		t = "This device is locked by IT."
	}
	if s.Phone != "" {
		t += "\nCall " + s.Phone + "."
	}
	return t
}

// Enable turns Lost mode on (or changes its message) and locks now.
func (l *LostMode) Enable(ctx context.Context, message, phone string) error {
	l.mu.Lock()
	l.init()
	st := LostState{Message: message, Phone: phone, Since: time.Now().UTC()}
	if l.state != nil {
		st.Since = l.state.Since
	}
	if err := signing.WriteJSON(filepath.Join(l.Dir, fileLost), st, 0o600); err != nil {
		l.mu.Unlock()
		return err
	}
	l.state = &st
	l.mu.Unlock()
	nerr := l.writeNologin(&st)
	lerr := l.lock(ctx)
	l.notify(ctx, &st)
	select {
	case l.wake <- struct{}{}:
	default:
	}
	// Locking may fail on a machine without a desktop; refusing new
	// logins still works there.
	if nerr != nil {
		return fmt.Errorf("could not refuse new logins: %w", nerr)
	}
	if lerr != nil && !l.Host.Has("loginctl") {
		return nil
	}
	return lerr
}

// Disable turns Lost mode off.
func (l *LostMode) Disable() error {
	l.mu.Lock()
	l.init()
	l.state = nil
	err := os.Remove(filepath.Join(l.Dir, fileLost))
	l.mu.Unlock()
	if errors.Is(err, os.ErrNotExist) {
		err = nil
	}
	if nerr := l.removeNologin(); nerr != nil && err == nil {
		err = nerr
	}
	return err
}

// Run keeps sessions locked while Lost mode is on.
func (l *LostMode) Run(ctx context.Context) {
	l.mu.Lock()
	l.init()
	l.mu.Unlock()
	if st := l.State(); st != nil {
		// After a reboot or agent restart.
		if err := l.writeNologin(st); err != nil {
			l.Log.Warn("lost mode: refusing logins", "err", err)
		}
		l.Log.Info("device is in Lost mode")
	}
	t := time.NewTicker(l.Every)
	defer t.Stop()
	var lastNotify time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case <-l.wake:
			lastNotify = time.Now()
		case <-t.C:
			st := l.State()
			if st == nil {
				continue
			}
			_ = l.lock(ctx)
			if time.Since(lastNotify) >= l.NotifyEvery {
				l.notify(ctx, st)
				lastNotify = time.Now()
			}
		}
	}
}

func (l *LostMode) lock(ctx context.Context) error {
	if !l.Host.Has("loginctl") {
		return errors.New("loginctl is not available")
	}
	_, err := l.Host.Run(ctx, nil, "loginctl", "lock-sessions")
	return err
}

// notify shows the message in each desktop session, best effort.
func (l *LostMode) notify(ctx context.Context, st *LostState) {
	if !l.Host.Has("notify-send") || !l.Host.Has("runuser") {
		return
	}
	for _, s := range l.Sessions() {
		env := []string{"DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/" + s.UID + "/bus"}
		if _, err := l.Host.Run(ctx, env, "runuser", "-u", s.User, "--", "notify-send", "--urgency=critical", "--app-name=linux-mdm", "Lost mode", st.Text()); err != nil {
			l.Log.Debug("lost mode notification", "user", s.User, "err", err)
		}
	}
}

func (l *LostMode) writeNologin(st *LostState) error {
	p := l.Host.Path(nologinPath)
	if b, err := os.ReadFile(p); err == nil && !strings.HasPrefix(string(b), nologinMark) {
		return nil // someone else's; it already refuses logins
	}
	return os.WriteFile(p, []byte(nologinMark+"\n"+st.Text()+"\n"), 0o644)
}

func (l *LostMode) removeNologin() error {
	p := l.Host.Path(nologinPath)
	b, err := os.ReadFile(p)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil || !strings.HasPrefix(string(b), nologinMark) {
		return err
	}
	return os.Remove(p)
}

// graphicalSessions lists logind's x11 and wayland user sessions.
func graphicalSessions() []GraphicalSession {
	var out []GraphicalSession
	for _, kv := range readSessions(sessionsDir) {
		if kv["CLASS"] == "user" && kv["USER"] != "" && kv["UID"] != "" && (kv["TYPE"] == "x11" || kv["TYPE"] == "wayland") {
			out = append(out, GraphicalSession{User: kv["USER"], UID: kv["UID"]})
		}
	}
	return out
}
