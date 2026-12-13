package agent

import (
	"cmp"
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/coder/websocket"

	"github.com/mr-mish/linux-mdm/internal/protocol"
	"github.com/mr-mish/linux-mdm/internal/signing"
	"github.com/mr-mish/linux-mdm/internal/sys"
	"github.com/mr-mish/linux-mdm/internal/version"
)

// Self-update: the server sends a signed update_agent command listing its
// packages and their SHA-256. The agent downloads the one for its package
// format and architecture, checks it, and hands it to a transient systemd
// unit, because installing the package restarts mdm-agent.service and
// would kill an install running inside it. The new agent finds
// update.json when it starts and reports the result.

const (
	fileUpdate = "update.json"
	updateDir  = "update"
	// UpdateUnit is the transient unit that installs the package.
	UpdateUnit = "mdm-agent-update"
	updateLog  = "install.log"
	// updateOK is the install log's last line when the package went in.
	updateOK = "linux-mdm: package installed"

	maxPackageSize = 200 << 20
	// updateGiveUp is how long the agent waits for the new version.
	updateGiveUp = 20 * time.Minute
)

var pkgNameRE = regexp.MustCompile(`^mdm-agent[A-Za-z0-9._+~-]*\.(deb|rpm)$`)

// Updater installs agent packages. Tests replace it.
type Updater struct {
	Host sys.Host
	// Current is the running agent version.
	Current string
	// Grace is how long after starting an install a stopped unit still
	// counts as starting up. Default 20 seconds.
	Grace time.Duration
	// Poll is how often a running install is checked. Default 15 seconds.
	Poll time.Duration
}

// pendingUpdate is update.json: an update in progress.
type pendingUpdate struct {
	CommandID string `json:"command_id"`
	From      string `json:"from"`
	To        string `json:"to"`
	Package   string `json:"package"`
	Started   int64  `json:"started"`
}

// Target returns the package format and architecture this device takes,
// the way install.sh picks them.
func (u *Updater) Target(ctx context.Context) (format, arch string, err error) {
	switch {
	case u.Host.Has("dpkg"):
		out, err := u.Host.Run(ctx, nil, "dpkg", "--print-architecture")
		return "deb", strings.TrimSpace(out), err
	case u.Host.Has("rpm"):
		out, err := u.Host.Run(ctx, nil, "uname", "-m")
		return "rpm", strings.TrimSpace(out), err
	}
	return "", "", errors.New("neither dpkg nor rpm found")
}

// installCommand is the shell command that installs a package file.
func (u *Updater) installCommand(format, path string) string {
	q := "'" + path + "'"
	switch {
	case format == "deb" && u.Host.Has("apt-get"):
		return "apt-get install -y -q -o DPkg::Lock::Timeout=300 -o Dpkg::Options::=--force-confold --allow-downgrades " + q
	case format == "deb":
		return "dpkg -i " + q
	case u.Host.Has("dnf"):
		return "dnf install -y " + q
	default:
		return "rpm -U --replacepkgs " + q
	}
}

// Start installs the package in a transient systemd unit and returns
// without waiting: the install restarts this agent.
func (u *Updater) Start(ctx context.Context, format, path, logPath string) error {
	if !u.Host.Has("systemd-run") {
		return errors.New("self-update needs systemd (systemd-run not found); rerun install.sh on this device")
	}
	script := fmt.Sprintf("exec >%s 2>&1; set -e; echo \"linux-mdm: installing %s\"; %s; echo %q; systemctl restart mdm-agent.service",
		"'"+logPath+"'", filepath.Base(path), u.installCommand(format, path), updateOK)
	// A unit left from an earlier failed attempt would block the name.
	_, _ = u.Host.Run(ctx, nil, "systemctl", "reset-failed", UpdateUnit+".service")
	_, err := u.Host.Run(ctx, nil, "systemd-run", "--unit="+UpdateUnit, "--collect", "--quiet",
		"--description=linux-mdm agent update", "--setenv=DEBIAN_FRONTEND=noninteractive",
		"/bin/sh", "-c", script)
	return err
}

// Running reports whether the install unit is still at work.
func (u *Updater) Running(ctx context.Context) bool {
	out, _ := u.Host.Run(ctx, nil, "systemctl", "is-active", UpdateUnit+".service")
	s := strings.TrimSpace(out)
	return s == "active" || s == "activating" || s == "reloading"
}

func (a *Agent) updatePath(name string) string { return filepath.Join(a.Dir, updateDir, name) }

func (a *Agent) pending() *pendingUpdate {
	var p pendingUpdate
	if err := signing.ReadJSON(filepath.Join(a.Dir, fileUpdate), &p); err != nil || p.CommandID == "" {
		return nil
	}
	return &p
}

func (a *Agent) clearUpdate() {
	_ = os.Remove(filepath.Join(a.Dir, fileUpdate))
	_ = os.RemoveAll(filepath.Join(a.Dir, updateDir))
}

// startUpdate handles an update_agent command. It replies at once only if
// the update cannot start; otherwise the result comes from checkUpdate,
// usually in the new agent after the restart.
func (a *Agent) startUpdate(ctx context.Context, ws *websocket.Conn, c protocol.Command) error {
	fail := func(detail string) error {
		a.Log.Error("agent update failed", "command", c.ID, "to", c.Version, "err", detail)
		res := protocol.CommandResult{ID: c.ID, State: cmdFailed, Detail: detail}
		a.recordDone(res)
		return send(ctx, ws, protocol.TypeCommandResult, res)
	}
	if p := a.pending(); p != nil {
		if p.CommandID == c.ID {
			return nil // already running; the result follows
		}
		if time.Since(time.Unix(p.Started, 0)) < updateGiveUp {
			return fail("another agent update (to " + p.To + ") is still running")
		}
	}
	u := a.Updater
	if u == nil {
		return fail("this agent cannot update itself")
	}
	if !version.Outdated(u.Current, c.Version) {
		res := protocol.CommandResult{ID: c.ID, State: cmdSucceeded, Detail: "already running " + u.Current}
		a.recordDone(res)
		return send(ctx, ws, protocol.TypeCommandResult, res)
	}
	format, arch, err := u.Target(ctx)
	if err != nil {
		return fail(err.Error())
	}
	var pkg *protocol.AgentPackage
	for i := range c.Packages {
		if c.Packages[i].Format == format && c.Packages[i].Arch == arch {
			pkg = &c.Packages[i]
		}
	}
	if pkg == nil {
		return fail(fmt.Sprintf("the server has no %s package of %s for %s", format, c.Version, arch))
	}
	if !pkgNameRE.MatchString(pkg.Name) || len(pkg.SHA256) != 64 || (pkg.SHA384 != "" && len(pkg.SHA384) != 96) {
		return fail("bad package entry " + pkg.Name)
	}
	a.clearUpdate()
	if err := os.MkdirAll(filepath.Join(a.Dir, updateDir), 0o700); err != nil {
		return fail(err.Error())
	}
	path := a.updatePath(pkg.Name)
	a.Log.Info("downloading agent update", "version", c.Version, "package", pkg.Name)
	if err := a.download(ctx, pkg, path); err != nil {
		a.clearUpdate()
		return fail(err.Error())
	}
	p := pendingUpdate{CommandID: c.ID, From: u.Current, To: c.Version, Package: pkg.Name, Started: time.Now().Unix()}
	if err := signing.WriteJSON(filepath.Join(a.Dir, fileUpdate), p, 0o600); err != nil {
		a.clearUpdate()
		return fail(err.Error())
	}
	if err := u.Start(ctx, format, path, a.updatePath(updateLog)); err != nil {
		a.clearUpdate()
		return fail("start install: " + err.Error())
	}
	a.Log.Info("installing agent update; the agent restarts when it is done", "from", u.Current, "to", c.Version)
	return nil
}

// download fetches a package from the server over the device's mTLS
// connection and checks its SHA-256 from the signed command.
func (a *Agent) download(ctx context.Context, pkg *protocol.AgentPackage, path string) error {
	tlsCfg, err := a.tlsConfig()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(a.ID.ServerURL, "/")+"/downloads/"+pkg.Name, nil)
	if err != nil {
		return err
	}
	c := &http.Client{Transport: &http.Transport{TLSClientConfig: tlsCfg, Proxy: http.ProxyFromEnvironment}}
	resp, err := c.Do(req)
	if err != nil {
		return fmt.Errorf("download %s: %w", pkg.Name, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download %s: %s", pkg.Name, resp.Status)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	h, h384 := sha256.New(), sha512.New384()
	n, err := io.Copy(io.MultiWriter(f, h, h384), io.LimitReader(resp.Body, maxPackageSize+1))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return fmt.Errorf("download %s: %w", pkg.Name, err)
	}
	if n > maxPackageSize {
		return fmt.Errorf("download %s: larger than %d MB", pkg.Name, maxPackageSize>>20)
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != strings.ToLower(pkg.SHA256) {
		return fmt.Errorf("%s has SHA-256 %s, the server signed %s; not installing", pkg.Name, got, pkg.SHA256)
	}
	if pkg.SHA384 != "" {
		if got := hex.EncodeToString(h384.Sum(nil)); got != strings.ToLower(pkg.SHA384) {
			return fmt.Errorf("%s has SHA-384 %s, the server signed %s; not installing", pkg.Name, got, pkg.SHA384)
		}
	}
	return nil
}

// checkUpdate reports the outcome of an update in progress, once it is
// known: this agent runs the new version, or the install unit stopped
// without replacing it.
func (a *Agent) checkUpdate(ctx context.Context, ws *websocket.Conn) error {
	p := a.pending()
	if p == nil || a.Updater == nil {
		return nil
	}
	cur := a.Updater.Current
	age := time.Since(time.Unix(p.Started, 0))
	var res protocol.CommandResult
	switch {
	case !version.Outdated(cur, p.To):
		res = protocol.CommandResult{ID: p.CommandID, State: cmdSucceeded, Detail: fmt.Sprintf("updated from %s to %s", p.From, cur)}
	case age < cmp.Or(a.Updater.Grace, 20*time.Second) || (a.Updater.Running(ctx) && age < updateGiveUp):
		return nil
	default:
		detail := "the install did not finish within 20 minutes"
		if !a.Updater.Running(ctx) {
			detail = "install failed: " + a.installLogTail()
		}
		res = protocol.CommandResult{ID: p.CommandID, State: cmdFailed, Detail: detail}
	}
	if err := send(ctx, ws, protocol.TypeCommandResult, res); err != nil {
		return err
	}
	a.recordDone(res)
	a.clearUpdate()
	a.Log.Info("agent update finished", "state", res.State, "detail", res.Detail)
	return nil
}

func (a *Agent) installLogTail() string {
	b, err := os.ReadFile(a.updatePath(updateLog))
	if err != nil {
		return "no install log"
	}
	s := strings.TrimSpace(string(b))
	if strings.HasSuffix(s, updateOK) {
		return "the package installed but the agent still runs the old version"
	}
	if len(s) > 1500 {
		s = "..." + s[len(s)-1500:]
	}
	return s
}
