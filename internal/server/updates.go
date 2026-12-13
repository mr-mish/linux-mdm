package server

import (
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/mr-mish/linux-mdm/internal/protocol"
	"github.com/mr-mish/linux-mdm/internal/store"
	"github.com/mr-mish/linux-mdm/internal/version"
)

// settingAutoUpdate turns automatic agent updates on ("on", the default)
// or off ("off").
const settingAutoUpdate = "agent_auto_update"

// firstSelfUpdate is the first agent version that can update itself.
// Older agents (and "dev" builds) are updated by rerunning install.sh.
const firstSelfUpdate = "0.9.0"

// canSelfUpdate reports whether an agent version understands update_agent.
func canSelfUpdate(v string) bool {
	return version.Numbered(v) && version.Compare(v, firstSelfUpdate) >= 0
}

// AgentRelease is the newest agent version this server ships, with its
// packages.
type AgentRelease struct {
	Version  string                  `json:"version"`
	Packages []protocol.AgentPackage `json:"packages"`
}

// releaseCache remembers package hashes so they are only computed when the
// downloads directory changes.
type releaseCache struct {
	mu     sync.Mutex
	key    string
	rel    AgentRelease
	hashes map[string]pkgHashes // name|size|mtime -> hashes
}

// agentRelease returns the newest agent version in DownloadsDir and every
// package of that version.
func (s *Server) agentRelease() AgentRelease {
	if s.cfg.DownloadsDir == "" {
		return AgentRelease{}
	}
	entries, err := os.ReadDir(s.cfg.DownloadsDir)
	if err != nil {
		return AgentRelease{}
	}
	type pkg struct {
		protocol.AgentPackage
		ver, key string
	}
	var pkgs []pkg
	var keys []string
	for _, e := range entries {
		var p pkg
		if m := debNameRE.FindStringSubmatch(e.Name()); m != nil {
			p = pkg{AgentPackage: protocol.AgentPackage{Name: e.Name(), Format: "deb", Arch: m[2]}, ver: m[1]}
		} else if m := rpmNameRE.FindStringSubmatch(e.Name()); m != nil {
			p = pkg{AgentPackage: protocol.AgentPackage{Name: e.Name(), Format: "rpm", Arch: m[3]}, ver: m[1]}
		} else {
			continue
		}
		info, err := e.Info()
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		p.Size = info.Size()
		p.key = fmt.Sprintf("%s|%d|%d", e.Name(), info.Size(), info.ModTime().UnixNano())
		pkgs = append(pkgs, p)
		keys = append(keys, p.key)
	}
	sort.Strings(keys)
	key := strings.Join(keys, "\n")

	c := &s.releases
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.key == key && c.hashes != nil {
		return c.rel
	}
	best := ""
	for _, p := range pkgs {
		if best == "" || version.Compare(p.ver, best) > 0 {
			best = p.ver
		}
	}
	hashes := map[string]pkgHashes{}
	rel := AgentRelease{Version: best, Packages: []protocol.AgentPackage{}}
	for _, p := range pkgs {
		if p.ver != best {
			continue
		}
		sum, ok := c.hashes[p.key]
		if !ok {
			if sum, err = hashFile(filepath.Join(s.cfg.DownloadsDir, p.Name)); err != nil {
				s.log.Error("hash agent package", "package", p.Name, "err", err)
				continue
			}
		}
		hashes[p.key] = sum
		p.SHA256, p.SHA384 = sum.sha256, sum.sha384
		rel.Packages = append(rel.Packages, p.AgentPackage)
	}
	sort.Slice(rel.Packages, func(i, j int) bool { return rel.Packages[i].Name < rel.Packages[j].Name })
	c.key, c.rel, c.hashes = key, rel, hashes
	return rel
}

type pkgHashes struct{ sha256, sha384 string }

func hashFile(path string) (pkgHashes, error) {
	f, err := os.Open(path)
	if err != nil {
		return pkgHashes{}, err
	}
	defer f.Close()
	h256, h384 := sha256.New(), sha512.New384()
	if _, err := io.Copy(io.MultiWriter(h256, h384), f); err != nil {
		return pkgHashes{}, err
	}
	return pkgHashes{hex.EncodeToString(h256.Sum(nil)), hex.EncodeToString(h384.Sum(nil))}, nil
}

// autoUpdateOn reports whether agents update themselves when they connect.
func (s *Server) autoUpdateOn(ctx context.Context) bool {
	v, err := s.cfg.Store.Setting(ctx, settingAutoUpdate)
	return err == nil && v != "off"
}

// queueAgentUpdate queues an update_agent command for a device unless one
// is already open. With auto set, it also skips a device that already had
// an update to this version, so a failing update is not retried forever;
// the admin can retry from the console.
func (s *Server) queueAgentUpdate(ctx context.Context, d *store.Device, rel AgentRelease, actor string, auto bool) (*store.Command, error) {
	cs, err := s.cfg.Store.ListCommands(ctx, d.ID, false)
	if err != nil {
		return nil, err
	}
	for i := range cs {
		c := &cs[i]
		if c.Action != store.ActionUpdateAgent {
			continue
		}
		if c.Open() {
			if c.Version == rel.Version {
				return nil, nil
			}
			// An older release that never arrived; the new one replaces it.
			_ = s.cfg.Store.UpdateCommand(ctx, c.ID, store.CmdCancelled, "superseded by "+rel.Version)
			continue
		}
		if auto && c.Version == rel.Version && c.State != store.CmdCancelled {
			return nil, nil
		}
	}
	c := &store.Command{ID: "cmd_" + randomHex(10), TenantID: d.TenantID, DeviceID: d.ID, Action: store.ActionUpdateAgent, Version: rel.Version}
	if err := s.cfg.Store.CreateCommand(ctx, c); err != nil {
		return nil, err
	}
	s.audit(ctx, actor, "device.action."+store.ActionUpdateAgent, d.ID, map[string]string{"command": c.ID, "from": d.AgentVersion, "to": rel.Version})
	return c, nil
}

// agentConnected runs after a device's hello: it closes update commands
// the new agent version fulfils and, with automatic updates on, queues an
// update for an outdated agent. deliverCommands sends it.
func (s *Server) agentConnected(ctx context.Context, d *store.Device) {
	cs, err := s.cfg.Store.ListCommands(ctx, d.ID, true)
	if err != nil {
		return
	}
	for _, c := range cs {
		if c.Action == store.ActionUpdateAgent && !version.Outdated(d.AgentVersion, c.Version) {
			_ = s.cfg.Store.UpdateCommand(ctx, c.ID, store.CmdSucceeded, "agent now runs "+d.AgentVersion)
			s.audit(ctx, "device:"+d.ID, "device.action.update_agent.succeeded", d.ID, map[string]string{"command": c.ID, "version": d.AgentVersion})
		}
	}
	rel := s.agentRelease()
	if !version.Outdated(d.AgentVersion, rel.Version) || !canSelfUpdate(d.AgentVersion) || !s.autoUpdateOn(ctx) {
		return
	}
	if c, err := s.queueAgentUpdate(ctx, d, rel, "server:auto-update", true); err != nil {
		s.log.Error("queue agent update", "device", d.ID, "err", err)
	} else if c != nil {
		s.log.Info("queued agent update", "device", d.ID, "from", d.AgentVersion, "to", rel.Version)
	}
}

// commandPayload fills in what the agent needs for update_agent. It
// returns false if the server no longer has packages for that version.
func (s *Server) updatePayload(c *store.Command, p *protocol.Command) bool {
	rel := s.agentRelease()
	if rel.Version == "" || rel.Version != c.Version {
		return false
	}
	p.Version, p.Packages = rel.Version, rel.Packages
	return true
}

// VersionsView is GET /v1/admin/versions.
type VersionsView struct {
	ServerVersion string       `json:"server_version"`
	Agent         AgentRelease `json:"agent"`
	AutoUpdate    bool         `json:"auto_update"`
	// Devices counts active devices by agent version.
	Devices  map[string]int `json:"devices"`
	Outdated int            `json:"outdated"`
	// Manual counts outdated agents too old to update themselves: they
	// need install.sh run once more.
	Manual int `json:"manual"`
}

func (s *Server) handleVersions(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	devs, err := s.cfg.Store.ListDevices(ctx, s.cfg.TenantID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "list failed")
		return
	}
	v := VersionsView{ServerVersion: version.Version, Agent: s.agentRelease(), AutoUpdate: s.autoUpdateOn(ctx), Devices: map[string]int{}}
	for _, d := range devs {
		if d.RevokedAt != nil {
			continue
		}
		v.Devices[d.AgentVersion]++
		if version.Outdated(d.AgentVersion, v.Agent.Version) {
			v.Outdated++
			if !canSelfUpdate(d.AgentVersion) {
				v.Manual++
			}
		}
	}
	writeJSON(w, http.StatusOK, v)
}

// AgentUpdateSettings is PUT /v1/admin/settings/agent-updates.
type AgentUpdateSettings struct {
	AutoUpdate bool `json:"auto_update"`
}

func (s *Server) handlePutUpdateSettings(w http.ResponseWriter, r *http.Request) {
	var req AgentUpdateSettings
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	val := "off"
	if req.AutoUpdate {
		val = "on"
	}
	if err := s.cfg.Store.PutSetting(r.Context(), settingAutoUpdate, val); err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "could not save setting")
		return
	}
	s.audit(r.Context(), actor(r.Context()), "settings.agent_auto_update."+val, "", nil)
	if req.AutoUpdate {
		// Devices online now would otherwise wait for their next reconnect.
		s.updateFleet(r.Context(), "server:auto-update", true)
	}
	writeJSON(w, http.StatusOK, req)
}

// handleUpdateAgents queues an update for every outdated agent:
// POST /v1/admin/agent-updates.
func (s *Server) handleUpdateAgents(w http.ResponseWriter, r *http.Request) {
	rel := s.agentRelease()
	if rel.Version == "" {
		writeErr(w, http.StatusConflict, "no_packages", "this server has no agent packages to update to")
		return
	}
	n := s.updateFleet(r.Context(), actor(r.Context()), false)
	writeJSON(w, http.StatusAccepted, map[string]any{"queued": n, "version": rel.Version})
}

// updateFleet queues updates for every active outdated device and sends
// them to the ones online. It returns how many were queued.
func (s *Server) updateFleet(ctx context.Context, actor string, auto bool) int {
	rel := s.agentRelease()
	if rel.Version == "" {
		return 0
	}
	devs, err := s.cfg.Store.ListDevices(ctx, s.cfg.TenantID)
	if err != nil {
		s.log.Error("list devices", "err", err)
		return 0
	}
	n := 0
	for i := range devs {
		d := &devs[i]
		if d.RevokedAt != nil || !version.Outdated(d.AgentVersion, rel.Version) || !canSelfUpdate(d.AgentVersion) {
			continue
		}
		c, err := s.queueAgentUpdate(ctx, d, rel, actor, auto)
		if err != nil {
			s.log.Error("queue agent update", "device", d.ID, "err", err)
			continue
		}
		if c == nil {
			continue
		}
		n++
		if conn := s.hub.get(d.ID); conn != nil {
			s.sendCommand(context.Background(), conn, c)
		}
	}
	return n
}

// waitCommandTimeout bounds how long an update may take before the server
// gives up on it.
const updateTimeout = 30 * time.Minute

// expireUpdates fails update commands that were sent long ago and never
// finished, so the console doesn't show them as running forever.
func (s *Server) expireUpdate(ctx context.Context, c *store.Command) bool {
	if c.Action != store.ActionUpdateAgent || c.State != store.CmdSent || time.Since(c.UpdatedAt) < updateTimeout {
		return false
	}
	_ = s.cfg.Store.UpdateCommand(ctx, c.ID, store.CmdFailed, "the agent did not come back on the new version within 30 minutes")
	return true
}
