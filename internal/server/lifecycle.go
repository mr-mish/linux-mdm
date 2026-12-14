package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/mr-mish/linux-mdm/internal/store"
)

// Device and user lifecycles: settings, device timelines, details, Lost
// mode, deletion, re-enrollment and the offboarding rule. Pre-staging is
// in prestage.go and user states in userstate.go.

// Offboarding actions: what happens to a user's devices when the user is
// deprovisioned.
const (
	OffboardNone     = "none"
	OffboardFlag     = "flag"
	OffboardLostMode = "lost_mode"
	OffboardRetire   = "retire"
)

// LifecycleSettings are the tenant's lifecycle rules, kept as one setting.
type LifecycleSettings struct {
	// InactiveDays marks a device inactive after this many days without a
	// check-in; 0 turns it off.
	InactiveDays int `json:"inactive_days"`
	// Offboarding is none, flag, lost_mode or retire.
	Offboarding string `json:"offboarding"`
	// LostMessage and LostPhone are the defaults for Lost mode.
	LostMessage string `json:"lost_message"`
	LostPhone   string `json:"lost_phone"`
	// ReenrollKeepUser keeps a device's user when the same machine
	// enrolls again; otherwise the new record starts unassigned.
	ReenrollKeepUser bool `json:"reenroll_keep_user"`
	// AutoAssign gives an unassigned device to the directory user whose
	// user name matches the last user who logged in on it.
	AutoAssign bool `json:"auto_assign"`
}

const lifecycleSettingKey = "lifecycle"

func defaultLifecycle() LifecycleSettings {
	return LifecycleSettings{
		InactiveDays:     14,
		Offboarding:      OffboardFlag,
		LostMessage:      "This device is locked by IT. Please return it.",
		ReenrollKeepUser: true,
	}
}

func (l *LifecycleSettings) validate() error {
	if l.InactiveDays < 0 || l.InactiveDays > 365 {
		return errors.New("inactive_days must be between 0 (off) and 365")
	}
	switch l.Offboarding {
	case OffboardNone, OffboardFlag, OffboardLostMode, OffboardRetire:
	default:
		return errors.New("offboarding must be none, flag, lost_mode or retire")
	}
	if len(l.LostMessage) > 500 || len(l.LostPhone) > 64 {
		return errors.New("lost_message must be at most 500 characters and lost_phone at most 64")
	}
	return nil
}

// inactiveAfter is how long without a check-in makes a device inactive.
func (l LifecycleSettings) inactiveAfter() time.Duration {
	return time.Duration(l.InactiveDays) * 24 * time.Hour
}

func (s *Server) lifecycle(ctx context.Context) LifecycleSettings {
	l := defaultLifecycle()
	if raw, err := s.cfg.Store.Setting(ctx, lifecycleSettingKey); err == nil && raw != "" {
		_ = json.Unmarshal([]byte(raw), &l)
	}
	return l
}

func (s *Server) handleGetLifecycle(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.lifecycle(r.Context()))
}

// handlePutLifecycle changes the fields the body names and keeps the rest.
func (s *Server) handlePutLifecycle(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	l := s.lifecycle(ctx)
	wasAuto := l.AutoAssign
	if !decodeBody(w, r, &l) {
		return
	}
	l.LostMessage, l.LostPhone = strings.TrimSpace(l.LostMessage), strings.TrimSpace(l.LostPhone)
	if err := l.validate(); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid", err.Error())
		return
	}
	raw, _ := json.Marshal(l)
	if err := s.cfg.Store.PutSetting(ctx, lifecycleSettingKey, string(raw)); err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "could not save the settings")
		return
	}
	s.audit(ctx, actor(ctx), "settings.lifecycle", "", l)
	if l.AutoAssign && !wasAuto {
		// Devices that already reported a login are assigned now, not
		// only when their next login arrives.
		if devs, err := s.cfg.Store.ListDevices(ctx, s.cfg.TenantID); err == nil {
			for _, d := range devs {
				if d.Managed() {
					s.autoAssign(ctx, d.ID)
				}
			}
		}
	}
	s.userChanged(ctx)
	writeJSON(w, http.StatusOK, l)
}

// --- device timeline ---

// predecessors returns the device records that the same machine had
// before this one, newest first.
func (s *Server) predecessors(ctx context.Context, id string) []store.Device {
	devs, err := s.cfg.Store.ListDevices(ctx, s.cfg.TenantID)
	if err != nil {
		return nil
	}
	var out []store.Device
	seen := map[string]bool{id: true}
	for cur := id; ; {
		found := false
		for _, d := range devs {
			if d.ReplacedBy == cur && !seen[d.ID] {
				out = append(out, d)
				seen[d.ID] = true
				cur, found = d.ID, true
				break
			}
		}
		if !found {
			return out
		}
	}
}

// TimelineView is a device's or user's history.
type TimelineView struct {
	// Records are the device IDs the timeline covers: this device and the
	// earlier records of the same machine.
	Records []string           `json:"records,omitempty"`
	Events  []store.AuditEntry `json:"events"`
}

func (s *Server) handleDeviceTimeline(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	d := s.tenantDevice(w, r)
	if d == nil {
		return
	}
	ids := []string{d.ID}
	for _, p := range s.predecessors(ctx, d.ID) {
		ids = append(ids, p.ID)
	}
	ev, err := s.cfg.Store.ListAuditFor(ctx, s.cfg.TenantID, store.AuditFilter{Targets: ids, Limit: 500})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "read failed")
		return
	}
	writeJSON(w, http.StatusOK, TimelineView{Records: ids, Events: ev})
}

// tenantDevice loads the {id} device of this tenant or writes a 404.
func (s *Server) tenantDevice(w http.ResponseWriter, r *http.Request) *store.Device {
	d, err := s.cfg.Store.GetDevice(r.Context(), r.PathValue("id"))
	if err != nil || d.TenantID != s.cfg.TenantID {
		writeErr(w, http.StatusNotFound, "not_found", "device not found")
		return nil
	}
	return d
}

// --- device details ---

// DeviceDetailsRequest is the body of PUT /v1/admin/devices/{id}/details.
// Fields left out are kept.
type DeviceDetailsRequest struct {
	Ownership *string `json:"ownership,omitempty"`
	AssetTag  *string `json:"asset_tag,omitempty"`
}

func (s *Server) handleSetDeviceDetails(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	d := s.tenantDevice(w, r)
	if d == nil {
		return
	}
	var req DeviceDetailsRequest
	if !decodeBody(w, r, &req) {
		return
	}
	own, tag := d.Ownership, d.AssetTag
	if req.Ownership != nil {
		own = *req.Ownership
	}
	if req.AssetTag != nil {
		tag = strings.TrimSpace(*req.AssetTag)
	}
	if !store.ValidOwnership(own) {
		writeErr(w, http.StatusBadRequest, "invalid", "ownership must be company, personal or shared")
		return
	}
	if len(tag) > 128 {
		writeErr(w, http.StatusBadRequest, "invalid", "asset_tag must be at most 128 characters")
		return
	}
	if err := s.cfg.Store.SetDeviceDetails(ctx, d.ID, own, tag); err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "could not save")
		return
	}
	s.audit(ctx, actor(ctx), "device.details_changed", d.ID, map[string]string{"ownership": own, "asset_tag": tag})
	s.refreshGroups(ctx, d.ID)
	s.handleGetDevice(w, r)
}

func (s *Server) handleClearReview(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	d := s.tenantDevice(w, r)
	if d == nil {
		return
	}
	if err := s.cfg.Store.SetDeviceReview(ctx, d.ID, ""); err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "could not save")
		return
	}
	if d.ReviewReason != "" {
		s.audit(ctx, actor(ctx), "device.review_cleared", d.ID, map[string]string{"reason": d.ReviewReason})
		s.refreshGroups(ctx, d.ID)
	}
	w.WriteHeader(http.StatusNoContent)
}

// handleDeleteDevice removes a device record that is no longer managed.
// Its history stays in the audit log.
func (s *Server) handleDeleteDevice(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	d := s.tenantDevice(w, r)
	if d == nil {
		return
	}
	if d.Managed() {
		writeErr(w, http.StatusConflict, "managed", "retire or revoke the device before deleting it")
		return
	}
	if err := s.cfg.Store.DeleteDevice(ctx, d.ID); err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "could not delete the device")
		return
	}
	s.audit(ctx, actor(ctx), "device.deleted", d.ID, map[string]string{"hostname": d.Hostname, "serial": d.Serial, "machine_id": d.MachineID})
	s.changed(ctx)
	w.WriteHeader(http.StatusNoContent)
}

// --- Lost mode ---

// setLostMode turns Lost mode on or off and queues the command that tells
// the agent. An empty message or phone uses the tenant's default.
func (s *Server) setLostMode(ctx context.Context, d *store.Device, on bool, message, phone, who string) (*store.Command, error) {
	action := store.ActionClearLostMode
	var at *time.Time
	if on {
		l := s.lifecycle(ctx)
		if strings.TrimSpace(message) == "" {
			message = l.LostMessage
		}
		if strings.TrimSpace(phone) == "" {
			phone = l.LostPhone
		}
		now := time.Now().UTC()
		if d.LostAt != nil {
			now = *d.LostAt
		}
		at, action = &now, store.ActionLostMode
	}
	if err := s.cfg.Store.SetLostMode(ctx, d.ID, at, message, phone); err != nil {
		return nil, err
	}
	// A newer Lost mode command replaces any that has not reached the device.
	if open, err := s.cfg.Store.ListCommands(ctx, d.ID, true); err == nil {
		for _, c := range open {
			if c.Action == store.ActionLostMode || c.Action == store.ActionClearLostMode {
				_ = s.cfg.Store.UpdateCommand(ctx, c.ID, store.CmdCancelled, "replaced by a newer Lost mode change")
			}
		}
	}
	c := &store.Command{ID: "cmd_" + randomHex(10), TenantID: d.TenantID, DeviceID: d.ID, Action: action}
	if err := s.cfg.Store.CreateCommand(ctx, c); err != nil {
		return nil, err
	}
	s.audit(ctx, who, "device.action."+action, d.ID, map[string]string{"command": c.ID, "message": message, "phone": phone})
	s.refreshGroups(ctx, d.ID)
	if conn := s.hub.get(d.ID); conn != nil {
		s.sendCommand(context.WithoutCancel(ctx), conn, c)
		c, _ = s.cfg.Store.GetCommand(ctx, c.ID)
	}
	return c, nil
}

// --- re-enrollment ---

// adoptPrevious links a new enrollment to the records the same machine
// (same machine ID) had before, unless such a record is online now: they
// stop being managed and point at the new one, which
// takes over their user, ownership, asset tag, review flag, Lost mode and
// static groups. It reports whether there was an earlier record.
func (s *Server) adoptPrevious(ctx context.Context, d *store.Device) bool {
	if d.MachineID == "" {
		return false
	}
	devs, err := s.cfg.Store.ListDevices(ctx, s.cfg.TenantID)
	if err != nil {
		return false
	}
	var prev *store.Device
	for i := range devs {
		o := &devs[i]
		if o.ID == d.ID || o.MachineID != d.MachineID || o.ReplacedBy != "" {
			continue
		}
		// A record that is connected right now is another machine with
		// the same machine ID, such as a VM cloned without resetting it.
		if o.Managed() && s.hub.online(o.ID) {
			s.audit(ctx, "device:"+d.ID, "device.duplicate_machine_id", d.ID, map[string]string{"other_id": o.ID, "machine_id": d.MachineID})
			continue
		}
		if o.RevokedAt == nil {
			_ = s.cfg.Store.RevokeDevice(ctx, o.ID, time.Now())
			s.hub.disconnect(o.ID)
		}
		_ = s.cfg.Store.SetReplacedBy(ctx, o.ID, d.ID)
		s.audit(ctx, "device:"+d.ID, "device.replaced", o.ID, map[string]string{"replaced_by": d.ID})
		if prev == nil || o.EnrolledAt.After(prev.EnrolledAt) {
			prev = o
		}
	}
	if prev == nil {
		return false
	}
	l := s.lifecycle(ctx)
	detail := map[string]string{"previous_id": prev.ID}
	_ = s.cfg.Store.SetDeviceDetails(ctx, d.ID, prev.Ownership, prev.AssetTag)
	d.Ownership, d.AssetTag = prev.Ownership, prev.AssetTag
	if prev.ReviewReason != "" {
		_ = s.cfg.Store.SetDeviceReview(ctx, d.ID, prev.ReviewReason)
	}
	if prev.LostAt != nil {
		_ = s.cfg.Store.SetLostMode(ctx, d.ID, prev.LostAt, prev.LostMessage, prev.LostPhone)
		c := &store.Command{ID: "cmd_" + randomHex(10), TenantID: d.TenantID, DeviceID: d.ID, Action: store.ActionLostMode}
		_ = s.cfg.Store.CreateCommand(ctx, c)
		detail["lost_mode"] = "kept"
	}
	if du, err := s.cfg.Store.DeviceUsers(ctx, s.cfg.TenantID); err == nil && du[prev.ID] != "" {
		if l.ReenrollKeepUser {
			if s.cfg.Store.SetDeviceUser(ctx, s.cfg.TenantID, d.ID, du[prev.ID]) == nil {
				detail["user_id"] = du[prev.ID]
			}
		} else {
			detail["previous_user_id"] = du[prev.ID]
		}
	}
	if gs, err := s.cfg.Store.ListGroups(ctx, s.cfg.TenantID); err == nil {
		var joined []string
		for _, g := range gs {
			if !g.Smart && slices.Contains(g.Members, prev.ID) && !slices.Contains(g.Members, d.ID) {
				g.Members = append(g.Members, d.ID)
				if s.cfg.Store.PutGroup(ctx, s.cfg.TenantID, &g) == nil {
					joined = append(joined, g.Name)
				}
			}
		}
		if len(joined) > 0 {
			detail["groups"] = strings.Join(joined, ", ")
		}
	}
	s.audit(ctx, "device:"+d.ID, "device.reenrolled", d.ID, detail)
	return true
}

// --- offboarding ---

// offboard applies the tenant's offboarding rule to a deprovisioned
// user's devices.
func (s *Server) offboard(ctx context.Context, u *store.User) {
	l := s.lifecycle(ctx)
	if l.Offboarding == OffboardNone {
		return
	}
	du, err := s.cfg.Store.DeviceUsers(ctx, s.cfg.TenantID)
	if err != nil {
		return
	}
	who := "system:offboarding"
	reason := fmt.Sprintf("Owner %s was deprovisioned on %s", u.UserName, time.Now().UTC().Format("2006-01-02"))
	for devID, uid := range du {
		if uid != u.ID {
			continue
		}
		d, err := s.cfg.Store.GetDevice(ctx, devID)
		if err != nil || !d.Managed() {
			continue
		}
		_ = s.cfg.Store.SetDeviceReview(ctx, d.ID, reason)
		s.audit(ctx, who, "device.offboarding."+l.Offboarding, d.ID, map[string]string{"user_id": u.ID, "user_name": u.UserName})
		switch l.Offboarding {
		case OffboardLostMode:
			if _, err := s.setLostMode(ctx, d, true, "", "", who); err != nil {
				s.log.Error("offboarding lost mode", "device", d.ID, "err", err)
			}
		case OffboardRetire:
			c := &store.Command{ID: "cmd_" + randomHex(10), TenantID: d.TenantID, DeviceID: d.ID, Action: store.ActionRetire}
			if err := s.cfg.Store.CreateCommand(ctx, c); err != nil {
				s.log.Error("offboarding retire", "device", d.ID, "err", err)
				continue
			}
			s.audit(ctx, who, "device.action.retire", d.ID, map[string]string{"command": c.ID})
			if conn := s.hub.get(d.ID); conn != nil {
				s.sendCommand(context.WithoutCancel(ctx), conn, c)
			}
		}
	}
	s.userChanged(ctx)
}
