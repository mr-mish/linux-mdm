package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/mr-mish/linux-mdm/internal/groups"
	"github.com/mr-mish/linux-mdm/internal/store"
)

var groupNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

// GroupRequest is the body of PUT /v1/admin/groups/{name}.
type GroupRequest struct {
	Description string             `json:"description"`
	Smart       bool               `json:"smart"`
	Criteria    []groups.Criterion `json:"criteria"`
	// Members are device IDs or hostnames; static groups only.
	Members []string `json:"members"`
}

// PreviewRequest is the body of POST /v1/admin/groups/preview.
type PreviewRequest struct {
	Criteria []groups.Criterion `json:"criteria"`
}

// GroupView is a group with the profiles that use it.
type GroupView struct {
	store.Group
	UsedBy []string `json:"used_by"`
}

// InventoryField is one field smart group criteria can use.
type InventoryField struct {
	Key       string   `json:"key"`
	Type      string   `json:"type"`
	Operators []string `json:"operators"`
	// Values are up to 20 values seen in the fleet, for suggestions.
	Values []string `json:"values,omitempty"`
	// Attribute is set for extension attributes.
	Attribute bool `json:"attribute,omitempty"`
}

// Device fields that every device has, whether or not it has reported.
var deviceFields = map[string]string{
	"device.id":            groups.TypeString,
	"device.hostname":      groups.TypeString,
	"device.enrolled_at":   groups.TypeDate,
	"device.last_check_in": groups.TypeDate,
	"os.id":                groups.TypeString,
	"os.version":           groups.TypeString,
	"os.pretty_name":       groups.TypeString,
	"os.kernel":            groups.TypeString,
	"os.arch":              groups.TypeString,
	"agent.version":        groups.TypeString,
	"compliance.issues":    groups.TypeInteger,
	"user.username":        groups.TypeString,
	"user.email":           groups.TypeString,
	"user.full_name":       groups.TypeString,
	"user.department":      groups.TypeString,
	"user.title":           groups.TypeString,
	"user.groups":          groups.TypeString,
	"user.active":          groups.TypeBool,
	"user.state":           groups.TypeString,
	"device.state":         groups.TypeString,
	"device.ownership":     groups.TypeString,
	"device.asset_tag":     groups.TypeString,
	"device.serial":        groups.TypeString,
	"device.needs_review":  groups.TypeBool,
	"device.lost":          groups.TypeBool,
	"login.users":          groups.TypeString,
	"login.last_user":      groups.TypeString,
}

// itemText turns a status item's JSON value into text for criteria.
func itemText(raw json.RawMessage) string {
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return strings.TrimSpace(string(raw))
	}
	switch t := v.(type) {
	case nil:
		return ""
	case string:
		return t
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(t)
	}
	return strings.TrimSpace(string(raw))
}

// inventory collects everything criteria can look at for one device.
func (s *Server) inventory(ctx context.Context, d *store.Device) groups.Inventory {
	inv := groups.Inventory{}
	items, _ := s.cfg.Store.ListStatusItems(ctx, d.ID)
	for _, it := range items {
		inv[it.Key] = itemText(it.Value)
	}
	fill := func(k, v string) {
		if inv[k] == "" && v != "" {
			inv[k] = v
		}
	}
	inv["device.id"] = d.ID
	fill("device.hostname", d.Hostname)
	fill("os.id", d.OSID)
	fill("os.version", d.OSVersion)
	fill("os.pretty_name", d.OSPretty)
	fill("os.kernel", d.Kernel)
	fill("os.arch", d.Arch)
	fill("agent.version", d.AgentVersion)
	inv["device.enrolled_at"] = d.EnrolledAt.UTC().Format(time.RFC3339)
	if d.LastSeenAt != nil {
		inv["device.last_check_in"] = d.LastSeenAt.UTC().Format(time.RFC3339)
	}
	inv["device.state"] = d.State(time.Now(), s.lifecycle(ctx).inactiveAfter())
	inv["device.ownership"] = d.Ownership
	fill("device.asset_tag", d.AssetTag)
	fill("device.serial", d.Serial)
	inv["device.needs_review"] = strconv.FormatBool(d.ReviewReason != "")
	inv["device.lost"] = strconv.FormatBool(d.LostAt != nil)
	issues := 0
	if views, err := s.declarationViews(ctx, d); err == nil {
		for _, v := range views {
			if v.State == "drifted" || v.State == "failed" || v.State == stateConflict {
				issues++
			}
		}
	}
	inv["compliance.issues"] = strconv.Itoa(issues)
	if ix, err := s.loadUsers(ctx); err == nil {
		ownerInventory(ix, d.ID, inv)
	}
	return inv
}

// activeDevices lists devices that are neither revoked nor retired.
func (s *Server) activeDevices(ctx context.Context) ([]store.Device, error) {
	devs, err := s.cfg.Store.ListDevices(ctx, s.cfg.TenantID)
	if err != nil {
		return nil, err
	}
	out := devs[:0]
	for _, d := range devs {
		if d.Managed() {
			out = append(out, d)
		}
	}
	return out, nil
}

// refreshGroups recomputes smart group membership, for one device or
// (with an empty id) for all of them, and pushes new bundles if any
// membership changed.
func (s *Server) refreshGroups(ctx context.Context, only string) {
	s.groupMu.Lock()
	defer s.groupMu.Unlock()
	gs, err := s.cfg.Store.ListGroups(ctx, s.cfg.TenantID)
	if err != nil {
		s.log.Error("list groups", "err", err)
		return
	}
	var smart []store.Group
	for _, g := range gs {
		if g.Smart {
			smart = append(smart, g)
		}
	}
	if len(smart) == 0 {
		return
	}
	devs, err := s.activeDevices(ctx)
	if err != nil {
		s.log.Error("list devices", "err", err)
		return
	}
	now := time.Now()
	invs := map[string]groups.Inventory{}
	for i := range devs {
		if only == "" || devs[i].ID == only {
			invs[devs[i].ID] = s.inventory(ctx, &devs[i])
		}
	}
	changed := false
	for _, g := range smart {
		var members []string
		if only != "" {
			for _, m := range g.Members {
				if m != only {
					members = append(members, m)
				}
			}
		}
		for id, inv := range invs {
			ok, err := groups.Match(g.Criteria, inv, now)
			if err != nil {
				s.log.Warn("smart group criteria", "group", g.Name, "err", err)
				break
			}
			if ok {
				members = append(members, id)
			}
		}
		sort.Strings(members)
		members = slices.Compact(members)
		old := slices.Clone(g.Members)
		sort.Strings(old)
		if slices.Equal(old, members) {
			continue
		}
		if err := s.cfg.Store.SetGroupMembers(ctx, s.cfg.TenantID, g.Name, members); err != nil {
			s.log.Error("set group members", "group", g.Name, "err", err)
			continue
		}
		changed = true
		var added, removed []string
		for _, m := range members {
			if !slices.Contains(old, m) {
				added = append(added, m)
			}
		}
		for _, m := range old {
			if !slices.Contains(members, m) {
				removed = append(removed, m)
			}
		}
		s.audit(ctx, "system", "group.membership_changed", g.Name, map[string]any{"added": added, "removed": removed})
		s.log.Info("smart group membership changed", "group", g.Name, "added", added, "removed", removed)
	}
	if changed {
		s.changed(ctx)
	}
}

// refreshLoop re-evaluates smart groups now and then, so criteria such as
// "last check-in more than 7 days ago" move devices without new reports.
func (s *Server) refreshLoop(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.refreshGroups(ctx, "")
		}
	}
}

// resolveDevices turns device IDs or hostnames into device IDs.
func (s *Server) resolveDevices(ctx context.Context, names []string) ([]string, error) {
	devs, err := s.activeDevices(ctx)
	if err != nil {
		return nil, err
	}
	out := []string{}
	for _, n := range names {
		var match []string
		for _, d := range devs {
			if d.ID == n || strings.EqualFold(d.Hostname, n) {
				match = append(match, d.ID)
			}
		}
		switch len(match) {
		case 0:
			return nil, fmt.Errorf("no device %q", n)
		case 1:
			out = append(out, match[0])
		default:
			return nil, fmt.Errorf("%d devices are called %q; use their IDs", len(match), n)
		}
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}

// groupUsers lists profiles whose scope names the group.
func (s *Server) groupUsers(ctx context.Context, name string) []string {
	out := []string{}
	ps, _ := s.cfg.Store.ListProfiles(ctx, s.cfg.TenantID)
	t := store.GroupTarget(name)
	for _, p := range ps {
		if !reservedProfile(p.Name) && (slices.Contains(p.Targets, t) || slices.Contains(p.Exclusions, t)) {
			out = append(out, p.Name)
		}
	}
	pols, _ := s.cfg.Store.ListPolicies(ctx, s.cfg.TenantID)
	for _, p := range pols {
		if slices.Contains(p.Targets, t) || slices.Contains(p.Exclusions, t) {
			out = append(out, "policy "+p.Name)
		}
	}
	return out
}

func (s *Server) handleListGroups(w http.ResponseWriter, r *http.Request) {
	gs, err := s.cfg.Store.ListGroups(r.Context(), s.cfg.TenantID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "list failed")
		return
	}
	out := []GroupView{}
	for _, g := range gs {
		out = append(out, GroupView{Group: g, UsedBy: s.groupUsers(r.Context(), g.Name)})
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleGetGroup(w http.ResponseWriter, r *http.Request) {
	g, err := s.cfg.Store.GetGroup(r.Context(), s.cfg.TenantID, r.PathValue("name"))
	if err != nil {
		writeErr(w, http.StatusNotFound, "not_found", "group not found")
		return
	}
	writeJSON(w, http.StatusOK, GroupView{Group: *g, UsedBy: s.groupUsers(r.Context(), g.Name)})
}

func (s *Server) handlePutGroup(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	name := r.PathValue("name")
	if !groupNameRE.MatchString(name) {
		writeErr(w, http.StatusBadRequest, "bad_request", "group name must be lower-case letters, digits and dashes")
		return
	}
	var req GroupRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", "invalid JSON body: "+err.Error())
		return
	}
	if cur, err := s.cfg.Store.GetGroup(ctx, s.cfg.TenantID, name); err == nil && cur.Smart != req.Smart {
		writeErr(w, http.StatusConflict, "conflict", "a group can't switch between smart and static; create a new group")
		return
	}
	g := store.Group{Name: name, Description: req.Description, Smart: req.Smart}
	if req.Smart {
		if len(req.Members) > 0 {
			writeErr(w, http.StatusBadRequest, "bad_request", "a smart group's members come from its criteria")
			return
		}
		if err := groups.Validate(req.Criteria); err != nil {
			writeErr(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
		g.Criteria = req.Criteria
	} else {
		if len(req.Criteria) > 0 {
			writeErr(w, http.StatusBadRequest, "bad_request", "a static group has members, not criteria")
			return
		}
		ids, err := s.resolveDevices(ctx, req.Members)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
		g.Members = ids
	}
	if err := s.cfg.Store.PutGroup(ctx, s.cfg.TenantID, &g); err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "save failed")
		return
	}
	s.audit(ctx, actor(ctx), "group.updated", name, map[string]any{"smart": g.Smart, "criteria": g.Criteria, "members": g.Members})
	if g.Smart {
		s.refreshGroups(ctx, "")
	}
	// Membership may have changed for profiles scoped to this group.
	s.changed(ctx)
	s.handleGetGroup(w, r)
}

func (s *Server) handleDeleteGroup(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	name := r.PathValue("name")
	if users := s.groupUsers(ctx, name); len(users) > 0 {
		writeErr(w, http.StatusConflict, "conflict", fmt.Sprintf("group %q is used by profile %s; change their scope first", name, strings.Join(users, ", ")))
		return
	}
	if err := s.cfg.Store.DeleteGroup(ctx, s.cfg.TenantID, name); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "not_found", "group not found")
			return
		}
		writeErr(w, http.StatusInternalServerError, "internal", "delete failed")
		return
	}
	s.audit(ctx, actor(ctx), "group.deleted", name, nil)
	s.changed(ctx)
	w.WriteHeader(http.StatusNoContent)
}

// handlePreviewGroup returns the devices that criteria match today,
// without saving anything.
func (s *Server) handlePreviewGroup(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var req PreviewRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	if err := groups.Validate(req.Criteria); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	devs, err := s.activeDevices(ctx)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "list failed")
		return
	}
	out := []string{}
	now := time.Now()
	for i := range devs {
		if ok, _ := groups.Match(req.Criteria, s.inventory(ctx, &devs[i]), now); ok {
			out = append(out, devs[i].ID)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"members": out})
}

// handleInventoryFields lists fields for smart group criteria: the fixed
// device fields, every status item key the fleet reports, and extension
// attributes.
func (s *Server) handleInventoryFields(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	types := map[string]string{}
	values := map[string][]string{}
	for k, t := range deviceFields {
		types[k] = t
	}
	devs, _ := s.activeDevices(ctx)
	for i := range devs {
		for k, v := range s.inventory(ctx, &devs[i]) {
			if _, ok := types[k]; !ok {
				types[k] = guessType(v)
			}
			if v != "" && len(values[k]) < 20 && !slices.Contains(values[k], v) && types[k] != groups.TypeDate {
				values[k] = append(values[k], v)
			}
		}
	}
	attrs := map[string]bool{}
	as, _ := s.cfg.Store.ListAttributes(ctx, s.cfg.TenantID)
	for _, a := range as {
		types[a.Key()] = map[string]string{store.AttrInteger: groups.TypeInteger, store.AttrDate: groups.TypeDate}[a.DataType]
		if types[a.Key()] == "" {
			types[a.Key()] = groups.TypeString
		}
		attrs[a.Key()] = true
		if a.InputType == store.InputPopup {
			values[a.Key()] = a.Choices
		}
	}
	out := []InventoryField{}
	for k, t := range types {
		vs := values[k]
		sort.Strings(vs)
		out = append(out, InventoryField{Key: k, Type: t, Operators: groups.OperatorsFor(t), Values: vs, Attribute: attrs[k]})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	writeJSON(w, http.StatusOK, out)
}

func guessType(v string) string {
	switch {
	case v == "true" || v == "false":
		return groups.TypeBool
	case v == "":
		return groups.TypeString
	}
	if _, err := strconv.ParseInt(v, 10, 64); err == nil {
		return groups.TypeInteger
	}
	if _, err := time.Parse(time.RFC3339, v); err == nil {
		return groups.TypeDate
	}
	return groups.TypeString
}
