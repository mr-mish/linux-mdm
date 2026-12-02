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
	"strings"

	"github.com/mr-mish/linux-mdm/internal/declaration"
	"github.com/mr-mish/linux-mdm/internal/store"
)

// ProfileRequest is the body of PUT /v1/admin/profiles/{name}.
type ProfileRequest struct {
	Enforcement  string              `json:"enforcement"`
	Declarations []ConfigDeclaration `json:"declarations"`
}

// ConfigDeclaration is a configuration as an admin writes it. An empty
// Identifier gets DefaultIdentifier.
type ConfigDeclaration struct {
	Identifier string          `json:"identifier,omitempty"`
	Domain     string          `json:"domain"`
	Settings   json.RawMessage `json:"settings"`
}

// AssignRequest is the body of PUT /v1/admin/profiles/{name}/assignments.
type AssignRequest struct {
	// Targets are device IDs, or "all".
	Targets []string `json:"targets"`
}

var (
	profileNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	domainRE      = regexp.MustCompile(`^[a-z0-9]+(\.[a-z0-9-]+)+$`)
)

// DefaultIdentifier names a profile's declaration for a domain.
func DefaultIdentifier(profile, domain string) string {
	return "com.linuxmdm." + profile + "." + domain
}

func domainOf(d declaration.Declaration) string {
	var p struct {
		Domain string `json:"domain"`
	}
	_ = json.Unmarshal(d.Payload, &p)
	return p.Domain
}

// checkConflicts implements the conflict rule: two profiles that can land
// on the same device must not configure the same domain. Conflicts are
// surfaced to the admin instead of being resolved silently.
func checkConflicts(profiles []store.Profile) error {
	overlap := func(a, b []string) bool {
		if len(a) == 0 || len(b) == 0 {
			return false
		}
		if slices.Contains(a, store.AssignAll) || slices.Contains(b, store.AssignAll) {
			return true
		}
		for _, t := range a {
			if slices.Contains(b, t) {
				return true
			}
		}
		return false
	}
	var problems []string
	for i := range profiles {
		for j := i + 1; j < len(profiles); j++ {
			a, b := profiles[i], profiles[j]
			if !overlap(a.Targets, b.Targets) {
				continue
			}
			for _, da := range a.Declarations {
				for _, db := range b.Declarations {
					if dom := domainOf(da); dom != "" && dom == domainOf(db) {
						problems = append(problems, fmt.Sprintf("%s is configured by both %q and %q", dom, a.Name, b.Name))
					}
				}
			}
		}
	}
	if len(problems) > 0 {
		sort.Strings(problems)
		return fmt.Errorf("conflict: %s", strings.Join(slices.Compact(problems), "; "))
	}
	return nil
}

// withChange returns all profiles with one replaced or added.
func (s *Server) withChange(ctx context.Context, changed store.Profile) ([]store.Profile, error) {
	all, err := s.cfg.Store.ListProfiles(ctx, s.cfg.TenantID)
	if err != nil {
		return nil, err
	}
	found := false
	for i := range all {
		if all[i].Name == changed.Name {
			all[i], found = changed, true
		}
	}
	if !found {
		all = append(all, changed)
	}
	return all, nil
}

func (s *Server) changed(ctx context.Context) {
	if err := s.cfg.Notifier.Publish(ctx, s.cfg.TenantID); err != nil {
		s.log.Error("publish change", "err", err)
	}
}

func (s *Server) handlePutProfile(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if !profileNameRE.MatchString(name) {
		writeErr(w, http.StatusBadRequest, "bad_request", "profile name must be lower-case letters, digits and dashes")
		return
	}
	var req ProfileRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", "invalid JSON body: "+err.Error())
		return
	}
	if req.Enforcement == "" {
		req.Enforcement = store.EnforceRemediate
	}
	if req.Enforcement != store.EnforceReport && req.Enforcement != store.EnforceRemediate {
		writeErr(w, http.StatusBadRequest, "bad_request", "enforcement must be report or remediate")
		return
	}
	p := store.Profile{Name: name, Enforcement: req.Enforcement}
	seenDomain := map[string]bool{}
	for _, c := range req.Declarations {
		if !domainRE.MatchString(c.Domain) {
			writeErr(w, http.StatusBadRequest, "bad_request", fmt.Sprintf("%s: invalid domain %q", c.Identifier, c.Domain))
			return
		}
		if c.Identifier == "" {
			c.Identifier = DefaultIdentifier(name, c.Domain)
		}
		if err := s.cfg.ValidateSettings(c.Domain, c.Settings); err != nil {
			writeErr(w, http.StatusBadRequest, "bad_request", fmt.Sprintf("%s: %v", c.Domain, err))
			return
		}
		if seenDomain[c.Domain] {
			writeErr(w, http.StatusBadRequest, "bad_request", fmt.Sprintf("domain %s appears twice in the profile", c.Domain))
			return
		}
		seenDomain[c.Domain] = true
		settings := c.Settings
		if len(settings) == 0 {
			settings = json.RawMessage(`{}`)
		}
		payload, _ := json.Marshal(map[string]json.RawMessage{"domain": json.RawMessage(fmt.Sprintf("%q", c.Domain)), "settings": settings})
		d := declaration.Declaration{Identifier: c.Identifier, Type: declaration.TypeConfiguration, Version: 1, Payload: payload}
		if err := d.Validate(); err != nil {
			writeErr(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
		p.Declarations = append(p.Declarations, d)
	}
	if cur, err := s.cfg.Store.GetProfile(r.Context(), s.cfg.TenantID, name); err == nil {
		p.Targets = cur.Targets
	}
	all, err := s.withChange(r.Context(), p)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "could not load profiles")
		return
	}
	if err := checkConflicts(all); err != nil {
		writeErr(w, http.StatusConflict, "conflict", err.Error())
		return
	}
	if err := s.cfg.Store.PutProfile(r.Context(), s.cfg.TenantID, &p); err != nil {
		if errors.Is(err, store.ErrIdentifierOwned) {
			writeErr(w, http.StatusConflict, "conflict", err.Error())
			return
		}
		writeErr(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	versions := map[string]uint64{}
	for _, d := range p.Declarations {
		versions[d.Identifier] = d.Version
	}
	s.audit(r.Context(), "admin", "profile.updated", name, map[string]any{"enforcement": p.Enforcement, "versions": versions})
	s.changed(r.Context())
	writeJSON(w, http.StatusOK, p)
}

func (s *Server) handleListProfiles(w http.ResponseWriter, r *http.Request) {
	ps, err := s.cfg.Store.ListProfiles(r.Context(), s.cfg.TenantID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "list failed")
		return
	}
	if ps == nil {
		ps = []store.Profile{}
	}
	writeJSON(w, http.StatusOK, ps)
}

func (s *Server) handleGetProfile(w http.ResponseWriter, r *http.Request) {
	p, err := s.cfg.Store.GetProfile(r.Context(), s.cfg.TenantID, r.PathValue("name"))
	if err != nil {
		writeErr(w, http.StatusNotFound, "not_found", "profile not found")
		return
	}
	writeJSON(w, http.StatusOK, p)
}

func (s *Server) handleDeleteProfile(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if err := s.cfg.Store.DeleteProfile(r.Context(), s.cfg.TenantID, name); err != nil {
		writeErr(w, http.StatusNotFound, "not_found", "profile not found")
		return
	}
	s.audit(r.Context(), "admin", "profile.deleted", name, nil)
	s.changed(r.Context())
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleAssign(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	var req AssignRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	for _, t := range req.Targets {
		if t == store.AssignAll {
			continue
		}
		if d, err := s.cfg.Store.GetDevice(r.Context(), t); err != nil || d.TenantID != s.cfg.TenantID {
			writeErr(w, http.StatusBadRequest, "bad_request", fmt.Sprintf("unknown device %q", t))
			return
		}
	}
	cur, err := s.cfg.Store.GetProfile(r.Context(), s.cfg.TenantID, name)
	if err != nil {
		writeErr(w, http.StatusNotFound, "not_found", "profile not found")
		return
	}
	cur.Targets = req.Targets
	all, err := s.withChange(r.Context(), *cur)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "could not load profiles")
		return
	}
	if err := checkConflicts(all); err != nil {
		writeErr(w, http.StatusConflict, "conflict", err.Error())
		return
	}
	if err := s.cfg.Store.SetAssignments(r.Context(), s.cfg.TenantID, name, req.Targets); err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "assign failed")
		return
	}
	s.audit(r.Context(), "admin", "profile.assigned", name, map[string]any{"targets": req.Targets})
	s.changed(r.Context())
	cur, _ = s.cfg.Store.GetProfile(r.Context(), s.cfg.TenantID, name)
	writeJSON(w, http.StatusOK, cur)
}

// DeclarationView is one declaration's desired and reported state.
type DeclarationView struct {
	Identifier      string `json:"identifier"`
	Domain          string `json:"domain"`
	Profile         string `json:"profile"`
	Enforcement     string `json:"enforcement"`
	Version         uint64 `json:"version"`
	State           string `json:"state"` // applied, drifted, failed, unsupported, pending
	Reason          string `json:"reason,omitempty"`
	ReportedVersion uint64 `json:"reported_version,omitempty"`
	UpdatedAt       string `json:"updated_at,omitempty"`
}

// DeviceStatusView is returned by GET /v1/admin/devices/{id}/status.
type DeviceStatusView struct {
	Device       DeviceView         `json:"device"`
	Declarations []DeclarationView  `json:"declarations"`
	Items        []store.StatusItem `json:"items"`
}

const statePending = "pending"

func (s *Server) handleDeviceStatus(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	d, err := s.cfg.Store.GetDevice(ctx, r.PathValue("id"))
	if err != nil || d.TenantID != s.cfg.TenantID {
		writeErr(w, http.StatusNotFound, "not_found", "device not found")
		return
	}
	decls, err := s.declarationViews(ctx, d)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "status failed")
		return
	}
	view := DeviceStatusView{Device: DeviceView{Device: *d, Online: s.hub.online(d.ID)}, Declarations: decls}
	view.Items, _ = s.cfg.Store.ListStatusItems(ctx, d.ID)
	if view.Items == nil {
		view.Items = []store.StatusItem{}
	}
	writeJSON(w, http.StatusOK, view)
}

// declarationViews compares what a device should have with what it last
// reported.
func (s *Server) declarationViews(ctx context.Context, d *store.Device) ([]DeclarationView, error) {
	want, err := s.cfg.Store.DeviceDeclarations(ctx, d.TenantID, d.ID)
	if err != nil {
		return nil, err
	}
	got, _ := s.cfg.Store.ListDeclarationStatus(ctx, d.ID)
	reported := map[string]store.DeclarationStatus{}
	for _, g := range got {
		reported[g.Identifier] = g
	}
	out := []DeclarationView{}
	for _, a := range want {
		v := DeclarationView{Identifier: a.Identifier, Domain: domainOf(a.Declaration), Profile: a.Profile, Enforcement: a.Enforcement, Version: a.Version, State: statePending}
		if rep, ok := reported[a.Identifier]; ok {
			v.ReportedVersion, v.UpdatedAt = rep.Version, rep.UpdatedAt.UTC().Format("2006-01-02T15:04:05Z")
			if rep.Version == a.Version {
				v.State, v.Reason = rep.State, rep.Reason
			}
		}
		out = append(out, v)
	}
	return out, nil
}
