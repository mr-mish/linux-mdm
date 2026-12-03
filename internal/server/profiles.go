package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"

	"github.com/mr-mish/linux-mdm/internal/declaration"
	"github.com/mr-mish/linux-mdm/internal/protocol"
	"github.com/mr-mish/linux-mdm/internal/store"
)

// ProfileRequest is the body of PUT /v1/admin/profiles/{name}.
type ProfileRequest struct {
	Enforcement  string              `json:"enforcement"`
	Declarations []ConfigDeclaration `json:"declarations"`
	// SelfService offers the profile in Self Service: it reaches only the
	// devices in scope whose user installs it.
	SelfService *protocol.SelfService `json:"self_service,omitempty"`
}

// ProfileView is a profile as the admin API shows it.
type ProfileView struct {
	store.Profile
	SelfService *protocol.SelfService `json:"self_service,omitempty"`
}

// ConfigDeclaration is a configuration as an admin writes it. An empty
// Identifier gets DefaultIdentifier.
type ConfigDeclaration struct {
	Identifier string          `json:"identifier,omitempty"`
	Domain     string          `json:"domain"`
	Settings   json.RawMessage `json:"settings"`
}

// AssignRequest is the body of PUT /v1/admin/profiles/{name}/assignments.
// The profile applies to every device matched by a target and not matched
// by an exclusion. Entries are "all", device IDs or "group:<name>".
type AssignRequest struct {
	Targets    []string `json:"targets"`
	Exclusions []string `json:"exclusions,omitempty"`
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
	if err := validateSelfService(req.SelfService); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", err.Error())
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
		p.Targets, p.Exclusions = cur.Targets, cur.Exclusions
	}
	all, err := s.withChange(r.Context(), p)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "could not load profiles")
		return
	}
	if err := s.checkConflicts(r.Context(), all); err != nil {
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
	if err := s.cfg.Store.SetSelfServiceProfile(r.Context(), s.cfg.TenantID, name, req.SelfService); err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "save failed")
		return
	}
	s.audit(r.Context(), "admin", "profile.updated", name, map[string]any{"enforcement": p.Enforcement, "versions": versions, "self_service": req.SelfService != nil})
	s.changed(r.Context())
	writeJSON(w, http.StatusOK, ProfileView{Profile: p, SelfService: req.SelfService})
}

func (s *Server) handleListProfiles(w http.ResponseWriter, r *http.Request) {
	ps, err := s.cfg.Store.ListProfiles(r.Context(), s.cfg.TenantID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "list failed")
		return
	}
	ss, _ := s.cfg.Store.SelfServiceProfiles(r.Context(), s.cfg.TenantID)
	out := []ProfileView{}
	for _, p := range ps {
		if !reservedProfile(p.Name) {
			out = append(out, ProfileView{Profile: p, SelfService: selfServiceOf(ss, p.Name)})
		}
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleGetProfile(w http.ResponseWriter, r *http.Request) {
	p, err := s.cfg.Store.GetProfile(r.Context(), s.cfg.TenantID, r.PathValue("name"))
	if err != nil || reservedProfile(p.Name) {
		writeErr(w, http.StatusNotFound, "not_found", "profile not found")
		return
	}
	ss, _ := s.cfg.Store.SelfServiceProfiles(r.Context(), s.cfg.TenantID)
	writeJSON(w, http.StatusOK, ProfileView{Profile: *p, SelfService: selfServiceOf(ss, p.Name)})
}

func selfServiceOf(m map[string]protocol.SelfService, name string) *protocol.SelfService {
	if v, ok := m[name]; ok {
		return &v
	}
	return nil
}

func (s *Server) handleDeleteProfile(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if reservedProfile(name) {
		writeErr(w, http.StatusNotFound, "not_found", "profile not found")
		return
	}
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
	if reservedProfile(name) {
		writeErr(w, http.StatusNotFound, "not_found", "profile not found")
		return
	}
	scope := store.Scope{Targets: req.Targets, Exclusions: req.Exclusions}
	if err := s.checkScope(r.Context(), scope); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	cur, err := s.cfg.Store.GetProfile(r.Context(), s.cfg.TenantID, name)
	if err != nil {
		writeErr(w, http.StatusNotFound, "not_found", "profile not found")
		return
	}
	cur.Targets, cur.Exclusions = scope.Targets, scope.Exclusions
	all, err := s.withChange(r.Context(), *cur)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "could not load profiles")
		return
	}
	if err := s.checkConflicts(r.Context(), all); err != nil {
		writeErr(w, http.StatusConflict, "conflict", err.Error())
		return
	}
	if err := s.cfg.Store.SetAssignments(r.Context(), s.cfg.TenantID, name, scope); err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "assign failed")
		return
	}
	s.audit(r.Context(), "admin", "profile.assigned", name, map[string]any{"targets": req.Targets, "exclusions": req.Exclusions})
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
	Groups       []string           `json:"groups"`
	Policies     []DevicePolicyView `json:"policies"`
	Declarations []DeclarationView  `json:"declarations"`
	Items        []store.StatusItem `json:"items"`
	// SelfService are the Self Service profiles offered to the device.
	SelfService []protocol.SelfServiceProfile `json:"self_service"`
}

const (
	statePending  = "pending"
	stateConflict = "conflict"
)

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
	view.Groups = s.deviceGroups(ctx, d.ID)
	view.Policies = s.devicePolicyViews(ctx, d.ID)
	_, view.SelfService, _ = s.deviceDeclarations(ctx, d.TenantID, d.ID)
	if view.SelfService == nil {
		view.SelfService = []protocol.SelfServiceProfile{}
	}
	view.Items, _ = s.cfg.Store.ListStatusItems(ctx, d.ID)
	if view.Items == nil {
		view.Items = []store.StatusItem{}
	}
	writeJSON(w, http.StatusOK, view)
}

// declarationViews compares what a device should have with what it last
// reported.
func (s *Server) declarationViews(ctx context.Context, d *store.Device) ([]DeclarationView, error) {
	want, _, err := s.deviceDeclarations(ctx, d.TenantID, d.ID)
	if err != nil {
		return nil, err
	}
	_, skipped := resolveDomainConflicts(want)
	got, _ := s.cfg.Store.ListDeclarationStatus(ctx, d.ID)
	reported := map[string]store.DeclarationStatus{}
	for _, g := range got {
		reported[g.Identifier] = g
	}
	out := []DeclarationView{}
	for _, a := range want {
		v := DeclarationView{Identifier: a.Identifier, Domain: domainOf(a.Declaration), Profile: a.Profile, Enforcement: a.Enforcement, Version: a.Version, State: statePending}
		if reservedProfile(a.Profile) {
			continue
		}
		if why, ok := skipped[a.Identifier]; ok {
			v.State, v.Reason = stateConflict, why
			out = append(out, v)
			continue
		}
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
