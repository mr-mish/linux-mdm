package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/mr-mish/linux-mdm/internal/declaration"
	"github.com/mr-mish/linux-mdm/internal/protocol"
	"github.com/mr-mish/linux-mdm/internal/store"
)

const (
	// policyPrefix starts the identifier of every policy declaration.
	policyPrefix     = "com.linuxmdm.policy."
	maxScriptBody    = 256 << 10
	maxScriptTimeout = 2 * time.Hour
	maxRunOutput     = 64 << 10
)

var (
	eventRE   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)
	osIDRE    = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]*$`)
	pkgNameRE = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9.+_-]*$`)
	procRE    = regexp.MustCompile(`^[^/\s]{1,64}$`)

	triggers    = []string{protocol.TriggerCheckIn, protocol.TriggerStartup, protocol.TriggerLogin, protocol.TriggerNetwork, protocol.TriggerEnrollment, protocol.TriggerCustom}
	frequencies = []string{protocol.FrequencyOncePerComputer, protocol.FrequencyOncePerUserPerComputer, protocol.FrequencyOncePerUser, protocol.FrequencyDaily, protocol.FrequencyWeekly, protocol.FrequencyMonthly, protocol.FrequencyOngoing}
)

// ScriptRequest is the body of PUT /v1/admin/scripts/{name}.
type ScriptRequest struct {
	Category string `json:"category"`
	Notes    string `json:"notes"`
	Body     string `json:"body"`
	// Parameters label $4 to $11.
	Parameters     []string `json:"parameters"`
	TimeoutSeconds int      `json:"timeout_seconds"`
	OSIDs          []string `json:"os_ids"`
}

// PolicyRequest is the body of PUT /v1/admin/policies/{name}.
type PolicyRequest struct {
	// Enabled defaults to true.
	Enabled     *bool    `json:"enabled"`
	Category    string   `json:"category"`
	Triggers    []string `json:"triggers"`
	CustomEvent string   `json:"custom_event"`
	// Frequency defaults to once_per_computer.
	Frequency  string                 `json:"frequency"`
	Targets    []string               `json:"targets"`
	Exclusions []string               `json:"exclusions"`
	Retry      *protocol.PolicyRetry  `json:"retry,omitempty"`
	Limits     *protocol.PolicyLimits `json:"limits,omitempty"`
	// SelfService offers the policy in Self Service; such a policy needs
	// no trigger.
	SelfService *protocol.SelfService `json:"self_service,omitempty"`
	// UserInteraction shows the logged-in user a message before and after
	// a run, and can let them defer it.
	UserInteraction *protocol.PolicyUserInteraction `json:"user_interaction,omitempty"`
	store.PolicySpec
}

// FlushRequest is the body of POST /v1/admin/policies/{name}/flush.
type FlushRequest struct {
	// Device limits the flush to one device; empty flushes every device.
	Device string `json:"device"`
}

// PolicyView is a policy as the admin API shows it.
type PolicyView struct {
	store.Policy
	// Devices is how many devices the policy is scoped to today.
	Devices int `json:"devices"`
}

// DevicePolicyView is a policy in scope for a device, with its last run.
type DevicePolicyView struct {
	Name      string           `json:"name"`
	Version   uint64           `json:"version"`
	Triggers  []string         `json:"triggers"`
	Event     string           `json:"custom_event,omitempty"`
	Frequency string           `json:"frequency"`
	LastRun   *store.PolicyRun `json:"last_run,omitempty"`
}

// policyDevices says whether a scope covers a device in the given groups.
func inScope(targets, exclusions []string, deviceID string, groups []string) bool {
	match := func(list []string) bool {
		for _, t := range list {
			if t == store.AssignAll || t == deviceID {
				return true
			}
			if g, ok := store.GroupName(t); ok && slices.Contains(groups, g) {
				return true
			}
		}
		return false
	}
	return match(targets) && !match(exclusions)
}

// devicePolicies returns the enabled policies scoped to a device.
func (s *Server) devicePolicies(ctx context.Context, deviceID string) ([]store.Policy, error) {
	ps, err := s.cfg.Store.ListPolicies(ctx, s.cfg.TenantID)
	if err != nil {
		return nil, err
	}
	groups := s.deviceGroups(ctx, deviceID)
	var out []store.Policy
	for _, p := range ps {
		if p.Enabled && inScope(p.Targets, p.Exclusions, deviceID, groups) {
			out = append(out, p)
		}
	}
	return out, nil
}

// policyDeclarations builds the signed declarations that carry a device's
// policies, with scripts resolved from the library.
func (s *Server) policyDeclarations(ctx context.Context, deviceID string) ([]declaration.Declaration, error) {
	ps, err := s.devicePolicies(ctx, deviceID)
	if err != nil || len(ps) == 0 {
		return nil, err
	}
	scripts := map[string]store.Script{}
	ss, err := s.cfg.Store.ListScripts(ctx, s.cfg.TenantID)
	if err != nil {
		return nil, err
	}
	for _, sc := range ss {
		scripts[sc.Name] = sc
	}
	var out []declaration.Declaration
	for _, p := range ps {
		pd := protocol.PolicyDeclaration{
			Kind: protocol.KindPolicy, Name: p.Name, Triggers: p.Triggers, CustomEvent: p.CustomEvent, Frequency: p.Frequency,
			CheckInSeconds: int(s.cfg.CheckIn / time.Second),
			Packages:       p.Spec.Packages, Files: p.Spec.Files, Maintenance: p.Spec.Maintenance,
			Retry: p.Retry, Limits: p.Limits, SelfService: p.SelfService, UserInteraction: p.UserInteraction,
		}
		fl, err := s.cfg.Store.PolicyFlushes(ctx, s.cfg.TenantID, p.Name)
		if err != nil {
			return nil, err
		}
		for _, d := range []string{"", deviceID} {
			if at, ok := fl[d]; ok && at.Unix() > pd.ResetAt {
				pd.ResetAt = at.Unix()
			}
		}
		if p.Frequency == protocol.FrequencyOncePerUser {
			runs, err := s.cfg.Store.ListPolicyRuns(ctx, s.cfg.TenantID, store.RunFilter{Policy: p.Name, Limit: 1000})
			if err != nil {
				return nil, err
			}
			for _, r := range runs {
				if r.Status == protocol.RunSucceeded && r.User != "" && !slices.Contains(pd.DoneUsers, r.User) {
					pd.DoneUsers = append(pd.DoneUsers, r.User)
				}
			}
			slices.Sort(pd.DoneUsers)
		}
		for _, ref := range p.Spec.Scripts {
			sc, ok := scripts[ref.Name]
			if !ok {
				// Deleting a script in use is refused, so this is a race;
				// the next change pushes a complete bundle.
				s.log.Warn("policy uses a missing script", "policy", p.Name, "script", ref.Name)
				continue
			}
			timeout := sc.TimeoutSeconds
			if timeout <= 0 {
				timeout = 600
			}
			pd.Scripts = append(pd.Scripts, protocol.PolicyScript{
				Name: sc.Name, Priority: ref.Priority, Body: sc.Body, Parameters: ref.Parameters, TimeoutSeconds: timeout, OSIDs: sc.OSIDs,
			})
		}
		raw, err := json.Marshal(pd)
		if err != nil {
			return nil, err
		}
		d := declaration.Declaration{Identifier: policyPrefix + p.Name, Type: declaration.TypeManagement, Version: p.Version, Payload: raw}
		if d.ServerToken, err = d.ComputeServerToken(); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, nil
}

// storePolicyRuns records runs a device reported. A successful
// once-per-user run changes other devices' bundles, so they learn the
// user is done.
func (s *Server) storePolicyRuns(ctx context.Context, deviceID string, runs []protocol.PolicyRun) {
	out := make([]store.PolicyRun, 0, len(runs))
	notify := false
	for _, r := range runs {
		o := strings.ToValidUTF8(strings.ReplaceAll(r.Output, "\x00", ""), "?")
		if len(o) > maxRunOutput {
			o = strings.ToValidUTF8(o[:maxRunOutput], "") + "\n[output truncated]"
		}
		out = append(out, store.PolicyRun{
			Policy: r.Policy, Version: r.Version, Trigger: r.Trigger, User: r.User, Status: r.Status, Output: o,
			StartedAt: time.Unix(r.StartedAt, 0).UTC(), FinishedAt: time.Unix(r.FinishedAt, 0).UTC(),
		})
		if r.Status == protocol.RunSucceeded && r.User != "" {
			if p, err := s.cfg.Store.GetPolicy(ctx, s.cfg.TenantID, r.Policy); err == nil && p.Frequency == protocol.FrequencyOncePerUser {
				notify = true
			}
		}
	}
	if err := s.cfg.Store.AddPolicyRuns(ctx, s.cfg.TenantID, deviceID, out); err != nil {
		s.log.Error("store policy runs", "device", deviceID, "err", err)
		return
	}
	if notify {
		s.changed(ctx)
	}
}

func (s *Server) handleListScripts(w http.ResponseWriter, r *http.Request) {
	ss, err := s.cfg.Store.ListScripts(r.Context(), s.cfg.TenantID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "list failed")
		return
	}
	if ss == nil {
		ss = []store.Script{}
	}
	writeJSON(w, http.StatusOK, ss)
}

func (s *Server) handleGetScript(w http.ResponseWriter, r *http.Request) {
	sc, err := s.cfg.Store.GetScript(r.Context(), s.cfg.TenantID, r.PathValue("name"))
	if err != nil {
		writeErr(w, http.StatusNotFound, "not_found", "script not found")
		return
	}
	writeJSON(w, http.StatusOK, sc)
}

func (s *Server) handlePutScript(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	name := r.PathValue("name")
	if !profileNameRE.MatchString(name) {
		writeErr(w, http.StatusBadRequest, "bad_request", "script name must be lower-case letters, digits and dashes")
		return
	}
	var req ScriptRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", "invalid JSON body: "+err.Error())
		return
	}
	bad := func(msg string) { writeErr(w, http.StatusBadRequest, "bad_request", msg) }
	switch {
	case strings.TrimSpace(req.Body) == "":
		bad("the script is empty")
		return
	case len(req.Body) > maxScriptBody:
		bad(fmt.Sprintf("the script is larger than %d KB", maxScriptBody>>10))
		return
	case strings.ContainsRune(req.Body, 0):
		bad("the script contains a NUL byte")
		return
	case len(req.Parameters) > 8:
		bad("scripts take at most 8 parameters ($4 to $11)")
		return
	case req.TimeoutSeconds < 0 || time.Duration(req.TimeoutSeconds)*time.Second > maxScriptTimeout:
		bad(fmt.Sprintf("timeout_seconds must be between 0 (10 minutes) and %d", int(maxScriptTimeout/time.Second)))
		return
	}
	for _, id := range req.OSIDs {
		if !osIDRE.MatchString(id) {
			bad(fmt.Sprintf("%q is not an os.id such as ubuntu, debian or fedora", id))
			return
		}
	}
	sc := store.Script{Name: name, Category: req.Category, Notes: req.Notes, Body: req.Body, Parameters: req.Parameters, TimeoutSeconds: req.TimeoutSeconds, OSIDs: req.OSIDs}
	if err := s.cfg.Store.PutScript(ctx, s.cfg.TenantID, &sc); err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "save failed")
		return
	}
	sum := sha256.Sum256([]byte(sc.Body))
	s.audit(ctx, "admin", "script.updated", name, map[string]any{"sha256": hex.EncodeToString(sum[:]), "os_ids": sc.OSIDs})
	if len(s.scriptUsers(ctx, name)) > 0 {
		s.changed(ctx)
	}
	writeJSON(w, http.StatusOK, sc)
}

// scriptUsers lists the policies that run a script.
func (s *Server) scriptUsers(ctx context.Context, name string) []string {
	out := []string{}
	ps, _ := s.cfg.Store.ListPolicies(ctx, s.cfg.TenantID)
	for _, p := range ps {
		for _, ref := range p.Spec.Scripts {
			if ref.Name == name {
				out = append(out, p.Name)
				break
			}
		}
	}
	return out
}

func (s *Server) handleDeleteScript(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	name := r.PathValue("name")
	if users := s.scriptUsers(ctx, name); len(users) > 0 {
		writeErr(w, http.StatusConflict, "conflict", "the script is used by "+strings.Join(users, ", "))
		return
	}
	if err := s.cfg.Store.DeleteScript(ctx, s.cfg.TenantID, name); err != nil {
		writeErr(w, http.StatusNotFound, "not_found", "script not found")
		return
	}
	s.audit(ctx, "admin", "script.deleted", name, nil)
	w.WriteHeader(http.StatusNoContent)
}

// validatePolicy checks a policy request and fills in defaults.
func (s *Server) validatePolicy(ctx context.Context, req *PolicyRequest) error {
	if err := validateSelfService(req.SelfService); err != nil {
		return err
	}
	if len(req.Triggers) == 0 && req.SelfService == nil {
		return errors.New("choose at least one trigger, or offer the policy in Self Service")
	}
	for _, t := range req.Triggers {
		if !slices.Contains(triggers, t) {
			return fmt.Errorf("unknown trigger %q (use %s)", t, strings.Join(triggers, ", "))
		}
	}
	slices.Sort(req.Triggers)
	req.Triggers = slices.Compact(req.Triggers)
	custom := slices.Contains(req.Triggers, protocol.TriggerCustom)
	switch {
	case custom && !eventRE.MatchString(req.CustomEvent):
		return errors.New("a custom trigger needs custom_event: letters, digits, dots, dashes and underscores")
	case !custom && req.CustomEvent != "":
		return errors.New("custom_event is set but the custom trigger is not")
	}
	if req.Frequency == "" {
		req.Frequency = protocol.FrequencyOncePerComputer
	}
	if !slices.Contains(frequencies, req.Frequency) {
		return fmt.Errorf("unknown frequency %q (use %s)", req.Frequency, strings.Join(frequencies, ", "))
	}
	sp := &req.PolicySpec
	empty := len(sp.Packages) == 0 && len(sp.Scripts) == 0 && sp.Files == nil && (sp.Maintenance == nil || !sp.Maintenance.UpdateInventory)
	if empty {
		return errors.New("the policy does nothing: add packages, scripts, files and processes, or maintenance")
	}
	for i := range sp.Packages {
		pk := &sp.Packages[i]
		if pk.Action == "" {
			pk.Action = "install"
		}
		if pk.Action != "install" && pk.Action != "remove" {
			return fmt.Errorf("package action must be install or remove, not %q", pk.Action)
		}
		all := slices.Clone(pk.Names)
		for fam, names := range pk.ByFamily {
			if fam != "debian" && fam != "fedora" {
				return fmt.Errorf("by_family keys are debian and fedora, not %q", fam)
			}
			all = append(all, names...)
		}
		if len(all) == 0 {
			return errors.New("a packages entry lists no packages")
		}
		for _, n := range all {
			if !pkgNameRE.MatchString(n) {
				return fmt.Errorf("%q is not a package name", n)
			}
		}
	}
	for i := range sp.Scripts {
		ref := &sp.Scripts[i]
		if ref.Priority == "" {
			ref.Priority = protocol.PriorityAfter
		}
		if ref.Priority != protocol.PriorityBefore && ref.Priority != protocol.PriorityAfter && ref.Priority != protocol.PriorityReboot {
			return fmt.Errorf("script priority must be before, after or reboot, not %q", ref.Priority)
		}
		if len(ref.Parameters) > 8 {
			return fmt.Errorf("script %s: at most 8 parameters ($4 to $11)", ref.Name)
		}
		if _, err := s.cfg.Store.GetScript(ctx, s.cfg.TenantID, ref.Name); err != nil {
			return fmt.Errorf("there is no script called %q", ref.Name)
		}
	}
	if f := sp.Files; f != nil {
		for _, p := range f.DeleteFiles {
			if !filepath.IsAbs(p) || filepath.Clean(p) == "/" {
				return fmt.Errorf("%q: files to delete need an absolute path other than /", p)
			}
		}
		for _, p := range f.KillProcesses {
			if !procRE.MatchString(p) {
				return fmt.Errorf("%q is not a process name", p)
			}
		}
		if f.Command == "" && len(f.DeleteFiles) == 0 && len(f.KillProcesses) == 0 {
			sp.Files = nil
		}
	}
	if err := validateRetry(req); err != nil {
		return err
	}
	if err := validateLimits(req); err != nil {
		return err
	}
	if ui := req.UserInteraction; ui != nil {
		ui.Message, ui.FinishMessage = strings.TrimSpace(ui.Message), strings.TrimSpace(ui.FinishMessage)
		switch {
		case len(ui.Message) > 1000 || len(ui.FinishMessage) > 1000:
			return errors.New("user messages must be at most 1000 characters")
		case ui.DeferHours < 0 || ui.DeferHours > 720:
			return errors.New("users can defer a policy for 1 to 720 hours (30 days)")
		case ui.DeferHours > 0 && ui.Message == "":
			return errors.New("deferral needs a message to show the user")
		case ui.Message == "" && ui.FinishMessage == "":
			req.UserInteraction = nil
		}
	}
	// Hostnames are accepted and stored as device IDs.
	var err error
	if req.Targets, err = s.resolveTargets(ctx, "targets", req.Targets); err != nil {
		return err
	}
	if req.Exclusions, err = s.resolveTargets(ctx, "exclusions", req.Exclusions); err != nil {
		return err
	}
	return s.checkScope(ctx, store.Scope{Targets: req.Targets, Exclusions: req.Exclusions})
}

func validateSelfService(s *protocol.SelfService) error {
	if s == nil {
		return nil
	}
	for what, v := range map[string]string{"name": s.Name, "category": s.Category, "button": s.Button} {
		if strings.ContainsAny(v, "\n\r") || len(v) > 80 {
			return fmt.Errorf("self service %s must be one line of at most 80 characters", what)
		}
	}
	if len(s.Description) > 2000 {
		return errors.New("self service description must be at most 2000 characters")
	}
	return nil
}

var weekdays = []string{"mon", "tue", "wed", "thu", "fri", "sat", "sun"}

func validateRetry(req *PolicyRequest) error {
	r := req.Retry
	if r == nil || r.Attempts == 0 && r.On == "" {
		req.Retry = nil
		return nil
	}
	if r.Attempts < 1 || r.Attempts > 10 {
		return errors.New("retry attempts must be between 1 and 10")
	}
	if r.On == "" {
		r.On = protocol.RetryCheckIn
	}
	if r.On != protocol.RetryCheckIn && r.On != protocol.RetryTrigger {
		return fmt.Errorf("retry on must be %s or %s, not %q", protocol.RetryCheckIn, protocol.RetryTrigger, r.On)
	}
	if req.Frequency == protocol.FrequencyOngoing {
		return errors.New("an ongoing policy runs on every trigger anyway, so it has no retry")
	}
	return nil
}

func validateLimits(req *PolicyRequest) error {
	l := req.Limits
	if l == nil {
		return nil
	}
	var days []string
	for _, d := range l.Days {
		d = strings.ToLower(strings.TrimSpace(d))
		if len(d) > 3 {
			d = d[:3]
		}
		if !slices.Contains(weekdays, d) {
			return fmt.Errorf("%q is not a day (use %s)", d, strings.Join(weekdays, ", "))
		}
		if !slices.Contains(days, d) {
			days = append(days, d)
		}
	}
	slices.SortFunc(days, func(a, b string) int { return slices.Index(weekdays, a) - slices.Index(weekdays, b) })
	if len(days) == 7 {
		days = nil
	}
	l.Days = days
	for _, t := range []*string{&l.Start, &l.End} {
		if *t == "" {
			continue
		}
		v, err := time.Parse("15:04", *t)
		if err != nil {
			return fmt.Errorf("%q is not a time of day like 18:30", *t)
		}
		*t = v.Format("15:04")
	}
	if l.Start != "" && l.Start == l.End {
		return errors.New("the time limit starts and ends at the same time")
	}
	for i, n := range l.Networks {
		pfx, err := netip.ParsePrefix(strings.TrimSpace(n))
		if err != nil {
			a, aerr := netip.ParseAddr(strings.TrimSpace(n))
			if aerr != nil {
				return fmt.Errorf("%q is not a network like 10.1.0.0/16", n)
			}
			pfx = netip.PrefixFrom(a, a.BitLen())
		}
		l.Networks[i] = pfx.Masked().String()
	}
	if !l.ActiveFrom.IsZero() && !l.ActiveUntil.IsZero() && !l.ActiveUntil.After(l.ActiveFrom) {
		return errors.New("the policy expires before it becomes active")
	}
	if len(l.Days) == 0 && l.Start == "" && l.End == "" && !l.WiredOnly && len(l.Networks) == 0 && l.ActiveFrom.IsZero() && l.ActiveUntil.IsZero() {
		req.Limits = nil
	}
	return nil
}

func (s *Server) policyView(ctx context.Context, p store.Policy, r *resolver) PolicyView {
	v := PolicyView{Policy: p}
	if r != nil {
		v.Devices = len(r.devicesIn(p.Targets, p.Exclusions))
	}
	return v
}

func (s *Server) handleListPolicies(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	ps, err := s.cfg.Store.ListPolicies(ctx, s.cfg.TenantID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "list failed")
		return
	}
	res, _ := s.newResolver(ctx)
	out := []PolicyView{}
	for _, p := range ps {
		out = append(out, s.policyView(ctx, p, res))
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleGetPolicy(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	p, err := s.cfg.Store.GetPolicy(ctx, s.cfg.TenantID, r.PathValue("name"))
	if err != nil {
		writeErr(w, http.StatusNotFound, "not_found", "policy not found")
		return
	}
	res, _ := s.newResolver(ctx)
	writeJSON(w, http.StatusOK, s.policyView(ctx, *p, res))
}

func (s *Server) handlePutPolicy(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	name := r.PathValue("name")
	if !profileNameRE.MatchString(name) {
		writeErr(w, http.StatusBadRequest, "bad_request", "policy name must be lower-case letters, digits and dashes")
		return
	}
	var req PolicyRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", "invalid JSON body: "+err.Error())
		return
	}
	if err := s.validatePolicy(ctx, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	p := store.Policy{
		Name: name, Enabled: req.Enabled == nil || *req.Enabled, Category: req.Category, Triggers: nonNil(req.Triggers), CustomEvent: req.CustomEvent,
		Frequency: req.Frequency, Targets: nonNil(req.Targets), Exclusions: nonNil(req.Exclusions), Spec: req.PolicySpec,
		Retry: req.Retry, Limits: req.Limits, SelfService: req.SelfService, UserInteraction: req.UserInteraction,
	}
	if err := s.cfg.Store.PutPolicy(ctx, s.cfg.TenantID, &p); err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "save failed")
		return
	}
	s.audit(ctx, "admin", "policy.updated", name, map[string]any{"version": p.Version, "enabled": p.Enabled, "triggers": p.Triggers, "frequency": p.Frequency, "targets": p.Targets, "exclusions": p.Exclusions})
	s.changed(ctx)
	res, _ := s.newResolver(ctx)
	writeJSON(w, http.StatusOK, s.policyView(ctx, p, res))
}

func nonNil(v []string) []string {
	if v == nil {
		return []string{}
	}
	return v
}

func (s *Server) handleDeletePolicy(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	name := r.PathValue("name")
	if err := s.cfg.Store.DeletePolicy(ctx, s.cfg.TenantID, name); err != nil {
		writeErr(w, http.StatusNotFound, "not_found", "policy not found")
		return
	}
	s.audit(ctx, "admin", "policy.deleted", name, nil)
	s.changed(ctx)
	w.WriteHeader(http.StatusNoContent)
}

// handleFlushPolicy clears a policy's run history on one device or all,
// so policies that ran once run again.
func (s *Server) handleFlushPolicy(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	name := r.PathValue("name")
	if _, err := s.cfg.Store.GetPolicy(ctx, s.cfg.TenantID, name); err != nil {
		writeErr(w, http.StatusNotFound, "not_found", "policy not found")
		return
	}
	var req FlushRequest
	if r.ContentLength != 0 {
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
			return
		}
	}
	if req.Device != "" {
		ids, err := s.resolveDevices(ctx, []string{req.Device})
		if err != nil {
			writeErr(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
		req.Device = ids[0]
	}
	at := time.Now()
	if err := s.cfg.Store.FlushPolicy(ctx, s.cfg.TenantID, name, req.Device, at); err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "flush failed")
		return
	}
	s.audit(ctx, "admin", "policy.flushed", name, map[string]any{"device": req.Device})
	s.changed(ctx)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handlePolicyRuns(w http.ResponseWriter, r *http.Request) {
	f := store.RunFilter{Policy: r.PathValue("name"), DeviceID: r.URL.Query().Get("device")}
	if f.Policy == "" && f.DeviceID == "" {
		f.DeviceID = r.PathValue("id")
	}
	if n, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil {
		f.Limit = min(n, 1000)
	}
	runs, err := s.cfg.Store.ListPolicyRuns(r.Context(), s.cfg.TenantID, f)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "list failed")
		return
	}
	writeJSON(w, http.StatusOK, runs)
}

// devicePolicyViews lists the policies in scope for a device with their
// last run there.
func (s *Server) devicePolicyViews(ctx context.Context, deviceID string) []DevicePolicyView {
	out := []DevicePolicyView{}
	ps, _ := s.devicePolicies(ctx, deviceID)
	if len(ps) == 0 {
		return out
	}
	runs, _ := s.cfg.Store.ListPolicyRuns(ctx, s.cfg.TenantID, store.RunFilter{DeviceID: deviceID, Limit: 500})
	for _, p := range ps {
		v := DevicePolicyView{Name: p.Name, Version: p.Version, Triggers: p.Triggers, Event: p.CustomEvent, Frequency: p.Frequency}
		for i := range runs {
			if runs[i].Policy == p.Name {
				v.LastRun = &runs[i]
				break
			}
		}
		out = append(out, v)
	}
	return out
}
