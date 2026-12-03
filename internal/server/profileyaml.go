package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/mr-mish/linux-mdm/internal/catalog"
	"github.com/mr-mish/linux-mdm/internal/plugins/registry"
	"github.com/mr-mish/linux-mdm/internal/protocol"
	"github.com/mr-mish/linux-mdm/internal/store"
)

// ProfileFile is a profile as admins write it in YAML, for mdmctl and the
// console. AssignTo and Exclude list "all", "group:<name>", device
// hostnames or device IDs.
type ProfileFile struct {
	Name         string              `yaml:"name" json:"name"`
	Enforcement  string              `yaml:"enforcement,omitempty" json:"enforcement"`
	AssignTo     []string            `yaml:"assign_to,omitempty" json:"assign_to,omitempty"`
	Exclude      []string            `yaml:"exclude,omitempty" json:"exclude,omitempty"`
	Declarations []ConfigDeclaration `yaml:"-" json:"declarations"`
	// Targets and Exclusions are AssignTo and Exclude resolved to device
	// IDs ("all" and groups stay).
	Targets    []string `yaml:"-" json:"targets,omitempty"`
	Exclusions []string `yaml:"-" json:"exclusions,omitempty"`
	// SelfService offers the profile in Self Service.
	SelfService *protocol.SelfService `yaml:"-" json:"self_service,omitempty"`
}

type fileDeclaration struct {
	Identifier string         `yaml:"identifier,omitempty"`
	Domain     string         `yaml:"domain"`
	Settings   map[string]any `yaml:"settings"`
}

type fileDoc struct {
	Name         string                `yaml:"name"`
	Enforcement  string                `yaml:"enforcement"`
	AssignTo     yaml.Node             `yaml:"assign_to"`
	Exclude      yaml.Node             `yaml:"exclude"`
	SelfService  *protocol.SelfService `yaml:"self_service"`
	Declarations []fileDeclaration     `yaml:"declarations"`
}

// ParseProfileYAML reads a profile file and checks every declaration
// with validate. Errors name the line.
func ParseProfileYAML(b []byte, validate func(string, json.RawMessage) error) (*ProfileFile, error) {
	var root yaml.Node
	if err := yaml.Unmarshal(b, &root); err != nil {
		return nil, fmt.Errorf("not valid YAML: %w", err)
	}
	if len(root.Content) == 0 {
		return nil, errors.New("the file is empty")
	}
	var doc fileDoc
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("%v", strings.TrimPrefix(err.Error(), "yaml: "))
	}
	pf := &ProfileFile{Name: doc.Name, Enforcement: doc.Enforcement, SelfService: doc.SelfService}
	if err := validateSelfService(pf.SelfService); err != nil {
		return nil, err
	}
	if pf.Name == "" {
		return nil, errors.New("name is required")
	}
	if !profileNameRE.MatchString(pf.Name) {
		return nil, fmt.Errorf("name %q must be lower-case letters, digits and dashes", pf.Name)
	}
	switch pf.Enforcement {
	case "":
		pf.Enforcement = store.EnforceRemediate
	case store.EnforceReport, store.EnforceRemediate:
	default:
		return nil, fmt.Errorf("enforcement must be report or remediate")
	}
	var err error
	if pf.AssignTo, err = scopeList(&doc.AssignTo, "assign_to"); err != nil {
		return nil, err
	}
	if pf.Exclude, err = scopeList(&doc.Exclude, "exclude"); err != nil {
		return nil, err
	}
	lines := declarationLines(&root)
	seen := map[string]bool{}
	for i, d := range doc.Declarations {
		where := fmt.Sprintf("declaration %d", i+1)
		if i < len(lines) {
			where = fmt.Sprintf("line %d", lines[i])
		}
		if d.Domain == "" {
			return nil, fmt.Errorf("%s: domain is required", where)
		}
		if seen[d.Domain] {
			return nil, fmt.Errorf("%s: %s appears twice", where, d.Domain)
		}
		seen[d.Domain] = true
		settings := json.RawMessage(`{}`)
		if d.Settings != nil {
			raw, err := json.Marshal(d.Settings)
			if err != nil {
				return nil, fmt.Errorf("%s: %v", where, err)
			}
			settings = raw
		}
		if err := validate(d.Domain, settings); err != nil {
			return nil, fmt.Errorf("%s (%s): %v", where, d.Domain, err)
		}
		pf.Declarations = append(pf.Declarations, ConfigDeclaration{Identifier: d.Identifier, Domain: d.Domain, Settings: settings})
	}
	return pf, nil
}

// scopeList reads assign_to or exclude: one entry or a list.
func scopeList(n *yaml.Node, key string) ([]string, error) {
	var out []string
	switch n.Kind {
	case 0:
	case yaml.ScalarNode:
		out = []string{n.Value}
	case yaml.SequenceNode:
		if err := n.Decode(&out); err == nil {
			break
		}
		fallthrough
	default:
		return nil, fmt.Errorf("line %d: %s must be all, group:NAME, a device, or a list of them", n.Line, key)
	}
	return out, nil
}

// declarationLines returns the line of each item under "declarations".
func declarationLines(root *yaml.Node) []int {
	doc := root.Content[0]
	if doc.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(doc.Content); i += 2 {
		if doc.Content[i].Value == "declarations" && doc.Content[i+1].Kind == yaml.SequenceNode {
			var out []int
			for _, it := range doc.Content[i+1].Content {
				out = append(out, it.Line)
			}
			return out
		}
	}
	return nil
}

func scalar(v string) *yaml.Node { return &yaml.Node{Kind: yaml.ScalarNode, Value: v} }

// value converts decoded JSON (with json.Number) to a YAML node, ordering
// object keys by the catalog fields where known.
func value(v any, fields []catalog.Field) (*yaml.Node, error) {
	switch t := v.(type) {
	case map[string]any:
		n := &yaml.Node{Kind: yaml.MappingNode}
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		pos := map[string]int{}
		for i, f := range fields {
			pos[f.Key] = i
		}
		sort.SliceStable(keys, func(i, j int) bool {
			pi, oki := pos[keys[i]]
			pj, okj := pos[keys[j]]
			if oki != okj {
				return oki
			}
			if oki {
				return pi < pj
			}
			return keys[i] < keys[j]
		})
		for _, k := range keys {
			var sub []catalog.Field
			if i, ok := pos[k]; ok {
				sub = fields[i].Fields
			}
			vn, err := value(t[k], sub)
			if err != nil {
				return nil, err
			}
			n.Content = append(n.Content, scalar(k), vn)
		}
		return n, nil
	case []any:
		n := &yaml.Node{Kind: yaml.SequenceNode, Style: yaml.FlowStyle}
		for _, it := range t {
			vn, err := value(it, nil)
			if err != nil {
				return nil, err
			}
			if vn.Kind != yaml.ScalarNode {
				n.Style = 0
			}
			n.Content = append(n.Content, vn)
		}
		return n, nil
	case json.Number:
		return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!int", Value: t.String()}, nil
	default:
		n := &yaml.Node{}
		if err := n.Encode(t); err != nil {
			return nil, err
		}
		if s, ok := t.(string); ok && strings.Contains(s, "\n") {
			n.Style = yaml.LiteralStyle
		}
		return n, nil
	}
}

// RenderProfileYAML writes a profile in the file format.
func RenderProfileYAML(pf *ProfileFile) ([]byte, error) {
	doc := &yaml.Node{Kind: yaml.MappingNode, HeadComment: "Linux MDM profile.\nApply with: mdmctl profile apply -f FILE.yaml, or upload it in the console."}
	doc.Content = append(doc.Content, scalar("name"), scalar(pf.Name))
	enf := pf.Enforcement
	if enf == "" {
		enf = store.EnforceRemediate
	}
	en := scalar(enf)
	en.LineComment = "report: only report drift; remediate: fix it"
	doc.Content = append(doc.Content, scalar("enforcement"), en)
	if len(pf.AssignTo) > 0 {
		an, _ := value(toAny(pf.AssignTo), nil)
		doc.Content = append(doc.Content, scalar("assign_to"), an)
	}
	if len(pf.Exclude) > 0 {
		xn, _ := value(toAny(pf.Exclude), nil)
		doc.Content = append(doc.Content, scalar("exclude"), xn)
	}
	if ss := pf.SelfService; ss != nil {
		n := &yaml.Node{Kind: yaml.MappingNode}
		for _, kv := range [][2]string{{"name", ss.Name}, {"description", ss.Description}, {"category", ss.Category}, {"button", ss.Button}} {
			if kv[1] != "" {
				v := scalar(kv[1])
				if strings.Contains(kv[1], "\n") {
					v.Style = yaml.LiteralStyle
				}
				n.Content = append(n.Content, scalar(kv[0]), v)
			}
		}
		if len(n.Content) == 0 {
			n.Style = yaml.FlowStyle
		}
		k := scalar("self_service")
		k.HeadComment = "Offered in Self Service: devices in scope get it when their user installs it."
		doc.Content = append(doc.Content, k, n)
	}
	decls := &yaml.Node{Kind: yaml.SequenceNode}
	for _, d := range pf.Declarations {
		item := &yaml.Node{Kind: yaml.MappingNode}
		var fields []catalog.Field
		if e, ok := registry.Lookup(d.Domain); ok {
			item.HeadComment = e.Schema.Title
			fields = e.Schema.Fields
		}
		if d.Identifier != "" && d.Identifier != DefaultIdentifier(pf.Name, d.Domain) {
			item.Content = append(item.Content, scalar("identifier"), scalar(d.Identifier))
		}
		item.Content = append(item.Content, scalar("domain"), scalar(d.Domain))
		dec := json.NewDecoder(bytes.NewReader(d.Settings))
		dec.UseNumber()
		var settings any = map[string]any{}
		if len(d.Settings) > 0 {
			if err := dec.Decode(&settings); err != nil {
				return nil, fmt.Errorf("%s: %w", d.Domain, err)
			}
		}
		sn, err := value(settings, fields)
		if err != nil {
			return nil, err
		}
		item.Content = append(item.Content, scalar("settings"), sn)
		decls.Content = append(decls.Content, item)
	}
	doc.Content = append(doc.Content, scalar("declarations"), decls)
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(doc); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func toAny(ss []string) []any {
	out := make([]any, len(ss))
	for i, s := range ss {
		out[i] = s
	}
	return out
}

// resolveTargets turns hostnames or device IDs into device IDs; "all"
// and "group:<name>" stay as they are.
func (s *Server) resolveTargets(ctx context.Context, key string, names []string) ([]string, error) {
	if len(names) == 0 {
		return nil, nil
	}
	devs, err := s.cfg.Store.ListDevices(ctx, s.cfg.TenantID)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, n := range names {
		if n == store.AssignAll {
			out = append(out, n)
			continue
		}
		if g, ok := store.GroupName(n); ok {
			if _, err := s.cfg.Store.GetGroup(ctx, s.cfg.TenantID, g); err != nil {
				return nil, fmt.Errorf("%s: no group %q", key, g)
			}
			out = append(out, n)
			continue
		}
		var match []string
		for _, d := range devs {
			if d.RevokedAt == nil && (d.ID == n || strings.EqualFold(d.Hostname, n)) {
				match = append(match, d.ID)
			}
		}
		switch len(match) {
		case 0:
			return nil, fmt.Errorf("%s: no device %q", key, n)
		case 1:
			out = append(out, match[0])
		default:
			return nil, fmt.Errorf("%s: %d devices are called %q; use their IDs", key, len(match), n)
		}
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}

// hostnames turns targets into names for the file: hostnames where they
// are unique, IDs otherwise.
func (s *Server) hostnames(ctx context.Context, targets []string) []string {
	devs, _ := s.cfg.Store.ListDevices(ctx, s.cfg.TenantID)
	count := map[string]int{}
	byID := map[string]string{}
	for _, d := range devs {
		if d.RevokedAt == nil {
			count[strings.ToLower(d.Hostname)]++
			byID[d.ID] = d.Hostname
		}
	}
	var out []string
	for _, t := range targets {
		if h, ok := byID[t]; ok && count[strings.ToLower(h)] == 1 {
			out = append(out, h)
		} else {
			out = append(out, t)
		}
	}
	return out
}

func (s *Server) handleCatalog(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"categories": catalog.Categories, "domains": registry.Catalog()})
}

// handleParseYAML checks a profile file and returns it as JSON, without
// saving anything. The console uses it for uploads and the YAML editor.
func (s *Server) handleParseYAML(w http.ResponseWriter, r *http.Request) {
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", "file too large")
		return
	}
	pf, err := ParseProfileYAML(b, s.cfg.ValidateSettings)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if pf.Targets, err = s.resolveTargets(r.Context(), "assign_to", pf.AssignTo); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if pf.Exclusions, err = s.resolveTargets(r.Context(), "exclude", pf.Exclude); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, pf)
}

// handleRenderYAML turns a profile (JSON, as the console edits it) into
// the file format.
func (s *Server) handleRenderYAML(w http.ResponseWriter, r *http.Request) {
	var pf ProfileFile
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&pf); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", "invalid JSON body: "+err.Error())
		return
	}
	if len(pf.AssignTo) == 0 {
		pf.AssignTo = s.hostnames(r.Context(), pf.Targets)
	}
	if len(pf.Exclude) == 0 {
		pf.Exclude = s.hostnames(r.Context(), pf.Exclusions)
	}
	out, err := RenderProfileYAML(&pf)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/yaml; charset=utf-8")
	w.Write(out)
}

func (s *Server) handleExportYAML(w http.ResponseWriter, r *http.Request) {
	p, err := s.cfg.Store.GetProfile(r.Context(), s.cfg.TenantID, r.PathValue("name"))
	if err != nil {
		writeErr(w, http.StatusNotFound, "not_found", "profile not found")
		return
	}
	if reservedProfile(p.Name) {
		writeErr(w, http.StatusNotFound, "not_found", "profile not found")
		return
	}
	ss, _ := s.cfg.Store.SelfServiceProfiles(r.Context(), s.cfg.TenantID)
	pf := ProfileFile{Name: p.Name, Enforcement: p.Enforcement, AssignTo: s.hostnames(r.Context(), p.Targets), Exclude: s.hostnames(r.Context(), p.Exclusions), SelfService: selfServiceOf(ss, p.Name)}
	for _, d := range p.Declarations {
		var payload struct {
			Domain   string          `json:"domain"`
			Settings json.RawMessage `json:"settings"`
		}
		_ = json.Unmarshal(d.Payload, &payload)
		pf.Declarations = append(pf.Declarations, ConfigDeclaration{Identifier: d.Identifier, Domain: payload.Domain, Settings: payload.Settings})
	}
	out, err := RenderProfileYAML(&pf)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/yaml; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", p.Name+".yaml"))
	w.Write(out)
}
