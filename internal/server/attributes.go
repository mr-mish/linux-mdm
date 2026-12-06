package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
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
	// inventoryProfile carries extension attribute scripts to every device.
	inventoryProfile    = "_inventory"
	inventoryIdentifier = "com.linuxmdm.inventory.attributes"
	// AttributeInterval is how often devices rerun attribute scripts.
	AttributeInterval = time.Hour
	attributeTimeout  = 30 * time.Second
	maxScriptBytes    = 64 << 10
)

var attrNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9_]{0,62}$`)

// AttributeRequest is the body of PUT /v1/admin/attributes/{name}.
type AttributeRequest struct {
	Description string   `json:"description"`
	DataType    string   `json:"data_type"`
	InputType   string   `json:"input_type"`
	Script      string   `json:"script"`
	Choices     []string `json:"choices"`
	// Enabled defaults to true.
	Enabled *bool `json:"enabled"`
}

// AttributeValueRequest sets a text or pop-up attribute on one device.
type AttributeValueRequest struct {
	Value string `json:"value"`
}

func checkValue(dataType, v string) error {
	if v == "" {
		return nil
	}
	switch dataType {
	case store.AttrInteger:
		if _, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64); err != nil {
			return fmt.Errorf("%q is not a whole number", v)
		}
	case store.AttrDate:
		for _, l := range []string{"2006-01-02", "2006-01-02 15:04:05", time.RFC3339} {
			if _, err := time.Parse(l, strings.TrimSpace(v)); err == nil {
				return nil
			}
		}
		return fmt.Errorf("%q is not a date like 2026-12-31 or 2026-12-31 18:00:00", v)
	}
	return nil
}

func (s *Server) handleListAttributes(w http.ResponseWriter, r *http.Request) {
	as, err := s.cfg.Store.ListAttributes(r.Context(), s.cfg.TenantID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "list failed")
		return
	}
	if as == nil {
		as = []store.Attribute{}
	}
	writeJSON(w, http.StatusOK, as)
}

func (s *Server) handleGetAttribute(w http.ResponseWriter, r *http.Request) {
	a, err := s.cfg.Store.GetAttribute(r.Context(), s.cfg.TenantID, r.PathValue("name"))
	if err != nil {
		writeErr(w, http.StatusNotFound, "not_found", "extension attribute not found")
		return
	}
	writeJSON(w, http.StatusOK, a)
}

func (s *Server) handlePutAttribute(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	name := r.PathValue("name")
	if !attrNameRE.MatchString(name) {
		writeErr(w, http.StatusBadRequest, "bad_request", "attribute name must be lower-case letters, digits and underscores")
		return
	}
	var req AttributeRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", "invalid JSON body: "+err.Error())
		return
	}
	a := store.Attribute{Name: name, Description: req.Description, DataType: req.DataType, InputType: req.InputType, Enabled: req.Enabled == nil || *req.Enabled}
	if a.DataType == "" {
		a.DataType = store.AttrString
	}
	bad := func(msg string) { writeErr(w, http.StatusBadRequest, "bad_request", msg) }
	switch a.DataType {
	case store.AttrString, store.AttrInteger, store.AttrDate:
	default:
		bad("data_type must be string, integer or date")
		return
	}
	switch a.InputType {
	case store.InputScript:
		if strings.TrimSpace(req.Script) == "" {
			bad("a script attribute needs a script")
			return
		}
		if len(req.Script) > maxScriptBytes {
			bad("the script is larger than 64 KB")
			return
		}
		a.Script = req.Script
	case store.InputText:
	case store.InputPopup:
		for _, c := range req.Choices {
			if c = strings.TrimSpace(c); c == "" {
				continue
			} else if err := checkValue(a.DataType, c); err != nil {
				bad("choice " + err.Error())
				return
			} else if !slices.Contains(a.Choices, c) {
				a.Choices = append(a.Choices, c)
			}
		}
		if len(a.Choices) == 0 {
			bad("a pop-up menu needs at least one choice")
			return
		}
	default:
		bad("input_type must be script, text or popup")
		return
	}
	if err := s.cfg.Store.PutAttribute(ctx, s.cfg.TenantID, &a); err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "save failed")
		return
	}
	s.audit(ctx, actor(ctx), "attribute.updated", name, map[string]any{"input_type": a.InputType, "data_type": a.DataType, "enabled": a.Enabled})
	if err := s.syncAttributeScripts(ctx); err != nil {
		s.log.Error("sync attribute scripts", "err", err)
		writeErr(w, http.StatusInternalServerError, "internal", "saved, but could not send the script to devices: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, a)
}

// attributeUsers lists smart groups whose criteria use the attribute.
func (s *Server) attributeUsers(ctx context.Context, key string) []string {
	var out []string
	gs, _ := s.cfg.Store.ListGroups(ctx, s.cfg.TenantID)
	for _, g := range gs {
		for _, c := range g.Criteria {
			if c.Field == key {
				out = append(out, g.Name)
				break
			}
		}
	}
	return out
}

func (s *Server) handleDeleteAttribute(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	name := r.PathValue("name")
	if users := s.attributeUsers(ctx, store.AttributePrefix+name); len(users) > 0 {
		writeErr(w, http.StatusConflict, "conflict", fmt.Sprintf("attribute %q is used by smart group %s; change their criteria first", name, strings.Join(users, ", ")))
		return
	}
	if err := s.cfg.Store.DeleteAttribute(ctx, s.cfg.TenantID, name); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "not_found", "extension attribute not found")
			return
		}
		writeErr(w, http.StatusInternalServerError, "internal", "delete failed")
		return
	}
	s.audit(ctx, actor(ctx), "attribute.deleted", name, nil)
	if err := s.syncAttributeScripts(ctx); err != nil {
		s.log.Error("sync attribute scripts", "err", err)
	}
	w.WriteHeader(http.StatusNoContent)
}

// handleSetAttributeValue sets a text or pop-up attribute on a device.
func (s *Server) handleSetAttributeValue(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	d, err := s.cfg.Store.GetDevice(ctx, r.PathValue("id"))
	if err != nil || d.TenantID != s.cfg.TenantID {
		writeErr(w, http.StatusNotFound, "not_found", "device not found")
		return
	}
	a, err := s.cfg.Store.GetAttribute(ctx, s.cfg.TenantID, r.PathValue("name"))
	if err != nil {
		writeErr(w, http.StatusNotFound, "not_found", "extension attribute not found")
		return
	}
	var req AttributeValueRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	req.Value = strings.TrimSpace(req.Value)
	switch {
	case a.InputType == store.InputScript:
		writeErr(w, http.StatusBadRequest, "bad_request", "this attribute is computed by a script on the device")
		return
	case a.InputType == store.InputPopup && req.Value != "" && !slices.Contains(a.Choices, req.Value):
		writeErr(w, http.StatusBadRequest, "bad_request", fmt.Sprintf("value must be one of %s", strings.Join(a.Choices, ", ")))
		return
	}
	if err := checkValue(a.DataType, req.Value); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	raw, _ := json.Marshal(req.Value)
	if err := s.cfg.Store.PutStatusItems(ctx, d.ID, []store.StatusItem{{Key: a.Key(), Value: raw}}); err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "save failed")
		return
	}
	s.audit(ctx, actor(ctx), "attribute.value_set", d.ID, map[string]any{"attribute": a.Name, "value": req.Value})
	s.refreshGroups(ctx, d.ID)
	writeJSON(w, http.StatusOK, map[string]string{"key": a.Key(), "value": req.Value})
}

// syncAttributeScripts keeps the reserved inventory profile in step with
// the enabled script attributes. Scripts travel to devices inside the
// signed bundle like any other declaration.
func (s *Server) syncAttributeScripts(ctx context.Context) error {
	as, err := s.cfg.Store.ListAttributes(ctx, s.cfg.TenantID)
	if err != nil {
		return err
	}
	payload := protocol.AttributeScripts{Kind: protocol.KindExtensionAttributes, IntervalSeconds: int(AttributeInterval / time.Second), Attributes: []protocol.AttributeScript{}}
	for _, a := range as {
		if a.Enabled && a.InputType == store.InputScript {
			payload.Attributes = append(payload.Attributes, protocol.AttributeScript{Name: a.Name, DataType: a.DataType, Script: a.Script, TimeoutSeconds: int(attributeTimeout / time.Second)})
		}
	}
	_, getErr := s.cfg.Store.GetProfile(ctx, s.cfg.TenantID, inventoryProfile)
	exists := getErr == nil
	if len(payload.Attributes) == 0 {
		if exists {
			if err := s.cfg.Store.DeleteProfile(ctx, s.cfg.TenantID, inventoryProfile); err != nil {
				return err
			}
			s.changed(ctx)
		}
		return nil
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	p := store.Profile{Name: inventoryProfile, Enforcement: store.EnforceReport, Declarations: []declaration.Declaration{{
		Identifier: inventoryIdentifier, Type: declaration.TypeManagement, Version: 1, Payload: raw,
	}}}
	if err := s.cfg.Store.PutProfile(ctx, s.cfg.TenantID, &p); err != nil {
		return err
	}
	if !exists {
		if err := s.cfg.Store.SetAssignments(ctx, s.cfg.TenantID, inventoryProfile, store.Scope{Targets: []string{store.AssignAll}}); err != nil {
			return err
		}
	}
	s.changed(ctx)
	return nil
}
