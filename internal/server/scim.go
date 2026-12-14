package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/mr-mish/linux-mdm/internal/store"
)

// SCIM 2.0 (RFC 7643, RFC 7644) provisioning of users and groups, as
// used by Okta, Entra ID and other identity providers. The identity
// provider authenticates with a SCIM token made in the console. Users
// and groups made here are marked as coming from SCIM; their console
// role is still set in the console (or by mapping a group to a role).

const (
	scimUserSchema       = "urn:ietf:params:scim:schemas:core:2.0:User"
	scimGroupSchema      = "urn:ietf:params:scim:schemas:core:2.0:Group"
	scimEnterpriseSchema = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"
	scimListSchema       = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
	scimPatchSchema      = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
	scimErrorSchema      = "urn:ietf:params:scim:api:messages:2.0:Error"
	scimMaxCount         = 200
)

func (s *Server) scimRoutes(m *http.ServeMux) {
	m.HandleFunc("GET /scim/v2/ServiceProviderConfig", s.scim(s.handleSCIMServiceProviderConfig))
	m.HandleFunc("GET /scim/v2/ResourceTypes", s.scim(s.handleSCIMResourceTypes))
	m.HandleFunc("GET /scim/v2/Schemas", s.scim(s.handleSCIMSchemas))
	m.HandleFunc("GET /scim/v2/Users", s.scim(s.handleSCIMListUsers))
	m.HandleFunc("POST /scim/v2/Users", s.scim(s.handleSCIMCreateUser))
	m.HandleFunc("GET /scim/v2/Users/{id}", s.scim(s.handleSCIMGetUser))
	m.HandleFunc("PUT /scim/v2/Users/{id}", s.scim(s.handleSCIMReplaceUser))
	m.HandleFunc("PATCH /scim/v2/Users/{id}", s.scim(s.handleSCIMPatchUser))
	m.HandleFunc("DELETE /scim/v2/Users/{id}", s.scim(s.handleSCIMDeleteUser))
	m.HandleFunc("GET /scim/v2/Groups", s.scim(s.handleSCIMListGroups))
	m.HandleFunc("POST /scim/v2/Groups", s.scim(s.handleSCIMCreateGroup))
	m.HandleFunc("GET /scim/v2/Groups/{id}", s.scim(s.handleSCIMGetGroup))
	m.HandleFunc("PUT /scim/v2/Groups/{id}", s.scim(s.handleSCIMReplaceGroup))
	m.HandleFunc("PATCH /scim/v2/Groups/{id}", s.scim(s.handleSCIMPatchGroup))
	m.HandleFunc("DELETE /scim/v2/Groups/{id}", s.scim(s.handleSCIMDeleteGroup))
}

// scim authenticates a SCIM client by its token.
func (s *Server) scim(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tok, ok := bearer(r)
		if !ok {
			scimErr(w, http.StatusUnauthorized, "", "a SCIM bearer token is required")
			return
		}
		t, err := s.cfg.Store.LookupAPIToken(r.Context(), store.HashToken(tok), time.Now())
		if err != nil || t.Kind != store.TokenSCIM || t.TenantID != s.cfg.TenantID {
			scimErr(w, http.StatusUnauthorized, "", "the SCIM token is not valid")
			return
		}
		p := &Principal{Name: "scim:" + t.Label}
		h(w, r.WithContext(withPrincipal(r.Context(), p)))
	}
}

func scimJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/scim+json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func scimErr(w http.ResponseWriter, status int, scimType, detail string) {
	body := map[string]any{"schemas": []string{scimErrorSchema}, "status": strconv.Itoa(status), "detail": detail}
	if scimType != "" {
		body["scimType"] = scimType
	}
	scimJSON(w, status, body)
}

func scimDecode(w http.ResponseWriter, r *http.Request, v any) bool {
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(v); err != nil {
		scimErr(w, http.StatusBadRequest, "invalidSyntax", "invalid JSON body")
		return false
	}
	return true
}

type scimMeta struct {
	ResourceType string    `json:"resourceType"`
	Created      time.Time `json:"created"`
	LastModified time.Time `json:"lastModified"`
	Location     string    `json:"location"`
}

type scimName struct {
	GivenName  string `json:"givenName,omitempty"`
	FamilyName string `json:"familyName,omitempty"`
	Formatted  string `json:"formatted,omitempty"`
}

type scimMulti struct {
	Value   string `json:"value"`
	Display string `json:"display,omitempty"`
	Type    string `json:"type,omitempty"`
	Primary bool   `json:"primary,omitempty"`
	Ref     string `json:"$ref,omitempty"`
}

type scimEnterprise struct {
	Department string `json:"department,omitempty"`
}

// scimUser is the SCIM form of a user.
type scimUser struct {
	Schemas     []string        `json:"schemas"`
	ID          string          `json:"id,omitempty"`
	ExternalID  string          `json:"externalId,omitempty"`
	UserName    string          `json:"userName"`
	Name        *scimName       `json:"name,omitempty"`
	DisplayName string          `json:"displayName,omitempty"`
	Title       string          `json:"title,omitempty"`
	Active      *bool           `json:"active,omitempty"`
	Emails      []scimMulti     `json:"emails,omitempty"`
	Groups      []scimMulti     `json:"groups,omitempty"`
	Enterprise  *scimEnterprise `json:"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User,omitempty"`
	Meta        *scimMeta       `json:"meta,omitempty"`
}

type scimGroup struct {
	Schemas     []string    `json:"schemas"`
	ID          string      `json:"id,omitempty"`
	ExternalID  string      `json:"externalId,omitempty"`
	DisplayName string      `json:"displayName"`
	Members     []scimMulti `json:"members,omitempty"`
	Meta        *scimMeta   `json:"meta,omitempty"`
}

type scimList struct {
	Schemas      []string `json:"schemas"`
	TotalResults int      `json:"totalResults"`
	StartIndex   int      `json:"startIndex"`
	ItemsPerPage int      `json:"itemsPerPage"`
	Resources    []any    `json:"Resources"`
}

func (s *Server) toSCIMUser(u *store.User, ix *userIndex) scimUser {
	active := u.Active
	out := scimUser{
		Schemas:     []string{scimUserSchema, scimEnterpriseSchema},
		ID:          u.ID,
		ExternalID:  u.ExternalID,
		UserName:    u.UserName,
		DisplayName: u.DisplayName,
		Title:       u.Title,
		Active:      &active,
		Groups:      []scimMulti{},
		Meta:        &scimMeta{ResourceType: "User", Created: u.CreatedAt, LastModified: u.UpdatedAt, Location: s.scimBaseURL() + "/Users/" + u.ID},
	}
	if u.GivenName != "" || u.FamilyName != "" {
		out.Name = &scimName{GivenName: u.GivenName, FamilyName: u.FamilyName, Formatted: strings.TrimSpace(u.GivenName + " " + u.FamilyName)}
	}
	if u.Email != "" {
		out.Emails = []scimMulti{{Value: u.Email, Type: "work", Primary: true}}
	}
	if u.Department != "" {
		out.Enterprise = &scimEnterprise{Department: u.Department}
	}
	if ix != nil {
		for _, g := range ix.groupsOf(u.ID) {
			out.Groups = append(out.Groups, scimMulti{Value: g.ID, Display: g.DisplayName, Ref: s.scimBaseURL() + "/Groups/" + g.ID})
		}
	}
	return out
}

// applySCIMUser copies a SCIM user's fields onto u, replacing them all.
func applySCIMUser(in *scimUser, u *store.User) error {
	in.UserName = strings.TrimSpace(in.UserName)
	if err := validUserName(in.UserName); err != nil {
		return err
	}
	u.UserName, u.ExternalID, u.DisplayName, u.Title = in.UserName, in.ExternalID, in.DisplayName, in.Title
	u.GivenName, u.FamilyName = "", ""
	if in.Name != nil {
		u.GivenName, u.FamilyName = in.Name.GivenName, in.Name.FamilyName
	}
	u.Email = primaryEmail(in.Emails)
	u.Department = ""
	if in.Enterprise != nil {
		u.Department = in.Enterprise.Department
	}
	u.Active = in.Active == nil || *in.Active
	return nil
}

func primaryEmail(es []scimMulti) string {
	for _, e := range es {
		if e.Primary {
			return e.Value
		}
	}
	if len(es) > 0 {
		return es[0].Value
	}
	return ""
}

// --- discovery ---

func (s *Server) handleSCIMServiceProviderConfig(w http.ResponseWriter, r *http.Request) {
	scimJSON(w, http.StatusOK, map[string]any{
		"schemas":          []string{"urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"},
		"documentationUri": "https://github.com/mr-mish/linux-mdm/blob/main/docs/people/okta-scim.md",
		"patch":            map[string]bool{"supported": true},
		"bulk":             map[string]any{"supported": false, "maxOperations": 0, "maxPayloadSize": 0},
		"filter":           map[string]any{"supported": true, "maxResults": scimMaxCount},
		"changePassword":   map[string]bool{"supported": false},
		"sort":             map[string]bool{"supported": false},
		"etag":             map[string]bool{"supported": false},
		"authenticationSchemes": []map[string]any{{
			"type": "oauthbearertoken", "name": "Bearer token", "primary": true,
			"description": "A SCIM token made in the linux-mdm console under Users > Okta SCIM.",
		}},
	})
}

func (s *Server) handleSCIMResourceTypes(w http.ResponseWriter, r *http.Request) {
	types := []any{
		map[string]any{"schemas": []string{"urn:ietf:params:scim:schemas:core:2.0:ResourceType"}, "id": "User", "name": "User", "endpoint": "/Users", "schema": scimUserSchema,
			"schemaExtensions": []map[string]any{{"schema": scimEnterpriseSchema, "required": false}}},
		map[string]any{"schemas": []string{"urn:ietf:params:scim:schemas:core:2.0:ResourceType"}, "id": "Group", "name": "Group", "endpoint": "/Groups", "schema": scimGroupSchema},
	}
	scimJSON(w, http.StatusOK, scimList{Schemas: []string{scimListSchema}, TotalResults: len(types), StartIndex: 1, ItemsPerPage: len(types), Resources: types})
}

func (s *Server) handleSCIMSchemas(w http.ResponseWriter, r *http.Request) {
	attr := func(name, typ string, required bool) map[string]any {
		return map[string]any{"name": name, "type": typ, "multiValued": false, "required": required, "mutability": "readWrite", "returned": "default", "uniqueness": "none"}
	}
	schemas := []any{
		map[string]any{"id": scimUserSchema, "name": "User", "attributes": []any{
			attr("userName", "string", true), attr("externalId", "string", false), attr("displayName", "string", false),
			attr("title", "string", false), attr("active", "boolean", false),
			map[string]any{"name": "name", "type": "complex", "multiValued": false, "subAttributes": []any{attr("givenName", "string", false), attr("familyName", "string", false)}},
			map[string]any{"name": "emails", "type": "complex", "multiValued": true, "subAttributes": []any{attr("value", "string", false), attr("type", "string", false), attr("primary", "boolean", false)}},
		}},
		map[string]any{"id": scimEnterpriseSchema, "name": "EnterpriseUser", "attributes": []any{attr("department", "string", false)}},
		map[string]any{"id": scimGroupSchema, "name": "Group", "attributes": []any{
			attr("displayName", "string", true), attr("externalId", "string", false),
			map[string]any{"name": "members", "type": "complex", "multiValued": true, "subAttributes": []any{attr("value", "string", false), attr("display", "string", false)}},
		}},
	}
	scimJSON(w, http.StatusOK, scimList{Schemas: []string{scimListSchema}, TotalResults: len(schemas), StartIndex: 1, ItemsPerPage: len(schemas), Resources: schemas})
}

// --- filters and paging ---

// scimFilter is a single "attribute eq value" filter, the form identity
// providers use to look up a user or group before creating it.
type scimFilter struct {
	attr, value string
}

var filterRE = regexp.MustCompile(`(?i)^\s*([a-z0-9_.:$\[\]" ]+?)\s+eq\s+"((?:[^"\\]|\\.)*)"\s*$`)

func parseSCIMFilter(f string) (*scimFilter, error) {
	if strings.TrimSpace(f) == "" {
		return nil, nil
	}
	m := filterRE.FindStringSubmatch(f)
	if m == nil {
		return nil, fmt.Errorf("only filters of the form `attribute eq \"value\"` are supported")
	}
	val, err := strconv.Unquote(`"` + m[2] + `"`)
	if err != nil {
		val = m[2]
	}
	attr := strings.ToLower(strings.TrimSpace(m[1]))
	attr = strings.TrimPrefix(attr, strings.ToLower(scimUserSchema)+":")
	attr = strings.TrimPrefix(attr, strings.ToLower(scimGroupSchema)+":")
	return &scimFilter{attr: attr, value: val}, nil
}

func (f *scimFilter) matchUser(u *store.User) (bool, error) {
	if f == nil {
		return true, nil
	}
	switch f.attr {
	case "username":
		return strings.EqualFold(u.UserName, f.value), nil
	case "id":
		return u.ID == f.value, nil
	case "externalid":
		return u.ExternalID == f.value, nil
	case "emails.value", "emails", `emails[type eq "work"].value`:
		return strings.EqualFold(u.Email, f.value), nil
	case "displayname":
		return u.DisplayName == f.value, nil
	}
	return false, fmt.Errorf("filtering users on %q is not supported", f.attr)
}

func (f *scimFilter) matchGroup(g *store.UserGroup) (bool, error) {
	if f == nil {
		return true, nil
	}
	switch f.attr {
	case "displayname":
		return strings.EqualFold(g.DisplayName, f.value), nil
	case "id":
		return g.ID == f.value, nil
	case "externalid":
		return g.ExternalID == f.value, nil
	case "members.value", "members":
		return containsString(g.Members, f.value), nil
	}
	return false, fmt.Errorf("filtering groups on %q is not supported", f.attr)
}

// page returns the 1-based startIndex and count of a list request.
func page(r *http.Request) (start, count int) {
	start, count = 1, 100
	if v, err := strconv.Atoi(r.URL.Query().Get("startIndex")); err == nil && v > 1 {
		start = v
	}
	if v, err := strconv.Atoi(r.URL.Query().Get("count")); err == nil && v >= 0 {
		count = v
	}
	return start, min(count, scimMaxCount)
}

func pageOf[T any](items []T, start, count int) []any {
	out := []any{}
	for i := start - 1; i < len(items) && len(out) < count; i++ {
		out = append(out, items[i])
	}
	return out
}

// --- users ---

func (s *Server) handleSCIMListUsers(w http.ResponseWriter, r *http.Request) {
	f, err := parseSCIMFilter(r.URL.Query().Get("filter"))
	if err != nil {
		scimErr(w, http.StatusBadRequest, "invalidFilter", err.Error())
		return
	}
	ix, err := s.loadUsers(r.Context())
	if err != nil {
		scimErr(w, http.StatusInternalServerError, "", "list failed")
		return
	}
	var match []scimUser
	for i := range ix.users {
		if ix.users[i].IdPDeleted {
			continue
		}
		ok, err := f.matchUser(&ix.users[i])
		if err != nil {
			scimErr(w, http.StatusBadRequest, "invalidFilter", err.Error())
			return
		}
		if ok {
			match = append(match, s.toSCIMUser(&ix.users[i], ix))
		}
	}
	start, count := page(r)
	res := pageOf(match, start, count)
	scimJSON(w, http.StatusOK, scimList{Schemas: []string{scimListSchema}, TotalResults: len(match), StartIndex: start, ItemsPerPage: len(res), Resources: res})
}

func (s *Server) respondSCIMUser(w http.ResponseWriter, r *http.Request, status int, id string) {
	ix, err := s.loadUsers(r.Context())
	if err != nil {
		scimErr(w, http.StatusInternalServerError, "", "read failed")
		return
	}
	u := ix.byID[id]
	if u == nil || u.IdPDeleted {
		scimErr(w, http.StatusNotFound, "", "user "+id+" not found")
		return
	}
	w.Header().Set("Location", s.scimBaseURL()+"/Users/"+id)
	scimJSON(w, status, s.toSCIMUser(u, ix))
}

func (s *Server) handleSCIMGetUser(w http.ResponseWriter, r *http.Request) {
	s.respondSCIMUser(w, r, http.StatusOK, r.PathValue("id"))
}

func (s *Server) handleSCIMCreateUser(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var in scimUser
	if !scimDecode(w, r, &in) {
		return
	}
	u := &store.User{ID: newUUID(), Source: store.SourceSCIM}
	if err := applySCIMUser(&in, u); err != nil {
		scimErr(w, http.StatusBadRequest, "invalidValue", err.Error())
		return
	}
	if err := s.cfg.Store.CreateUser(ctx, s.cfg.TenantID, u); err != nil {
		if errors.Is(err, store.ErrConflict) {
			// A user the provider deleted earlier comes back as the same
			// record, so their device history stays in one place.
			if old, gerr := s.cfg.Store.GetUserByName(ctx, s.cfg.TenantID, u.UserName); gerr == nil && old.IdPDeleted {
				before := *old
				if err := applySCIMUser(&in, old); err != nil {
					scimErr(w, http.StatusBadRequest, "invalidValue", err.Error())
					return
				}
				old.Source, old.IdPDeleted = store.SourceSCIM, false
				s.audit(ctx, actor(ctx), "user.restored", old.ID, map[string]any{"user_name": old.UserName, "source": "scim"})
				s.saveSCIMUserStatus(w, r, &before, old, http.StatusCreated)
				return
			}
			scimErr(w, http.StatusConflict, "uniqueness", "a user named "+u.UserName+" already exists")
			return
		}
		s.log.Error("scim create user failed", "err", err)
		scimErr(w, http.StatusInternalServerError, "", "could not create the user")
		return
	}
	s.audit(ctx, actor(ctx), "user.created", u.ID, map[string]any{"user_name": u.UserName, "source": "scim"})
	s.userChanged(ctx)
	s.respondSCIMUser(w, r, http.StatusCreated, u.ID)
}

// saveSCIMUser stores a changed user and does what follows from it.
func (s *Server) saveSCIMUser(w http.ResponseWriter, r *http.Request, before, u *store.User) {
	s.saveSCIMUserStatus(w, r, before, u, http.StatusOK)
}

// saveSCIMUserStatus is saveSCIMUser with the response status. A provider
// switching a user off deprovisions them: the user can't sign in and
// their devices get the offboarding rule.
func (s *Server) saveSCIMUserStatus(w http.ResponseWriter, r *http.Request, before, u *store.User, status int) {
	ctx := r.Context()
	now := time.Now().UTC()
	switch {
	case !u.Active && (before.Active || before.IdPDeleted):
		u.SetState(store.UserDeprovisioned, now)
	case u.Active && (!before.Active || before.IdPDeleted):
		u.SetState(store.UserActive, now)
	}
	if err := s.cfg.Store.UpdateUser(ctx, s.cfg.TenantID, u); err != nil {
		if errors.Is(err, store.ErrConflict) {
			scimErr(w, http.StatusConflict, "uniqueness", "a user named "+u.UserName+" already exists")
			return
		}
		scimErr(w, http.StatusInternalServerError, "", "could not save the user")
		return
	}
	if u.State == before.State {
		s.audit(ctx, actor(ctx), "user.updated", u.ID, map[string]any{"user_name": u.UserName, "source": "scim"})
		s.userChanged(ctx)
	} else {
		s.afterUserState(ctx, u, before.State, "scim")
	}
	s.respondSCIMUser(w, r, status, u.ID)
}

func (s *Server) handleSCIMReplaceUser(w http.ResponseWriter, r *http.Request) {
	u, err := s.cfg.Store.GetUser(r.Context(), s.cfg.TenantID, r.PathValue("id"))
	if err != nil || u.IdPDeleted {
		scimErr(w, http.StatusNotFound, "", "user not found")
		return
	}
	var in scimUser
	if !scimDecode(w, r, &in) {
		return
	}
	before := *u
	if err := applySCIMUser(&in, u); err != nil {
		scimErr(w, http.StatusBadRequest, "invalidValue", err.Error())
		return
	}
	u.Source = store.SourceSCIM
	s.saveSCIMUser(w, r, &before, u)
}

type scimPatch struct {
	Schemas    []string `json:"schemas"`
	Operations []struct {
		Op    string          `json:"op"`
		Path  string          `json:"path"`
		Value json.RawMessage `json:"value"`
	} `json:"Operations"`
}

func (s *Server) handleSCIMPatchUser(w http.ResponseWriter, r *http.Request) {
	u, err := s.cfg.Store.GetUser(r.Context(), s.cfg.TenantID, r.PathValue("id"))
	if err != nil || u.IdPDeleted {
		scimErr(w, http.StatusNotFound, "", "user not found")
		return
	}
	var p scimPatch
	if !scimDecode(w, r, &p) {
		return
	}
	before := *u
	for _, op := range p.Operations {
		if err := patchUser(u, strings.ToLower(op.Op), op.Path, op.Value); err != nil {
			scimErr(w, http.StatusBadRequest, "invalidValue", err.Error())
			return
		}
	}
	if err := validUserName(u.UserName); err != nil {
		scimErr(w, http.StatusBadRequest, "invalidValue", err.Error())
		return
	}
	s.saveSCIMUser(w, r, &before, u)
}

// patchUser applies one PATCH operation to a user. With no path, the
// value is an object of attributes (or attribute paths) to set.
func patchUser(u *store.User, op, path string, raw json.RawMessage) error {
	switch op {
	case "add", "replace", "remove":
	default:
		return fmt.Errorf("unknown PATCH op %q", op)
	}
	if path == "" {
		if op == "remove" {
			return errors.New("remove needs a path")
		}
		var obj map[string]json.RawMessage
		if err := json.Unmarshal(raw, &obj); err != nil {
			return errors.New("a PATCH without a path needs an object value")
		}
		for k, v := range obj {
			if strings.EqualFold(k, scimEnterpriseSchema) || strings.EqualFold(k, "name") {
				var sub map[string]json.RawMessage
				if err := json.Unmarshal(v, &sub); err != nil {
					return fmt.Errorf("%s must be an object", k)
				}
				for sk, sv := range sub {
					prefix := k + ":"
					if strings.EqualFold(k, "name") {
						prefix = "name."
					}
					if err := setUserAttr(u, prefix+sk, sv, false); err != nil {
						return err
					}
				}
				continue
			}
			if err := setUserAttr(u, k, v, false); err != nil {
				return err
			}
		}
		return nil
	}
	return setUserAttr(u, path, raw, op == "remove")
}

func setUserAttr(u *store.User, path string, raw json.RawMessage, remove bool) error {
	p := strings.ToLower(strings.TrimSpace(path))
	p = strings.TrimPrefix(p, strings.ToLower(scimUserSchema)+":")
	str := func() (string, error) {
		if remove {
			return "", nil
		}
		var v string
		if err := json.Unmarshal(raw, &v); err != nil {
			return "", fmt.Errorf("%s must be a string", path)
		}
		return v, nil
	}
	var err error
	switch {
	case p == "username":
		u.UserName, err = str()
	case p == "externalid":
		u.ExternalID, err = str()
	case p == "displayname":
		u.DisplayName, err = str()
	case p == "title":
		u.Title, err = str()
	case p == "name.givenname":
		u.GivenName, err = str()
	case p == "name.familyname":
		u.FamilyName, err = str()
	case p == "name":
		var n scimName
		if !remove {
			if err := json.Unmarshal(raw, &n); err != nil {
				return errors.New("name must be an object")
			}
		}
		u.GivenName, u.FamilyName = n.GivenName, n.FamilyName
	case p == strings.ToLower(scimEnterpriseSchema)+":department":
		u.Department, err = str()
	case p == strings.ToLower(scimEnterpriseSchema):
		var e scimEnterprise
		if !remove {
			if err := json.Unmarshal(raw, &e); err != nil {
				return errors.New("the enterprise extension must be an object")
			}
		}
		u.Department = e.Department
	case p == "active":
		if remove {
			u.Active = false
			break
		}
		var b bool
		if err := json.Unmarshal(raw, &b); err != nil {
			// Some clients send "True"/"False" as strings.
			var sv string
			if json.Unmarshal(raw, &sv) != nil {
				return errors.New("active must be a boolean")
			}
			b, err = strconv.ParseBool(strings.ToLower(sv))
			if err != nil {
				return errors.New("active must be a boolean")
			}
		}
		u.Active = b
	case p == "emails":
		var es []scimMulti
		if !remove {
			if err := json.Unmarshal(raw, &es); err != nil {
				return errors.New("emails must be a list")
			}
		}
		u.Email = primaryEmail(es)
	case strings.HasPrefix(p, "emails[") && strings.HasSuffix(p, "].value"):
		u.Email, err = str()
	case p == "groups", p == "password", p == "locale", p == "preferredlanguage", p == "timezone",
		p == "nickname", p == "usertype", p == "profileurl", p == "phonenumbers", strings.HasPrefix(p, "phonenumbers["),
		p == "addresses", strings.HasPrefix(p, "addresses["), p == "name.formatted", p == "name.middlename",
		p == "name.honorificprefix", p == "name.honorificsuffix", strings.HasPrefix(p, strings.ToLower(scimEnterpriseSchema)+":"):
		// Attributes this server does not keep are accepted and ignored,
		// so a provider that sends its whole profile is not refused.
	default:
		return fmt.Errorf("attribute %q is not supported", path)
	}
	return err
}

func (s *Server) handleSCIMDeleteUser(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id := r.PathValue("id")
	u, err := s.cfg.Store.GetUser(ctx, s.cfg.TenantID, id)
	if err != nil || u.IdPDeleted {
		scimErr(w, http.StatusNotFound, "", "user not found")
		return
	}
	// The record stays, deprovisioned, so the devices it owned keep their
	// history; SCIM no longer sees it. An admin can delete it for good.
	before := *u
	if gs, err := s.cfg.Store.ListUserGroups(ctx, s.cfg.TenantID); err == nil {
		for _, g := range gs {
			if containsString(g.Members, id) {
				_ = s.cfg.Store.ChangeUserGroupMembers(ctx, s.cfg.TenantID, g.ID, nil, []string{id})
			}
		}
	}
	u.SetState(store.UserDeprovisioned, time.Now().UTC())
	u.IdPDeleted = true
	if err := s.cfg.Store.UpdateUser(ctx, s.cfg.TenantID, u); err != nil {
		scimErr(w, http.StatusInternalServerError, "", "could not delete the user")
		return
	}
	s.audit(ctx, actor(ctx), "user.deleted", id, map[string]any{"user_name": u.UserName, "source": "scim", "kept": true})
	s.afterUserState(ctx, u, before.State, "scim")
	s.userChanged(ctx)
	w.WriteHeader(http.StatusNoContent)
}

// --- groups ---

func (s *Server) toSCIMGroup(g *store.UserGroup, ix *userIndex, withMembers bool) scimGroup {
	out := scimGroup{
		Schemas:     []string{scimGroupSchema},
		ID:          g.ID,
		ExternalID:  g.ExternalID,
		DisplayName: g.DisplayName,
		Meta:        &scimMeta{ResourceType: "Group", Created: g.CreatedAt, LastModified: g.UpdatedAt, Location: s.scimBaseURL() + "/Groups/" + g.ID},
	}
	if withMembers {
		out.Members = []scimMulti{}
		for _, id := range g.Members {
			m := scimMulti{Value: id, Ref: s.scimBaseURL() + "/Users/" + id}
			if u := ix.byID[id]; u != nil {
				m.Display = u.UserName
			}
			out.Members = append(out.Members, m)
		}
	}
	return out
}

// wantMembers reports whether a group read should include members; Okta
// asks for groups without them.
func wantMembers(r *http.Request) bool {
	ex := strings.ToLower(r.URL.Query().Get("excludedAttributes"))
	return !strings.Contains(ex, "members")
}

func (s *Server) handleSCIMListGroups(w http.ResponseWriter, r *http.Request) {
	f, err := parseSCIMFilter(r.URL.Query().Get("filter"))
	if err != nil {
		scimErr(w, http.StatusBadRequest, "invalidFilter", err.Error())
		return
	}
	ix, err := s.loadUsers(r.Context())
	if err != nil {
		scimErr(w, http.StatusInternalServerError, "", "list failed")
		return
	}
	var match []scimGroup
	for i := range ix.groups {
		ok, err := f.matchGroup(&ix.groups[i])
		if err != nil {
			scimErr(w, http.StatusBadRequest, "invalidFilter", err.Error())
			return
		}
		if ok {
			match = append(match, s.toSCIMGroup(&ix.groups[i], ix, wantMembers(r)))
		}
	}
	start, count := page(r)
	res := pageOf(match, start, count)
	scimJSON(w, http.StatusOK, scimList{Schemas: []string{scimListSchema}, TotalResults: len(match), StartIndex: start, ItemsPerPage: len(res), Resources: res})
}

func (s *Server) respondSCIMGroup(w http.ResponseWriter, r *http.Request, status int, id string) {
	ix, err := s.loadUsers(r.Context())
	if err != nil {
		scimErr(w, http.StatusInternalServerError, "", "read failed")
		return
	}
	for i := range ix.groups {
		if ix.groups[i].ID == id {
			w.Header().Set("Location", s.scimBaseURL()+"/Groups/"+id)
			scimJSON(w, status, s.toSCIMGroup(&ix.groups[i], ix, wantMembers(r)))
			return
		}
	}
	scimErr(w, http.StatusNotFound, "", "group "+id+" not found")
}

func (s *Server) handleSCIMGetGroup(w http.ResponseWriter, r *http.Request) {
	s.respondSCIMGroup(w, r, http.StatusOK, r.PathValue("id"))
}

func memberIDs(ms []scimMulti) []string {
	out := []string{}
	for _, m := range ms {
		if m.Value != "" {
			out = append(out, m.Value)
		}
	}
	return out
}

func (s *Server) handleSCIMCreateGroup(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var in scimGroup
	if !scimDecode(w, r, &in) {
		return
	}
	in.DisplayName = strings.TrimSpace(in.DisplayName)
	if in.DisplayName == "" {
		scimErr(w, http.StatusBadRequest, "invalidValue", "displayName is required")
		return
	}
	g := &store.UserGroup{ID: newUUID(), DisplayName: in.DisplayName, ExternalID: in.ExternalID, Source: store.SourceSCIM, Members: memberIDs(in.Members)}
	if err := s.cfg.Store.CreateUserGroup(ctx, s.cfg.TenantID, g); err != nil {
		if errors.Is(err, store.ErrConflict) {
			scimErr(w, http.StatusConflict, "uniqueness", "a group named "+g.DisplayName+" already exists")
			return
		}
		scimErr(w, http.StatusInternalServerError, "", "could not create the group")
		return
	}
	s.audit(ctx, actor(ctx), "user_group.created", g.ID, map[string]any{"name": g.DisplayName, "members": g.Members, "source": "scim"})
	s.userChanged(ctx)
	s.respondSCIMGroup(w, r, http.StatusCreated, g.ID)
}

func (s *Server) handleSCIMReplaceGroup(w http.ResponseWriter, r *http.Request) {
	g, err := s.cfg.Store.GetUserGroup(r.Context(), s.cfg.TenantID, r.PathValue("id"))
	if err != nil {
		scimErr(w, http.StatusNotFound, "", "group not found")
		return
	}
	var in scimGroup
	if !scimDecode(w, r, &in) {
		return
	}
	if strings.TrimSpace(in.DisplayName) != "" {
		g.DisplayName = strings.TrimSpace(in.DisplayName)
	}
	g.ExternalID, g.Source, g.Members = in.ExternalID, store.SourceSCIM, memberIDs(in.Members)
	ctx := r.Context()
	if err := s.cfg.Store.UpdateUserGroup(ctx, s.cfg.TenantID, g); err != nil {
		if errors.Is(err, store.ErrConflict) {
			scimErr(w, http.StatusConflict, "uniqueness", "a group named "+g.DisplayName+" already exists")
			return
		}
		scimErr(w, http.StatusInternalServerError, "", "could not save the group")
		return
	}
	s.audit(ctx, actor(ctx), "user_group.updated", g.ID, map[string]any{"name": g.DisplayName, "members": g.Members, "source": "scim"})
	s.userChanged(ctx)
	s.respondSCIMGroup(w, r, http.StatusOK, g.ID)
}

// memberFilterRE matches a remove path like members[value eq "id"].
var memberFilterRE = regexp.MustCompile(`(?i)^members\[\s*value\s+eq\s+"([^"]*)"\s*\]$`)

func (s *Server) handleSCIMPatchGroup(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	g, err := s.cfg.Store.GetUserGroup(ctx, s.cfg.TenantID, r.PathValue("id"))
	if err != nil {
		scimErr(w, http.StatusNotFound, "", "group not found")
		return
	}
	var p scimPatch
	if !scimDecode(w, r, &p) {
		return
	}
	members := append([]string{}, g.Members...)
	var add, remove []string
	replaced := false
	for _, op := range p.Operations {
		kind := strings.ToLower(op.Op)
		path := strings.TrimSpace(op.Path)
		lp := strings.ToLower(path)
		switch {
		case lp == "members" && (kind == "add" || kind == "replace"):
			var ms []scimMulti
			if err := json.Unmarshal(op.Value, &ms); err != nil {
				scimErr(w, http.StatusBadRequest, "invalidValue", "members must be a list")
				return
			}
			if kind == "replace" {
				replaced, members, add, remove = true, memberIDs(ms), nil, nil
			} else {
				add = append(add, memberIDs(ms)...)
			}
		case lp == "members" && kind == "remove":
			var ms []scimMulti
			if len(op.Value) == 0 || json.Unmarshal(op.Value, &ms) != nil {
				// No value: remove every member.
				replaced, members, add, remove = true, []string{}, nil, nil
			} else {
				remove = append(remove, memberIDs(ms)...)
			}
		case kind == "remove" && memberFilterRE.MatchString(path):
			remove = append(remove, memberFilterRE.FindStringSubmatch(path)[1])
		case lp == "displayname" && kind != "remove":
			var v string
			if err := json.Unmarshal(op.Value, &v); err != nil || strings.TrimSpace(v) == "" {
				scimErr(w, http.StatusBadRequest, "invalidValue", "displayName must be a non-empty string")
				return
			}
			g.DisplayName = strings.TrimSpace(v)
		case lp == "externalid":
			var v string
			if kind != "remove" {
				if err := json.Unmarshal(op.Value, &v); err != nil {
					scimErr(w, http.StatusBadRequest, "invalidValue", "externalId must be a string")
					return
				}
			}
			g.ExternalID = v
		case lp == "" && kind != "remove":
			var obj struct {
				DisplayName string      `json:"displayName"`
				ExternalID  *string     `json:"externalId"`
				Members     []scimMulti `json:"members"`
			}
			if err := json.Unmarshal(op.Value, &obj); err != nil {
				scimErr(w, http.StatusBadRequest, "invalidValue", "a PATCH without a path needs an object value")
				return
			}
			if strings.TrimSpace(obj.DisplayName) != "" {
				g.DisplayName = strings.TrimSpace(obj.DisplayName)
			}
			if obj.ExternalID != nil {
				g.ExternalID = *obj.ExternalID
			}
			if obj.Members != nil {
				if kind == "replace" {
					replaced, members, add, remove = true, memberIDs(obj.Members), nil, nil
				} else {
					add = append(add, memberIDs(obj.Members)...)
				}
			}
		default:
			scimErr(w, http.StatusBadRequest, "invalidPath", fmt.Sprintf("PATCH %s %q is not supported on groups", op.Op, op.Path))
			return
		}
	}
	// Name and external ID changes go through UpdateUserGroup; member
	// adds and removes through ChangeUserGroupMembers so two providers'
	// concurrent changes don't overwrite each other.
	g.Members = nil
	if replaced {
		g.Members = members
	}
	g.Source = store.SourceSCIM
	if err := s.cfg.Store.UpdateUserGroup(ctx, s.cfg.TenantID, g); err != nil {
		if errors.Is(err, store.ErrConflict) {
			scimErr(w, http.StatusConflict, "uniqueness", "a group named "+g.DisplayName+" already exists")
			return
		}
		scimErr(w, http.StatusInternalServerError, "", "could not save the group")
		return
	}
	if len(add) > 0 || len(remove) > 0 {
		if err := s.cfg.Store.ChangeUserGroupMembers(ctx, s.cfg.TenantID, g.ID, add, remove); err != nil {
			scimErr(w, http.StatusInternalServerError, "", "could not change the members")
			return
		}
	}
	s.audit(ctx, actor(ctx), "user_group.updated", g.ID, map[string]any{"name": g.DisplayName, "added": add, "removed": remove, "replaced": replaced, "source": "scim"})
	s.userChanged(ctx)
	// Okta accepts 204 for a group PATCH; a body is returned when the
	// client asks for one with the members attribute.
	if r.URL.Query().Get("attributes") != "" || r.URL.Query().Get("excludedAttributes") != "" {
		s.respondSCIMGroup(w, r, http.StatusOK, g.ID)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleSCIMDeleteGroup(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id := r.PathValue("id")
	g, err := s.cfg.Store.GetUserGroup(ctx, s.cfg.TenantID, id)
	if err != nil {
		scimErr(w, http.StatusNotFound, "", "group not found")
		return
	}
	if err := s.cfg.Store.DeleteUserGroup(ctx, s.cfg.TenantID, id); err != nil {
		scimErr(w, http.StatusInternalServerError, "", "could not delete the group")
		return
	}
	s.audit(ctx, actor(ctx), "user_group.deleted", id, map[string]any{"name": g.DisplayName, "source": "scim"})
	s.userChanged(ctx)
	w.WriteHeader(http.StatusNoContent)
}
