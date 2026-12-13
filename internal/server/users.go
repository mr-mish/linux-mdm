package server

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/mail"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/mr-mish/linux-mdm/internal/store"
)

// Users and user groups in the console. Users that came from SCIM are
// owned by the identity provider: the console only changes their role
// and password, and SCIM groups only their role.

func newUUID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// UserView is a user as returned by the admin API.
type UserView struct {
	store.User
	// Groups are the display names of the user's groups.
	Groups []string `json:"groups"`
	// EffectiveRole is the user's console role, counting their groups.
	EffectiveRole string `json:"effective_role"`
	HasPassword   bool   `json:"has_password"`
	// Devices are the IDs of devices assigned to the user.
	Devices []string `json:"devices"`
	// Invite is the invite link, only in the response that created it.
	Invite *InviteResponse `json:"invite,omitempty"`
}

// UserGroupView is a user group as returned by the admin API.
type UserGroupView struct {
	store.UserGroup
	// MemberNames are the members' user names, in the order of Members.
	MemberNames []string `json:"member_names"`
}

// userIndex is a tenant's users, groups and device assignments, loaded
// once for a request.
type userIndex struct {
	users    []store.User
	byID     map[string]*store.User
	groups   []store.UserGroup
	devUsers map[string]string
}

func (s *Server) loadUsers(ctx context.Context) (*userIndex, error) {
	us, err := s.cfg.Store.ListUsers(ctx, s.cfg.TenantID)
	if err != nil {
		return nil, err
	}
	gs, err := s.cfg.Store.ListUserGroups(ctx, s.cfg.TenantID)
	if err != nil {
		return nil, err
	}
	du, err := s.cfg.Store.DeviceUsers(ctx, s.cfg.TenantID)
	if err != nil {
		return nil, err
	}
	ix := &userIndex{users: us, byID: map[string]*store.User{}, groups: gs, devUsers: du}
	for i := range us {
		ix.byID[us[i].ID] = &us[i]
	}
	return ix, nil
}

// groupsOf returns the groups a user belongs to.
func (ix *userIndex) groupsOf(userID string) []store.UserGroup {
	var out []store.UserGroup
	for _, g := range ix.groups {
		if containsString(g.Members, userID) {
			out = append(out, g)
		}
	}
	return out
}

func (ix *userIndex) view(u *store.User) UserView {
	v := UserView{User: *u, Groups: []string{}, Devices: []string{}, HasPassword: u.PasswordHash != ""}
	role := u.Role
	for _, g := range ix.groupsOf(u.ID) {
		v.Groups = append(v.Groups, g.DisplayName)
		if store.RoleRank(g.Role) > store.RoleRank(role) {
			role = g.Role
		}
	}
	if !u.Active {
		role = store.RoleNone
	}
	v.EffectiveRole = role
	for dev, uid := range ix.devUsers {
		if uid == u.ID {
			v.Devices = append(v.Devices, dev)
		}
	}
	sort.Strings(v.Devices)
	return v
}

func (ix *userIndex) groupView(g *store.UserGroup) UserGroupView {
	v := UserGroupView{UserGroup: *g, MemberNames: []string{}}
	for _, id := range g.Members {
		name := id
		if u := ix.byID[id]; u != nil {
			name = u.UserName
		}
		v.MemberNames = append(v.MemberNames, name)
	}
	return v
}

func (s *Server) handleListUsers(w http.ResponseWriter, r *http.Request) {
	ix, err := s.loadUsers(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "list failed")
		return
	}
	out := make([]UserView, 0, len(ix.users))
	for i := range ix.users {
		out = append(out, ix.view(&ix.users[i]))
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleGetUser(w http.ResponseWriter, r *http.Request) {
	ix, err := s.loadUsers(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "read failed")
		return
	}
	u := ix.byID[r.PathValue("id")]
	if u == nil {
		writeErr(w, http.StatusNotFound, "not_found", "user not found")
		return
	}
	writeJSON(w, http.StatusOK, ix.view(u))
}

// UserRequest is the body of POST /v1/admin/users and PUT
// /v1/admin/users/{id}. For a user from SCIM only Role is used.
type UserRequest struct {
	UserName    string `json:"user_name"`
	GivenName   string `json:"given_name"`
	FamilyName  string `json:"family_name"`
	DisplayName string `json:"display_name"`
	Email       string `json:"email"`
	Department  string `json:"department"`
	Title       string `json:"title"`
	Active      *bool  `json:"active"`
	Role        string `json:"role"`
	// Password is only read on create; use the password route to change it.
	Password string `json:"password,omitempty"`
	// Invite, on create, makes a one-time link for the user to set their
	// own password (returned once in the response's invite field).
	Invite bool `json:"invite,omitempty"`
}

func validUserName(n string) error {
	if n == "" {
		return errors.New("user_name is required")
	}
	if len(n) > 254 {
		return errors.New("user_name is too long")
	}
	if strings.ContainsAny(n, " \t\r\n") {
		return errors.New("user_name cannot contain spaces")
	}
	return nil
}

func (req *UserRequest) apply(u *store.User) error {
	req.UserName = strings.TrimSpace(req.UserName)
	if err := validUserName(req.UserName); err != nil {
		return err
	}
	if req.Email != "" {
		if _, err := mail.ParseAddress(req.Email); err != nil {
			return fmt.Errorf("email %q is not an email address", req.Email)
		}
	}
	if !store.ValidRole(req.Role) {
		return fmt.Errorf("role must be viewer, operator, admin or empty, not %q", req.Role)
	}
	for _, f := range []string{req.GivenName, req.FamilyName, req.DisplayName, req.Department, req.Title} {
		if len(f) > 256 {
			return errors.New("names, department and title must be at most 256 characters")
		}
	}
	u.UserName, u.GivenName, u.FamilyName, u.DisplayName = req.UserName, req.GivenName, req.FamilyName, req.DisplayName
	u.Email, u.Department, u.Title, u.Role = req.Email, req.Department, req.Title, req.Role
	if req.Active != nil {
		u.Active = *req.Active
	}
	return nil
}

func decodeBody(w http.ResponseWriter, r *http.Request, v any) bool {
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(v); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return false
	}
	return true
}

func (s *Server) handleCreateUser(w http.ResponseWriter, r *http.Request) {
	var req UserRequest
	if !decodeBody(w, r, &req) {
		return
	}
	u := &store.User{ID: newUUID(), Active: true, Source: store.SourceLocal}
	if err := req.apply(u); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid", err.Error())
		return
	}
	if req.Password != "" {
		if err := checkNewPassword(req.Password); err != nil {
			writeErr(w, http.StatusBadRequest, "weak_password", err.Error())
			return
		}
		h, err := hashPassword(req.Password)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "internal", "hash failed")
			return
		}
		u.PasswordHash = h
	}
	if err := s.cfg.Store.CreateUser(r.Context(), s.cfg.TenantID, u); err != nil {
		if errors.Is(err, store.ErrConflict) {
			writeErr(w, http.StatusConflict, "exists", "a user named "+u.UserName+" already exists")
			return
		}
		s.log.Error("create user failed", "err", err)
		writeErr(w, http.StatusInternalServerError, "internal", "could not create the user")
		return
	}
	s.audit(r.Context(), actor(r.Context()), "user.created", u.ID, map[string]any{"user_name": u.UserName, "role": u.Role})
	s.userChanged(r.Context())
	if req.Invite && u.Active {
		inv, err := s.createInvite(r.Context(), u)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "internal", "the user was created but the invite failed; try again from the user")
			return
		}
		ix, err := s.loadUsers(r.Context())
		if err != nil || ix.byID[u.ID] == nil {
			writeErr(w, http.StatusInternalServerError, "internal", "read failed")
			return
		}
		v := ix.view(ix.byID[u.ID])
		v.Invite = inv
		writeJSON(w, http.StatusCreated, v)
		return
	}
	s.respondUser(w, r, http.StatusCreated, u.ID)
}

func (s *Server) respondUser(w http.ResponseWriter, r *http.Request, status int, id string) {
	ix, err := s.loadUsers(r.Context())
	if err != nil || ix.byID[id] == nil {
		writeErr(w, http.StatusInternalServerError, "internal", "read failed")
		return
	}
	writeJSON(w, status, ix.view(ix.byID[id]))
}

func (s *Server) handleUpdateUser(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	u, err := s.cfg.Store.GetUser(ctx, s.cfg.TenantID, r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusNotFound, "not_found", "user not found")
		return
	}
	var req UserRequest
	if !decodeBody(w, r, &req) {
		return
	}
	before := *u
	if u.Source == store.SourceSCIM {
		if !store.ValidRole(req.Role) {
			writeErr(w, http.StatusBadRequest, "invalid", "role must be viewer, operator, admin or empty")
			return
		}
		u.Role = req.Role
	} else if err := req.apply(u); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid", err.Error())
		return
	}
	if p := principalFrom(ctx); p != nil && p.UserID == u.ID && (store.RoleRank(u.Role) < store.RoleRank(before.Role) || !u.Active) {
		writeErr(w, http.StatusBadRequest, "self", "you can't lower your own role or deactivate yourself; ask another admin")
		return
	}
	if err := s.cfg.Store.UpdateUser(ctx, s.cfg.TenantID, u); err != nil {
		if errors.Is(err, store.ErrConflict) {
			writeErr(w, http.StatusConflict, "exists", "a user named "+u.UserName+" already exists")
			return
		}
		writeErr(w, http.StatusInternalServerError, "internal", "could not save the user")
		return
	}
	s.audit(ctx, actor(ctx), "user.updated", u.ID, map[string]any{"user_name": u.UserName, "role": u.Role, "active": u.Active})
	s.afterUserState(ctx, u, before.State, "console")
	s.userChanged(ctx)
	s.respondUser(w, r, http.StatusOK, u.ID)
}

func (s *Server) handleDeleteUser(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id := r.PathValue("id")
	if p := principalFrom(ctx); p != nil && p.UserID == id {
		writeErr(w, http.StatusBadRequest, "self", "you can't delete yourself")
		return
	}
	u, err := s.cfg.Store.GetUser(ctx, s.cfg.TenantID, id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "not_found", "user not found")
		return
	}
	if du, err := s.cfg.Store.DeviceUsers(ctx, s.cfg.TenantID); err == nil {
		n := 0
		for _, uid := range du {
			if uid == id {
				n++
			}
		}
		if n > 0 {
			writeErr(w, http.StatusConflict, "has_devices", fmt.Sprintf("%s still has %d device(s); reassign or clear them first", u.UserName, n))
			return
		}
	}
	if err := s.cfg.Store.DeleteUser(ctx, s.cfg.TenantID, id); err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "could not delete the user")
		return
	}
	s.audit(ctx, actor(ctx), "user.deleted", id, map[string]any{"user_name": u.UserName})
	s.userChanged(ctx)
	w.WriteHeader(http.StatusNoContent)
}

// SetPasswordRequest is the body of PUT /v1/admin/users/{id}/password.
type SetPasswordRequest struct {
	Password string `json:"password"`
}

func (s *Server) handleSetUserPassword(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var req SetPasswordRequest
	if !decodeBody(w, r, &req) {
		return
	}
	id := r.PathValue("id")
	if _, err := s.cfg.Store.GetUser(ctx, s.cfg.TenantID, id); err != nil {
		writeErr(w, http.StatusNotFound, "not_found", "user not found")
		return
	}
	if req.Password == "" {
		// Clearing the password stops the user signing in with one.
		if err := s.cfg.Store.SetUserPassword(ctx, s.cfg.TenantID, id, ""); err != nil {
			writeErr(w, http.StatusInternalServerError, "internal", "could not clear the password")
			return
		}
	} else {
		if err := checkNewPassword(req.Password); err != nil {
			writeErr(w, http.StatusBadRequest, "weak_password", err.Error())
			return
		}
		if err := s.setPassword(ctx, id, req.Password); err != nil {
			writeErr(w, http.StatusInternalServerError, "internal", "could not set the password")
			return
		}
	}
	_ = s.cfg.Store.DeleteUserSessions(ctx, s.cfg.TenantID, id)
	s.audit(ctx, actor(ctx), "user.password_set", id, map[string]any{"cleared": req.Password == ""})
	w.WriteHeader(http.StatusNoContent)
}

// --- user groups ---

func (s *Server) handleListUserGroups(w http.ResponseWriter, r *http.Request) {
	ix, err := s.loadUsers(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "list failed")
		return
	}
	out := make([]UserGroupView, 0, len(ix.groups))
	for i := range ix.groups {
		out = append(out, ix.groupView(&ix.groups[i]))
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) respondUserGroup(w http.ResponseWriter, r *http.Request, status int, id string) {
	ix, err := s.loadUsers(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "read failed")
		return
	}
	for i := range ix.groups {
		if ix.groups[i].ID == id {
			writeJSON(w, status, ix.groupView(&ix.groups[i]))
			return
		}
	}
	writeErr(w, http.StatusNotFound, "not_found", "group not found")
}

func (s *Server) handleGetUserGroup(w http.ResponseWriter, r *http.Request) {
	s.respondUserGroup(w, r, http.StatusOK, r.PathValue("id"))
}

// UserGroupRequest is the body of POST /v1/admin/user-groups and PUT
// /v1/admin/user-groups/{id}. For a group from SCIM only Role is used.
type UserGroupRequest struct {
	DisplayName string   `json:"display_name"`
	Role        string   `json:"role"`
	Members     []string `json:"members"`
}

func (req *UserGroupRequest) validate() error {
	req.DisplayName = strings.TrimSpace(req.DisplayName)
	if req.DisplayName == "" || len(req.DisplayName) > 256 {
		return errors.New("display_name is required and at most 256 characters")
	}
	if !store.ValidRole(req.Role) {
		return fmt.Errorf("role must be viewer, operator, admin or empty, not %q", req.Role)
	}
	if req.Members == nil {
		req.Members = []string{}
	}
	return nil
}

func (s *Server) handleCreateUserGroup(w http.ResponseWriter, r *http.Request) {
	var req UserGroupRequest
	if !decodeBody(w, r, &req) {
		return
	}
	if err := req.validate(); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid", err.Error())
		return
	}
	g := &store.UserGroup{ID: newUUID(), DisplayName: req.DisplayName, Role: req.Role, Source: store.SourceLocal, Members: req.Members}
	if err := s.cfg.Store.CreateUserGroup(r.Context(), s.cfg.TenantID, g); err != nil {
		if errors.Is(err, store.ErrConflict) {
			writeErr(w, http.StatusConflict, "exists", "a group named "+g.DisplayName+" already exists")
			return
		}
		writeErr(w, http.StatusInternalServerError, "internal", "could not create the group")
		return
	}
	s.audit(r.Context(), actor(r.Context()), "user_group.created", g.ID, map[string]any{"name": g.DisplayName, "role": g.Role, "members": g.Members})
	s.userChanged(r.Context())
	s.respondUserGroup(w, r, http.StatusCreated, g.ID)
}

func (s *Server) handleUpdateUserGroup(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	g, err := s.cfg.Store.GetUserGroup(ctx, s.cfg.TenantID, r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusNotFound, "not_found", "group not found")
		return
	}
	var req UserGroupRequest
	if !decodeBody(w, r, &req) {
		return
	}
	if g.Source == store.SourceSCIM {
		if !store.ValidRole(req.Role) {
			writeErr(w, http.StatusBadRequest, "invalid", "role must be viewer, operator, admin or empty")
			return
		}
		g.Role, g.Members = req.Role, nil
	} else {
		if err := req.validate(); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid", err.Error())
			return
		}
		g.DisplayName, g.Role, g.Members = req.DisplayName, req.Role, req.Members
	}
	if err := s.cfg.Store.UpdateUserGroup(ctx, s.cfg.TenantID, g); err != nil {
		if errors.Is(err, store.ErrConflict) {
			writeErr(w, http.StatusConflict, "exists", "a group named "+g.DisplayName+" already exists")
			return
		}
		writeErr(w, http.StatusInternalServerError, "internal", "could not save the group")
		return
	}
	s.audit(ctx, actor(ctx), "user_group.updated", g.ID, map[string]any{"name": g.DisplayName, "role": g.Role, "members": g.Members})
	s.userChanged(ctx)
	s.respondUserGroup(w, r, http.StatusOK, g.ID)
}

func (s *Server) handleDeleteUserGroup(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id := r.PathValue("id")
	g, err := s.cfg.Store.GetUserGroup(ctx, s.cfg.TenantID, id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "not_found", "group not found")
		return
	}
	if err := s.cfg.Store.DeleteUserGroup(ctx, s.cfg.TenantID, id); err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "could not delete the group")
		return
	}
	s.audit(ctx, actor(ctx), "user_group.deleted", id, map[string]any{"name": g.DisplayName})
	s.userChanged(ctx)
	w.WriteHeader(http.StatusNoContent)
}

// --- device owner ---

// DeviceUserRequest is the body of PUT /v1/admin/devices/{id}/user.
type DeviceUserRequest struct {
	// UserID is the user to assign; empty clears the assignment.
	UserID string `json:"user_id"`
}

func (s *Server) handleSetDeviceUser(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var req DeviceUserRequest
	if !decodeBody(w, r, &req) {
		return
	}
	d := s.tenantDevice(w, r)
	if d == nil {
		return
	}
	ix, err := s.loadUsers(ctx)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "read failed")
		return
	}
	if err := s.assignDevice(ctx, d, req.UserID, ix); err != nil {
		switch {
		case errors.Is(err, store.ErrNotFound):
			writeErr(w, http.StatusNotFound, "not_found", "device or user not found")
		case errors.Is(err, errDeprovisioned):
			writeErr(w, http.StatusConflict, "deprovisioned", err.Error())
		default:
			writeErr(w, http.StatusInternalServerError, "internal", "could not assign the device")
		}
		return
	}
	s.refreshGroups(ctx, d.ID)
	w.WriteHeader(http.StatusNoContent)
}

// userChanged re-evaluates smart groups after a directory change, since
// criteria can look at the device owner's fields.
func (s *Server) userChanged(ctx context.Context) {
	go s.refreshGroups(context.WithoutCancel(ctx), "")
}

// --- SCIM tokens ---

// SCIMInfo is returned by GET /v1/admin/scim.
type SCIMInfo struct {
	BaseURL string           `json:"base_url"`
	Tokens  []store.APIToken `json:"tokens"`
}

func (s *Server) scimBaseURL() string {
	return strings.TrimRight(s.cfg.PublicURL, "/") + "/scim/v2"
}

func (s *Server) handleSCIMInfo(w http.ResponseWriter, r *http.Request) {
	ts, err := s.cfg.Store.ListAPITokens(r.Context(), s.cfg.TenantID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "list failed")
		return
	}
	writeJSON(w, http.StatusOK, SCIMInfo{BaseURL: s.scimBaseURL(), Tokens: ts})
}

// CreateSCIMTokenRequest is the body of POST /v1/admin/scim/tokens.
type CreateSCIMTokenRequest struct {
	Label string `json:"label"`
}

// CreateSCIMTokenResponse holds the new token. It is shown only once.
type CreateSCIMTokenResponse struct {
	store.APIToken
	Token   string `json:"token"`
	BaseURL string `json:"base_url"`
}

func (s *Server) handleCreateSCIMToken(w http.ResponseWriter, r *http.Request) {
	var req CreateSCIMTokenRequest
	if r.ContentLength != 0 && !decodeBody(w, r, &req) {
		return
	}
	req.Label = strings.TrimSpace(req.Label)
	if req.Label == "" {
		req.Label = "SCIM " + time.Now().UTC().Format("2006-01-02")
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "rng failed")
		return
	}
	tok := "scim_" + base64.RawURLEncoding.EncodeToString(raw)
	t := &store.APIToken{ID: newUUID(), TenantID: s.cfg.TenantID, Kind: store.TokenSCIM, Label: req.Label, TokenHash: store.HashToken(tok)}
	if err := s.cfg.Store.CreateAPIToken(r.Context(), t); err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "could not create the token")
		return
	}
	s.audit(r.Context(), actor(r.Context()), "scim_token.created", t.ID, map[string]any{"label": t.Label})
	writeJSON(w, http.StatusCreated, CreateSCIMTokenResponse{APIToken: *t, Token: tok, BaseURL: s.scimBaseURL()})
}

func (s *Server) handleDeleteSCIMToken(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.cfg.Store.DeleteAPIToken(r.Context(), s.cfg.TenantID, id); err != nil {
		writeErr(w, http.StatusNotFound, "not_found", "token not found")
		return
	}
	s.audit(r.Context(), actor(r.Context()), "scim_token.deleted", id, nil)
	w.WriteHeader(http.StatusNoContent)
}

// DeviceOwner is the user a device is assigned to, as shown with the device.
type DeviceOwner struct {
	ID          string `json:"id"`
	UserName    string `json:"user_name"`
	DisplayName string `json:"display_name"`
	Email       string `json:"email"`
	Active      bool   `json:"active"`
	State       string `json:"state"`
}

func (ix *userIndex) ownerOf(deviceID string) *DeviceOwner {
	u := ix.byID[ix.devUsers[deviceID]]
	if u == nil {
		return nil
	}
	return ownerView(u)
}

func fullName(u *store.User) string {
	if u.DisplayName != "" {
		return u.DisplayName
	}
	return strings.TrimSpace(u.GivenName + " " + u.FamilyName)
}

// ownerInventory adds the device owner's fields for smart group criteria:
// user.username, user.email, user.full_name, user.department,
// user.title, user.active and user.groups (group names joined by ", ").
func ownerInventory(ix *userIndex, deviceID string, inv map[string]string) {
	u := ix.byID[ix.devUsers[deviceID]]
	if u == nil {
		return
	}
	inv["user.username"] = u.UserName
	inv["user.email"] = u.Email
	inv["user.full_name"] = fullName(u)
	inv["user.department"] = u.Department
	inv["user.title"] = u.Title
	inv["user.active"] = strconv.FormatBool(u.Active)
	inv["user.state"] = u.State
	var names []string
	for _, g := range ix.groupsOf(u.ID) {
		names = append(names, g.DisplayName)
	}
	inv["user.groups"] = strings.Join(names, ", ")
}
