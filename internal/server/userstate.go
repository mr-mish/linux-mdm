package server

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/mr-mish/linux-mdm/internal/store"
)

// User lifecycle: invite, suspend, activate, deprovision; device
// assignment rules; user timelines.

// inviteTTL is how long an invite link works.
const inviteTTL = 7 * 24 * time.Hour

func ownerView(u *store.User) *DeviceOwner {
	return &DeviceOwner{ID: u.ID, UserName: u.UserName, DisplayName: fullName(u), Email: u.Email, Active: u.Active, State: u.State}
}

// assignDevice sets or clears ("") a device's user. A deprovisioned user
// can't be given a device. Assigning a device to someone clears a review
// flag left by offboarding.
func (s *Server) assignDevice(ctx context.Context, d *store.Device, userID string, ix *userIndex) error {
	prev := ""
	if ix != nil {
		prev = ix.devUsers[d.ID]
	}
	detail := map[string]any{"user_id": userID}
	if userID != "" {
		var u *store.User
		if ix != nil {
			u = ix.byID[userID]
		} else if got, err := s.cfg.Store.GetUser(ctx, s.cfg.TenantID, userID); err == nil {
			u = got
		}
		if u == nil {
			return store.ErrNotFound
		}
		if u.State == store.UserDeprovisioned {
			return errDeprovisioned
		}
		detail["user_name"] = u.UserName
	}
	if prev == userID && ix != nil {
		return nil
	}
	if err := s.cfg.Store.SetDeviceUser(ctx, s.cfg.TenantID, d.ID, userID); err != nil {
		return err
	}
	if prev != "" {
		detail["previous_user_id"] = prev
	}
	if ix != nil {
		ix.devUsers[d.ID] = userID
		if userID == "" {
			delete(ix.devUsers, d.ID)
		}
	}
	s.audit(ctx, actor(ctx), "device.user_assigned", d.ID, detail)
	if userID != "" && d.ReviewReason != "" && strings.HasPrefix(d.ReviewReason, "Owner ") {
		_ = s.cfg.Store.SetDeviceReview(ctx, d.ID, "")
		s.audit(ctx, actor(ctx), "device.review_cleared", d.ID, map[string]string{"reason": d.ReviewReason})
	}
	return nil
}

var errDeprovisioned = errors.New("this user is deprovisioned and can't be given devices")

// --- state changes ---

// changeUserState moves a user to a new state and does what follows: a
// user who can no longer sign in loses their sessions; a newly
// deprovisioned user's devices get the offboarding rule.
func (s *Server) changeUserState(ctx context.Context, u *store.User, state, source string) error {
	before := u.State
	if before == state {
		return nil
	}
	u.SetState(state, time.Now().UTC())
	if err := s.cfg.Store.UpdateUser(ctx, s.cfg.TenantID, u); err != nil {
		return err
	}
	s.afterUserState(ctx, u, before, source)
	return nil
}

// afterUserState does what follows a state change that is already saved.
func (s *Server) afterUserState(ctx context.Context, u *store.User, before, source string) {
	if u.State == before {
		return
	}
	if !u.Active {
		_ = s.cfg.Store.DeleteUserSessions(ctx, s.cfg.TenantID, u.ID)
	}
	action := "user." + u.State
	if u.State == store.UserActive && before != store.UserInvited {
		action = "user.reactivated"
	}
	s.audit(ctx, actor(ctx), action, u.ID, map[string]any{"user_name": u.UserName, "from": before, "source": source})
	if u.State == store.UserDeprovisioned {
		s.offboard(ctx, u)
	}
	s.userChanged(ctx)
}

func (s *Server) userForChange(w http.ResponseWriter, r *http.Request) *store.User {
	u, err := s.cfg.Store.GetUser(r.Context(), s.cfg.TenantID, r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusNotFound, "not_found", "user not found")
		return nil
	}
	if p := principalFrom(r.Context()); p != nil && p.UserID == u.ID {
		writeErr(w, http.StatusBadRequest, "self", "you can't change your own state; ask another admin")
		return nil
	}
	return u
}

func (s *Server) handleSuspendUser(w http.ResponseWriter, r *http.Request) {
	u := s.userForChange(w, r)
	if u == nil {
		return
	}
	if u.State == store.UserDeprovisioned {
		writeErr(w, http.StatusConflict, "deprovisioned", "the user is deprovisioned")
		return
	}
	if err := s.changeUserState(r.Context(), u, store.UserSuspended, "console"); err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "could not save the user")
		return
	}
	s.respondUser(w, r, http.StatusOK, u.ID)
}

func (s *Server) handleActivateUser(w http.ResponseWriter, r *http.Request) {
	u := s.userForChange(w, r)
	if u == nil {
		return
	}
	if u.Source == store.SourceSCIM && u.State == store.UserDeprovisioned {
		writeErr(w, http.StatusConflict, "idp", "this user comes from your identity provider; reactivate them there")
		return
	}
	state := store.UserActive
	if u.State == store.UserInvited {
		state = store.UserInvited
	}
	if err := s.changeUserState(r.Context(), u, state, "console"); err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "could not save the user")
		return
	}
	s.respondUser(w, r, http.StatusOK, u.ID)
}

func (s *Server) handleDeprovisionUser(w http.ResponseWriter, r *http.Request) {
	u := s.userForChange(w, r)
	if u == nil {
		return
	}
	if err := s.changeUserState(r.Context(), u, store.UserDeprovisioned, "console"); err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "could not save the user")
		return
	}
	s.respondUser(w, r, http.StatusOK, u.ID)
}

// --- invites ---

// InviteResponse is returned by POST /v1/admin/users/{id}/invite. The link
// is shown only once.
type InviteResponse struct {
	URL       string    `json:"url"`
	Token     string    `json:"token"`
	ExpiresAt time.Time `json:"expires_at"`
}

// handleInviteUser makes a one-time link for the user to set their
// console password. A user without a password becomes invited.
func (s *Server) handleInviteUser(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	u, err := s.cfg.Store.GetUser(ctx, s.cfg.TenantID, r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusNotFound, "not_found", "user not found")
		return
	}
	if u.State == store.UserSuspended || u.State == store.UserDeprovisioned {
		writeErr(w, http.StatusConflict, u.State, "the user is "+u.State+"; activate them first")
		return
	}
	resp, err := s.createInvite(ctx, u)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "could not create the invite")
		return
	}
	writeJSON(w, http.StatusCreated, resp)
}

func (s *Server) createInvite(ctx context.Context, u *store.User) (*InviteResponse, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return nil, err
	}
	tok := "inv_" + base64.RawURLEncoding.EncodeToString(raw)
	exp := time.Now().Add(inviteTTL).UTC()
	if err := s.cfg.Store.CreateInvite(ctx, &store.Invite{TokenHash: store.HashToken(tok), TenantID: s.cfg.TenantID, UserID: u.ID, ExpiresAt: exp}); err != nil {
		return nil, err
	}
	if u.PasswordHash == "" && u.State == store.UserActive {
		u.SetState(store.UserInvited, time.Now())
		if err := s.cfg.Store.UpdateUser(ctx, s.cfg.TenantID, u); err != nil {
			return nil, err
		}
	}
	s.audit(ctx, actor(ctx), "user.invite_created", u.ID, map[string]any{"user_name": u.UserName, "expires_at": exp})
	return &InviteResponse{URL: strings.TrimRight(s.cfg.PublicURL, "/") + "/#/invite/" + tok, Token: tok, ExpiresAt: exp}, nil
}

// AcceptInviteRequest is the body of POST /v1/auth/invite.
type AcceptInviteRequest struct {
	Token    string `json:"token"`
	Password string `json:"password"`
}

// handleAcceptInvite sets the invited user's password and signs them in
// if they have a console role.
func (s *Server) handleAcceptInvite(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var req AcceptInviteRequest
	if !decodeBody(w, r, &req) {
		return
	}
	if err := checkNewPassword(req.Password); err != nil {
		writeErr(w, http.StatusBadRequest, "weak_password", err.Error())
		return
	}
	inv, err := s.cfg.Store.UseInvite(ctx, store.HashToken(strings.TrimSpace(req.Token)), time.Now())
	if err != nil || inv.TenantID != s.cfg.TenantID {
		writeErr(w, http.StatusForbidden, "invite_invalid", "this invite link is invalid, expired or already used")
		return
	}
	u, err := s.cfg.Store.GetUser(ctx, s.cfg.TenantID, inv.UserID)
	if err != nil || u.State == store.UserSuspended || u.State == store.UserDeprovisioned {
		writeErr(w, http.StatusForbidden, "invite_invalid", "this invite link is invalid, expired or already used")
		return
	}
	if err := s.setPassword(ctx, u.ID, req.Password); err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "could not set the password")
		return
	}
	pctx := withPrincipal(ctx, &Principal{Name: u.UserName, UserID: u.ID})
	if u.State == store.UserInvited {
		_ = s.changeUserState(pctx, u, store.UserActive, "invite")
	}
	s.audit(pctx, u.UserName, "user.invite_accepted", u.ID, nil)
	role := s.effectiveRole(ctx, u)
	if role == store.RoleNone {
		writeJSON(w, http.StatusOK, LoginResponse{Principal: Principal{Name: u.UserName, UserID: u.ID}})
		return
	}
	resp, err := s.startSession(ctx, u, role)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "could not sign in")
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

// --- timeline ---

func (s *Server) handleUserTimeline(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	u, err := s.cfg.Store.GetUser(ctx, s.cfg.TenantID, r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusNotFound, "not_found", "user not found")
		return
	}
	ev, err := s.cfg.Store.ListAuditFor(ctx, s.cfg.TenantID, store.AuditFilter{Targets: []string{u.ID}, UserID: u.ID, Limit: 500})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "read failed")
		return
	}
	writeJSON(w, http.StatusOK, TimelineView{Events: ev})
}

// --- logged-in users ---

// itemLastUser is the status item with the last user who logged in.
const itemLastUser = "login.last_user"

// lastUser reads a device's last logged-in user from its status items.
func (s *Server) lastUser(ctx context.Context, deviceID string) string {
	items, err := s.cfg.Store.ListStatusItems(ctx, deviceID)
	if err != nil {
		return ""
	}
	for _, it := range items {
		if it.Key == itemLastUser {
			return itemText(it.Value)
		}
	}
	return ""
}

// matchLogin finds the directory user a local login name belongs to: same
// user name, or an email or user name whose part before @ is the login.
func (ix *userIndex) matchLogin(login string) *store.User {
	if login == "" || login == "root" {
		return nil
	}
	var hit *store.User
	for i := range ix.users {
		u := &ix.users[i]
		if u.State == store.UserDeprovisioned {
			continue
		}
		if strings.EqualFold(u.UserName, login) {
			return u
		}
		for _, n := range []string{u.UserName, u.Email} {
			if local, _, ok := strings.Cut(n, "@"); ok && strings.EqualFold(local, login) {
				if hit != nil && hit.ID != u.ID {
					return nil // ambiguous
				}
				hit = u
			}
		}
	}
	return hit
}

func (s *Server) fillLastUser(ctx context.Context, v *DeviceView, ix *userIndex) {
	v.LastUser = s.lastUser(ctx, v.ID)
	if v.User == nil && v.Managed() {
		if u := ix.matchLogin(v.LastUser); u != nil {
			v.SuggestedUser = ownerView(u)
		}
	}
}

// autoAssign gives an unassigned device to the user who logs in on it,
// when the lifecycle setting asks for that.
func (s *Server) autoAssign(ctx context.Context, deviceID string) {
	if !s.lifecycle(ctx).AutoAssign {
		return
	}
	d, err := s.cfg.Store.GetDevice(ctx, deviceID)
	if err != nil || !d.Managed() {
		return
	}
	ix, err := s.loadUsers(ctx)
	if err != nil || ix.devUsers[d.ID] != "" {
		return
	}
	u := ix.matchLogin(s.lastUser(ctx, d.ID))
	if u == nil {
		return
	}
	actx := withPrincipal(ctx, &Principal{Name: "system:auto-assign"})
	if err := s.assignDevice(actx, d, u.ID, ix); err != nil {
		s.log.Warn("auto-assign", "device", d.ID, "err", err)
	}
}
