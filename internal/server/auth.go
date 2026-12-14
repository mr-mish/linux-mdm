package server

import (
	"context"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mr-mish/linux-mdm/internal/store"
)

// Console sign-in. A request to the admin API carries a bearer token that
// is either the server's admin token (the owner login, which always has
// the admin role) or a session token from POST /v1/auth/login. Each admin
// route needs a role: viewer for reads, operator for changes to devices
// and configuration, admin for users, SCIM and server settings.

// sessionTTL is how long a console session lasts.
const sessionTTL = 12 * time.Hour

// Principal is who made an admin API request.
type Principal struct {
	// Name is the user name, or "admin" for the owner token.
	Name   string `json:"name"`
	UserID string `json:"user_id,omitempty"`
	Role   string `json:"role"`
	// Owner is set for the server's admin token.
	Owner bool `json:"owner"`
}

type principalKey struct{}

func withPrincipal(ctx context.Context, p *Principal) context.Context {
	return context.WithValue(ctx, principalKey{}, p)
}

func principalFrom(ctx context.Context) *Principal {
	p, _ := ctx.Value(principalKey{}).(*Principal)
	return p
}

// actor names who is acting, for the audit log.
func actor(ctx context.Context) string {
	if p := principalFrom(ctx); p != nil {
		return p.Name
	}
	return "admin"
}

func bearer(r *http.Request) (string, bool) {
	tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	return strings.TrimSpace(tok), ok && tok != ""
}

// authenticate resolves the request's bearer token to a principal.
func (s *Server) authenticate(r *http.Request) (*Principal, error) {
	tok, ok := bearer(r)
	if !ok {
		return nil, errors.New("no bearer token")
	}
	if constantTimeEqual(tok, s.cfg.AdminToken) {
		return &Principal{Name: "admin", Role: store.RoleAdmin, Owner: true}, nil
	}
	ctx := r.Context()
	sess, err := s.cfg.Store.GetSession(ctx, store.HashToken(tok), time.Now())
	if err != nil || sess.TenantID != s.cfg.TenantID {
		return nil, errors.New("unknown or expired session")
	}
	u, err := s.cfg.Store.GetUser(ctx, s.cfg.TenantID, sess.UserID)
	if err != nil {
		return nil, errors.New("user no longer exists")
	}
	role := s.effectiveRole(ctx, u)
	if role == store.RoleNone {
		return nil, errors.New("user is inactive or has no console role")
	}
	return &Principal{Name: u.UserName, UserID: u.ID, Role: role}, nil
}

// effectiveRole is the highest of a user's own role and the roles of the
// groups they belong to. Inactive users have none.
func (s *Server) effectiveRole(ctx context.Context, u *store.User) string {
	if !u.Active {
		return store.RoleNone
	}
	role := u.Role
	groups, _ := s.cfg.Store.ListUserGroups(ctx, s.cfg.TenantID)
	for _, g := range groups {
		if store.RoleRank(g.Role) > store.RoleRank(role) && containsString(g.Members, u.ID) {
			role = g.Role
		}
	}
	return role
}

func containsString(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// admin guards an admin API route with the role its method needs: viewer
// to read, operator to change.
func (s *Server) admin(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		need := store.RoleOperator
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			need = store.RoleViewer
		}
		s.require(need, h)(w, r)
	}
}

// require guards a route with a minimum role.
func (s *Server) require(role string, h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, err := s.authenticate(r)
		if err != nil {
			writeErr(w, http.StatusUnauthorized, "unauthorized", "sign in or use the admin token")
			return
		}
		if store.RoleRank(p.Role) < store.RoleRank(role) {
			writeErr(w, http.StatusForbidden, "forbidden", fmt.Sprintf("this needs the %s role; you have %s", role, p.Role))
			return
		}
		h(w, r.WithContext(withPrincipal(r.Context(), p)))
	}
}

// --- passwords ---

const (
	// PBKDF2-HMAC-SHA-512 (SHA-512 meets CNSA 2.0's SHA-384-or-better)
	// at OWASP's recommended iteration count for it.
	pbkdf2Scheme  = "pbkdf2-sha512"
	pbkdf2Iter    = 210_000
	minPasswordLn = 10
)

// hashPassword returns "pbkdf2-sha512$<iter>$<salt>$<key>".
func hashPassword(pw string) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key, err := pbkdf2.Key(sha512.New, pw, salt, pbkdf2Iter, 64)
	if err != nil {
		return "", err
	}
	enc := base64.RawStdEncoding
	return fmt.Sprintf("%s$%d$%s$%s", pbkdf2Scheme, pbkdf2Iter, enc.EncodeToString(salt), enc.EncodeToString(key)), nil
}

// checkPassword checks pw against the stored hash. It also accepts the
// "pbkdf2-sha256" hashes of servers before 0.15.0; stale reports that the
// hash should be replaced with a current one.
func checkPassword(stored, pw string) (ok, stale bool) {
	parts := strings.Split(stored, "$")
	if len(parts) != 4 {
		return false, false
	}
	var h func() hash.Hash
	switch parts[0] {
	case pbkdf2Scheme:
		h = sha512.New
	case "pbkdf2-sha256":
		h, stale = sha256.New, true
	default:
		return false, false
	}
	iter, err := strconv.Atoi(parts[1])
	if err != nil || iter < 1 {
		return false, false
	}
	stale = stale || iter < pbkdf2Iter
	enc := base64.RawStdEncoding
	salt, err1 := enc.DecodeString(parts[2])
	want, err2 := enc.DecodeString(parts[3])
	if err1 != nil || err2 != nil {
		return false, false
	}
	got, err := pbkdf2.Key(h, pw, salt, iter, len(want))
	if err != nil || subtle.ConstantTimeCompare(got, want) != 1 {
		return false, false
	}
	return true, stale
}

func checkNewPassword(pw string) error {
	if len(pw) < minPasswordLn {
		return fmt.Errorf("the password must be at least %d characters", minPasswordLn)
	}
	if len(pw) > 256 {
		return errors.New("the password must be at most 256 characters")
	}
	return nil
}

// dummyHash is checked when the user does not exist, so a sign-in takes
// as long whether or not the user name is known.
var dummyHash, _ = hashPassword("not a real password")

// --- sign-in throttling ---

// loginLimiter allows a few failed sign-ins per user name, then makes the
// user name wait. It is per server process.
type loginLimiter struct {
	mu   sync.Mutex
	fail map[string][]time.Time
}

const (
	loginMaxFails = 5
	loginWindow   = 15 * time.Minute
)

func (l *loginLimiter) recent(key string, now time.Time) []time.Time {
	var keep []time.Time
	for _, t := range l.fail[key] {
		if now.Sub(t) < loginWindow {
			keep = append(keep, t)
		}
	}
	return keep
}

func (l *loginLimiter) blocked(key string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.recent(key, now)) >= loginMaxFails
}

func (l *loginLimiter) failed(key string, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.fail == nil {
		l.fail = map[string][]time.Time{}
	}
	if len(l.fail) > 10000 {
		l.fail = map[string][]time.Time{}
	}
	l.fail[key] = append(l.recent(key, now), now)
}

func (l *loginLimiter) reset(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.fail, key)
}

// --- handlers ---

// LoginRequest is the body of POST /v1/auth/login.
type LoginRequest struct {
	UserName string `json:"user_name"`
	Password string `json:"password"`
}

// LoginResponse is returned by POST /v1/auth/login.
type LoginResponse struct {
	Token     string    `json:"token"`
	ExpiresAt time.Time `json:"expires_at"`
	Principal Principal `json:"principal"`
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req LoginRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	ctx := r.Context()
	now := time.Now()
	key := strings.ToLower(strings.TrimSpace(req.UserName))
	if key == "" || req.Password == "" {
		writeErr(w, http.StatusBadRequest, "bad_request", "user_name and password are required")
		return
	}
	if s.logins.blocked(key, now) {
		writeErr(w, http.StatusTooManyRequests, "throttled", "too many failed sign-ins; try again in 15 minutes")
		return
	}
	u, err := s.cfg.Store.GetUserByName(ctx, s.cfg.TenantID, key)
	hash := dummyHash
	if err == nil && u.PasswordHash != "" {
		hash = u.PasswordHash
	}
	ok, stale := checkPassword(hash, req.Password)
	if !ok || err != nil || u.PasswordHash == "" {
		s.logins.failed(key, now)
		s.audit(ctx, "anonymous", "user.sign_in_failed", key, nil)
		writeErr(w, http.StatusUnauthorized, "unauthorized", "wrong user name or password")
		return
	}
	role := s.effectiveRole(ctx, u)
	if role == store.RoleNone {
		writeErr(w, http.StatusForbidden, "forbidden", "this user is inactive or has no console role")
		return
	}
	s.logins.reset(key)
	if stale {
		// Move the hash to PBKDF2-HMAC-SHA-512 now that we have the password.
		if err := s.setPassword(ctx, u.ID, req.Password); err != nil {
			s.log.Error("rehash password", "user", u.ID, "err", err)
		}
	}
	resp, err := s.startSession(ctx, u, role)
	if err != nil {
		s.log.Error("create session failed", "err", err)
		writeErr(w, http.StatusInternalServerError, "internal", "could not sign in")
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

// startSession signs a user in with the given console role.
func (s *Server) startSession(ctx context.Context, u *store.User, role string) (*LoginResponse, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return nil, err
	}
	tok := base64.RawURLEncoding.EncodeToString(raw)
	sess := &store.Session{TokenHash: store.HashToken(tok), TenantID: s.cfg.TenantID, UserID: u.ID, ExpiresAt: time.Now().Add(sessionTTL).UTC()}
	if err := s.cfg.Store.CreateSession(ctx, sess); err != nil {
		return nil, err
	}
	p := Principal{Name: u.UserName, UserID: u.ID, Role: role}
	s.audit(withPrincipal(ctx, &p), u.UserName, "user.signed_in", u.ID, nil)
	return &LoginResponse{Token: tok, ExpiresAt: sess.ExpiresAt, Principal: p}, nil
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if tok, ok := bearer(r); ok && !constantTimeEqual(tok, s.cfg.AdminToken) {
		_ = s.cfg.Store.DeleteSession(r.Context(), store.HashToken(tok))
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, principalFrom(r.Context()))
}

// ChangePasswordRequest is the body of PUT /v1/admin/me/password.
type ChangePasswordRequest struct {
	Current string `json:"current"`
	New     string `json:"new"`
}

func (s *Server) handleChangeOwnPassword(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r.Context())
	if p.Owner {
		writeErr(w, http.StatusBadRequest, "owner", "the admin token is set with MDM_ADMIN_TOKEN, not here")
		return
	}
	var req ChangePasswordRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	u, err := s.cfg.Store.GetUser(r.Context(), s.cfg.TenantID, p.UserID)
	if err != nil {
		writeErr(w, http.StatusNotFound, "not_found", "user not found")
		return
	}
	if ok, _ := checkPassword(u.PasswordHash, req.Current); !ok {
		writeErr(w, http.StatusForbidden, "wrong_password", "the current password is wrong")
		return
	}
	if err := checkNewPassword(req.New); err != nil {
		writeErr(w, http.StatusBadRequest, "weak_password", err.Error())
		return
	}
	if err := s.setPassword(r.Context(), u.ID, req.New); err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "could not set the password")
		return
	}
	s.audit(r.Context(), actor(r.Context()), "user.password_changed", u.ID, nil)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) setPassword(ctx context.Context, userID, pw string) error {
	h, err := hashPassword(pw)
	if err != nil {
		return err
	}
	return s.cfg.Store.SetUserPassword(ctx, s.cfg.TenantID, userID, h)
}
