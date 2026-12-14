package e2e

import (
	"bytes"
	"context"
	"crypto/pbkdf2"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/mr-mish/linux-mdm/internal/groups"
	"github.com/mr-mish/linux-mdm/internal/server"
	"github.com/mr-mish/linux-mdm/internal/store"
)

// call makes a request with any bearer token and content type.
func (e *env) call(t *testing.T, token, method, path, ctype string, body any, out any) int {
	t.Helper()
	var r io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		r = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, e.url+path, r)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if ctype != "" {
		req.Header.Set("Content-Type", ctype)
	}
	resp, err := e.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if out != nil && resp.StatusCode != http.StatusNoContent {
		if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
			t.Fatalf("%s %s: decode: %v", method, path, err)
		}
	}
	return resp.StatusCode
}

func (e *env) login(t *testing.T, user, pw string) (string, int) {
	t.Helper()
	var lr server.LoginResponse
	code := e.call(t, "", "POST", "/v1/auth/login", "", server.LoginRequest{UserName: user, Password: pw}, &lr)
	return lr.Token, code
}

func TestConsoleUsersAndRoles(t *testing.T) {
	e := newEnv(t)
	yes := true
	mk := func(name, role, pw string) server.UserView {
		var u server.UserView
		if code := e.admin(t, "POST", "/v1/admin/users", server.UserRequest{UserName: name, Email: name + "@example.com", Role: role, Password: pw, Active: &yes}, &u); code != http.StatusCreated {
			t.Fatalf("create %s: %d", name, code)
		}
		return u
	}
	ann := mk("ann", store.RoleAdmin, "ann-password-1")
	mk("bob", store.RoleViewer, "bob-password-1")
	mk("carl", "", "carl-password-1")
	if code := e.admin(t, "POST", "/v1/admin/users", server.UserRequest{UserName: "ANN"}, nil); code != http.StatusConflict {
		t.Fatalf("duplicate user: %d", code)
	}
	if code := e.admin(t, "POST", "/v1/admin/users", server.UserRequest{UserName: "dan", Password: "short"}, nil); code != http.StatusBadRequest {
		t.Fatalf("short password: %d", code)
	}

	annTok, code := e.login(t, "Ann", "ann-password-1")
	if code != http.StatusOK {
		t.Fatalf("ann login: %d", code)
	}
	var me server.Principal
	e.call(t, annTok, "GET", "/v1/admin/me", "", nil, &me)
	if me.Name != "ann" || me.Role != store.RoleAdmin || me.Owner {
		t.Fatalf("me: %+v", me)
	}
	if _, code := e.login(t, "ann", "wrong-password"); code != http.StatusUnauthorized {
		t.Fatalf("wrong password: %d", code)
	}
	if _, code := e.login(t, "nobody", "whatever-password"); code != http.StatusUnauthorized {
		t.Fatalf("unknown user: %d", code)
	}
	if _, code := e.login(t, "carl", "carl-password-1"); code != http.StatusForbidden {
		t.Fatalf("user without a role: %d", code)
	}

	// A viewer reads but cannot change anything.
	bobTok, _ := e.login(t, "bob", "bob-password-1")
	if code := e.call(t, bobTok, "GET", "/v1/admin/devices", "", nil, nil); code != http.StatusOK {
		t.Fatalf("viewer list devices: %d", code)
	}
	if code := e.call(t, bobTok, "POST", "/v1/admin/enrollment-tokens", "", server.CreateTokenRequest{}, nil); code != http.StatusForbidden {
		t.Fatalf("viewer create token: %d", code)
	}
	if code := e.call(t, bobTok, "POST", "/v1/admin/groups/preview", "", server.PreviewRequest{}, nil); code != http.StatusOK {
		t.Fatalf("viewer preview: %d", code)
	}
	if code := e.call(t, bobTok, "POST", "/v1/admin/users", "", server.UserRequest{UserName: "x"}, nil); code != http.StatusForbidden {
		t.Fatalf("viewer create user: %d", code)
	}
	if code := e.call(t, "garbage", "GET", "/v1/admin/devices", "", nil, nil); code != http.StatusUnauthorized {
		t.Fatalf("bad token: %d", code)
	}

	// The audit log names the user who acted.
	if code := e.call(t, annTok, "POST", "/v1/admin/enrollment-tokens", "", server.CreateTokenRequest{Label: "by-ann"}, nil); code != http.StatusCreated {
		t.Fatalf("admin create token: %d", code)
	}
	var audit []store.AuditEntry
	e.admin(t, "GET", "/v1/admin/audit", nil, &audit)
	found := false
	for _, a := range audit {
		if a.Action == "enrollment_token.created" && a.Actor == "ann" {
			found = true
		}
	}
	if !found {
		t.Fatalf("no audit entry by ann: %+v", audit)
	}

	// An admin can't lock themselves out; deactivating someone ends their sessions.
	if code := e.call(t, annTok, "PUT", "/v1/admin/users/"+ann.ID, "", server.UserRequest{UserName: "ann", Role: store.RoleViewer, Active: &yes}, nil); code != http.StatusBadRequest {
		t.Fatalf("self demote: %d", code)
	}
	var users []server.UserView
	e.admin(t, "GET", "/v1/admin/users", nil, &users)
	var bobID string
	for _, u := range users {
		if u.UserName == "bob" {
			bobID = u.ID
		}
	}
	no := false
	if code := e.call(t, annTok, "PUT", "/v1/admin/users/"+bobID, "", server.UserRequest{UserName: "bob", Role: store.RoleViewer, Active: &no}, nil); code != http.StatusOK {
		t.Fatalf("deactivate bob: %d", code)
	}
	if code := e.call(t, bobTok, "GET", "/v1/admin/devices", "", nil, nil); code != http.StatusUnauthorized {
		t.Fatalf("deactivated session: %d", code)
	}

	// Sign out ends the session.
	e.call(t, annTok, "POST", "/v1/auth/logout", "", nil, nil)
	if code := e.call(t, annTok, "GET", "/v1/admin/me", "", nil, nil); code != http.StatusUnauthorized {
		t.Fatalf("after logout: %d", code)
	}

	// Failed sign-ins are throttled.
	for i := 0; i < 5; i++ {
		e.login(t, "ann", "nope-nope-nope")
	}
	if _, code := e.login(t, "ann", "ann-password-1"); code != http.StatusTooManyRequests {
		t.Fatalf("throttle: %d", code)
	}
}

const scimJSON = "application/scim+json"

func TestSCIMProvisioning(t *testing.T) {
	e := newEnv(t)
	var tok server.CreateSCIMTokenResponse
	if code := e.admin(t, "POST", "/v1/admin/scim/tokens", server.CreateSCIMTokenRequest{Label: "Okta"}, &tok); code != http.StatusCreated {
		t.Fatalf("create scim token: %d", code)
	}
	if !strings.HasSuffix(tok.BaseURL, "/scim/v2") || !strings.HasPrefix(tok.Token, "scim_") {
		t.Fatalf("token: %+v", tok)
	}
	scim := func(method, path string, body, out any) int {
		t.Helper()
		return e.call(t, tok.Token, method, "/scim/v2"+path, scimJSON, body, out)
	}
	// The admin token is not a SCIM token, and vice versa.
	if code := e.call(t, adminToken, "GET", "/scim/v2/Users", "", nil, nil); code != http.StatusUnauthorized {
		t.Fatalf("admin token on scim: %d", code)
	}
	if code := e.call(t, tok.Token, "GET", "/v1/admin/devices", "", nil, nil); code != http.StatusUnauthorized {
		t.Fatalf("scim token on admin api: %d", code)
	}
	if code := scim("GET", "/ServiceProviderConfig", nil, nil); code != http.StatusOK {
		t.Fatalf("service provider config: %d", code)
	}

	// Okta looks the user up, then creates it.
	var list struct {
		TotalResults int               `json:"totalResults"`
		Resources    []json.RawMessage `json:"Resources"`
	}
	if code := scim("GET", `/Users?filter=userName%20eq%20%22jane%40example.com%22&startIndex=1&count=100`, nil, &list); code != http.StatusOK || list.TotalResults != 0 {
		t.Fatalf("lookup: %d %+v", code, list)
	}
	okta := map[string]any{
		"schemas":  []string{"urn:ietf:params:scim:schemas:core:2.0:User"},
		"userName": "jane@example.com",
		"name":     map[string]string{"givenName": "Jane", "familyName": "Doe"},
		"emails":   []map[string]any{{"primary": true, "value": "jane@example.com", "type": "work"}},
		"title":    "Engineer",
		"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User": map[string]string{"department": "Engineering"},
		"displayName": "Jane Doe",
		"locale":      "en-US",
		"externalId":  "00u1abcd",
		"groups":      []any{},
		"password":    "ignored-Password1",
		"active":      true,
	}
	var jane struct {
		ID       string `json:"id"`
		UserName string `json:"userName"`
		Active   bool   `json:"active"`
		Name     struct {
			GivenName string `json:"givenName"`
		} `json:"name"`
		Groups []struct {
			Display string `json:"display"`
		} `json:"groups"`
	}
	if code := scim("POST", "/Users", okta, &jane); code != http.StatusCreated || jane.ID == "" || !jane.Active || jane.Name.GivenName != "Jane" {
		t.Fatalf("create: %d %+v", code, jane)
	}
	if code := scim("POST", "/Users", okta, nil); code != http.StatusConflict {
		t.Fatalf("duplicate create: %d", code)
	}
	if code := scim("GET", `/Users?filter=userName+eq+"JANE@example.com"`, nil, &list); code != http.StatusOK || list.TotalResults != 1 {
		t.Fatalf("lookup after create: %d %+v", code, list)
	}
	if code := scim("GET", `/Users?filter=title+co+"x"`, nil, nil); code != http.StatusBadRequest {
		t.Fatalf("unsupported filter: %d", code)
	}

	// Okta pushes a group with Jane in it.
	var grp struct {
		ID string `json:"id"`
	}
	if code := scim("POST", "/Groups", map[string]any{
		"schemas": []string{"urn:ietf:params:scim:schemas:core:2.0:Group"}, "displayName": "MDM Operators",
		"members": []map[string]string{{"value": jane.ID, "display": "jane@example.com"}},
	}, &grp); code != http.StatusCreated {
		t.Fatalf("create group: %d", code)
	}
	scim("GET", "/Users/"+jane.ID, nil, &jane)
	if len(jane.Groups) != 1 || jane.Groups[0].Display != "MDM Operators" {
		t.Fatalf("user groups: %+v", jane.Groups)
	}

	// SCIM users can't sign in until an admin gives them a password; the
	// group gives them a role.
	var ug server.UserGroupView
	if code := e.admin(t, "PUT", "/v1/admin/user-groups/"+grp.ID, server.UserGroupRequest{Role: store.RoleOperator, DisplayName: "renamed in console"}, &ug); code != http.StatusOK {
		t.Fatalf("map group role: %d", code)
	}
	if ug.DisplayName != "MDM Operators" || ug.Role != store.RoleOperator || len(ug.Members) != 1 {
		t.Fatalf("scim group edited from the console: %+v", ug)
	}
	if code := e.admin(t, "PUT", "/v1/admin/users/"+jane.ID+"/password", server.SetPasswordRequest{Password: "jane-password-1"}, nil); code != http.StatusNoContent {
		t.Fatalf("set password: %d", code)
	}
	janeTok, code := e.login(t, "jane@example.com", "jane-password-1")
	if code != http.StatusOK {
		t.Fatalf("jane login: %d", code)
	}
	var me server.Principal
	e.call(t, janeTok, "GET", "/v1/admin/me", "", nil, &me)
	if me.Role != store.RoleOperator {
		t.Fatalf("jane role from group: %+v", me)
	}

	// Okta updates the profile with PATCH (no path) and PUT.
	patch := func(path string, ops ...map[string]any) int {
		return scim("PATCH", path, map[string]any{"schemas": []string{"urn:ietf:params:scim:api:messages:2.0:PatchOp"}, "Operations": ops}, nil)
	}
	if code := patch("/Users/"+jane.ID, map[string]any{"op": "replace", "value": map[string]any{"title": "Lead", "name.familyName": "Smith"}}); code != http.StatusOK {
		t.Fatalf("patch profile: %d", code)
	}
	okta["urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"] = map[string]string{"department": "Platform"}
	if code := scim("PUT", "/Users/"+jane.ID, okta, nil); code != http.StatusOK {
		t.Fatalf("put: %d", code)
	}
	var view server.UserView
	e.admin(t, "GET", "/v1/admin/users/"+jane.ID, nil, &view)
	if view.Department != "Platform" || view.Source != store.SourceSCIM || view.EffectiveRole != store.RoleOperator || !view.HasPassword {
		t.Fatalf("after put: %+v", view)
	}

	// The device owner's fields feed smart groups.
	ctx := context.Background()
	h := store.HashToken(tenantOf(t, e) + "-users-dev")
	if err := e.st.CreateEnrollmentToken(ctx, tenantOf(t, e), h, "", time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	d := &store.Device{ID: "dev-owned-" + jane.ID[:8], Hostname: "jane-laptop", CertSerial: "1"}
	if err := e.st.EnrollDevice(ctx, h, d); err != nil {
		t.Fatal(err)
	}
	if code := e.admin(t, "PUT", "/v1/admin/devices/"+d.ID+"/user", server.DeviceUserRequest{UserID: jane.ID}, nil); code != http.StatusNoContent {
		t.Fatalf("assign: %d", code)
	}
	var matched struct {
		Members []string `json:"members"`
	}
	e.admin(t, "POST", "/v1/admin/groups/preview", server.PreviewRequest{Criteria: []groups.Criterion{
		{Field: "user.department", Operator: groups.Is, Value: "Platform"},
		{AndOr: "and", Field: "user.groups", Operator: groups.Like, Value: "MDM Operators"},
	}}, &matched)
	if len(matched.Members) != 1 || matched.Members[0] != d.ID {
		t.Fatalf("preview by owner: %v", matched)
	}
	var dv server.DeviceView
	e.admin(t, "GET", "/v1/admin/devices/"+d.ID, nil, &dv)
	if dv.User == nil || dv.User.UserName != "jane@example.com" {
		t.Fatalf("device owner: %+v", dv.User)
	}

	// Okta removes Jane from the group: she loses the role.
	if code := patch("/Groups/"+grp.ID, map[string]any{"op": "remove", "path": `members[value eq "` + jane.ID + `"]`}); code != http.StatusNoContent {
		t.Fatalf("remove member: %d", code)
	}
	if code := e.call(t, janeTok, "GET", "/v1/admin/me", "", nil, nil); code != http.StatusUnauthorized {
		t.Fatalf("after removal from group: %d", code)
	}
	if code := patch("/Groups/"+grp.ID, map[string]any{"op": "add", "path": "members", "value": []map[string]string{{"value": jane.ID}}}); code != http.StatusNoContent {
		t.Fatalf("add member: %d", code)
	}
	if code := e.call(t, janeTok, "GET", "/v1/admin/me", "", nil, nil); code != http.StatusOK {
		t.Fatalf("after re-adding to group: %d", code)
	}

	// Okta deactivates Jane: her session ends and she can't sign in.
	if code := patch("/Users/"+jane.ID, map[string]any{"op": "replace", "value": map[string]any{"active": false}}); code != http.StatusOK {
		t.Fatalf("deactivate: %d", code)
	}
	if code := e.call(t, janeTok, "GET", "/v1/admin/me", "", nil, nil); code != http.StatusUnauthorized {
		t.Fatalf("deactivated session: %d", code)
	}
	if _, code := e.login(t, "jane@example.com", "jane-password-1"); code != http.StatusForbidden {
		t.Fatalf("deactivated login: %d", code)
	}
	// Deactivation in Okta deprovisions: her device is flagged for review
	// and only Okta can bring her back.
	e.admin(t, "GET", "/v1/admin/users/"+jane.ID, nil, &view)
	if view.State != store.UserDeprovisioned || view.DeprovisionedAt == nil {
		t.Fatalf("deactivated user: %+v", view)
	}
	e.admin(t, "GET", "/v1/admin/devices/"+d.ID, nil, &dv)
	if dv.ReviewReason == "" || dv.User == nil || dv.User.State != store.UserDeprovisioned {
		t.Fatalf("device after deactivation: %+v", dv)
	}
	if code := e.admin(t, "POST", "/v1/admin/users/"+jane.ID+"/activate", nil, nil); code != http.StatusConflict {
		t.Fatalf("console reactivation of scim user: %d", code)
	}

	// Renaming and deleting a group.
	if code := patch("/Groups/"+grp.ID, map[string]any{"op": "replace", "value": map[string]any{"id": grp.ID, "displayName": "MDM Ops"}}); code != http.StatusNoContent {
		t.Fatalf("rename group: %d", code)
	}
	var gl struct {
		TotalResults int `json:"totalResults"`
		Resources    []struct {
			DisplayName string           `json:"displayName"`
			Members     []map[string]any `json:"members"`
		} `json:"Resources"`
	}
	scim("GET", `/Groups?filter=displayName+eq+"MDM+Ops"&excludedAttributes=members`, nil, &gl)
	if gl.TotalResults != 1 || gl.Resources[0].Members != nil {
		t.Fatalf("group lookup: %+v", gl)
	}
	if code := scim("DELETE", "/Groups/"+grp.ID, nil, nil); code != http.StatusNoContent {
		t.Fatalf("delete group: %d", code)
	}
	if code := scim("DELETE", "/Users/"+jane.ID, nil, nil); code != http.StatusNoContent {
		t.Fatalf("delete user: %d", code)
	}
	if code := scim("GET", "/Users/"+jane.ID, nil, nil); code != http.StatusNotFound {
		t.Fatalf("deleted user: %d", code)
	}
	if code := scim("GET", `/Users?filter=userName+eq+"jane@example.com"`, nil, &list); code != http.StatusOK || list.TotalResults != 0 {
		t.Fatalf("deleted user in list: %d %+v", code, list)
	}
	// The console keeps her record, so the device still names her.
	e.admin(t, "GET", "/v1/admin/users/"+jane.ID, nil, &view)
	if !view.IdPDeleted || view.State != store.UserDeprovisioned || len(view.Devices) != 1 || len(view.Groups) != 0 {
		t.Fatalf("deleted user in console: %+v", view)
	}
	// Okta pushes her again: the same record comes back, active.
	var back struct {
		ID     string `json:"id"`
		Active bool   `json:"active"`
	}
	if code := scim("POST", "/Users", okta, &back); code != http.StatusCreated || back.ID != jane.ID || !back.Active {
		t.Fatalf("restore: %d %+v", code, back)
	}
	view = server.UserView{}
	e.admin(t, "GET", "/v1/admin/users/"+jane.ID, nil, &view)
	if view.IdPDeleted || view.DeprovisionedAt != nil || view.State != store.UserActive {
		t.Fatalf("restored user: %+v", view)
	}

	// A deleted token stops working.
	e.admin(t, "DELETE", "/v1/admin/scim/tokens/"+tok.ID, nil, nil)
	if code := scim("GET", "/Users", nil, nil); code != http.StatusUnauthorized {
		t.Fatalf("deleted token: %d", code)
	}
}

// tenantOf returns the env's tenant.
func tenantOf(t *testing.T, e *env) string {
	t.Helper()
	return e.shared.tenant
}

// A password hashed by a server before 0.15.0 (PBKDF2-HMAC-SHA-256) still
// signs in, and is re-hashed with PBKDF2-HMAC-SHA-512 when it does.
func TestLegacyPasswordRehashed(t *testing.T) {
	e := newEnv(t)
	yes := true
	var u server.UserView
	if code := e.admin(t, "POST", "/v1/admin/users", server.UserRequest{UserName: "cat", Email: "cat@example.com", Role: store.RoleAdmin, Password: "cat-password-1", Active: &yes}, &u); code != http.StatusCreated {
		t.Fatalf("create: %d", code)
	}
	ctx := context.Background()
	if got, _ := e.st.GetUser(ctx, e.shared.tenant, u.ID); !strings.HasPrefix(got.PasswordHash, "pbkdf2-sha512$210000$") {
		t.Fatalf("new hash %q", got.PasswordHash)
	}
	salt := []byte("0123456789abcdef")
	key, _ := pbkdf2.Key(sha256.New, "cat-password-1", salt, 1000, 32)
	enc := base64.RawStdEncoding
	legacy := "pbkdf2-sha256$1000$" + enc.EncodeToString(salt) + "$" + enc.EncodeToString(key)
	if err := e.st.SetUserPassword(ctx, e.shared.tenant, u.ID, legacy); err != nil {
		t.Fatal(err)
	}
	if _, code := e.login(t, "cat", "wrong-password-1"); code != http.StatusUnauthorized {
		t.Fatalf("wrong password: %d", code)
	}
	if got, _ := e.st.GetUser(ctx, e.shared.tenant, u.ID); got.PasswordHash != legacy {
		t.Fatal("a failed sign-in changed the hash")
	}
	if _, code := e.login(t, "cat", "cat-password-1"); code != http.StatusOK {
		t.Fatalf("legacy sign-in: %d", code)
	}
	if got, _ := e.st.GetUser(ctx, e.shared.tenant, u.ID); !strings.HasPrefix(got.PasswordHash, "pbkdf2-sha512$") {
		t.Fatalf("not re-hashed: %q", got.PasswordHash)
	}
	if _, code := e.login(t, "cat", "cat-password-1"); code != http.StatusOK {
		t.Fatalf("sign-in after re-hash: %d", code)
	}
}
