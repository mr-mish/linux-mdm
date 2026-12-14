package store

import (
	"errors"
	"time"
)

// ErrConflict is returned when a write would break a uniqueness rule, such
// as two users with the same user name.
var ErrConflict = errors.New("already exists")

// Console roles, lowest to highest. A user with no role is a directory
// user only: they can own devices but cannot sign in to the console.
const (
	RoleNone     = ""
	RoleViewer   = "viewer"
	RoleOperator = "operator"
	RoleAdmin    = "admin"
)

// RoleRank orders roles so the highest of several can be picked. Unknown
// roles rank with RoleNone.
func RoleRank(role string) int {
	switch role {
	case RoleViewer:
		return 1
	case RoleOperator:
		return 2
	case RoleAdmin:
		return 3
	}
	return 0
}

// ValidRole reports whether role is a known role or RoleNone.
func ValidRole(role string) bool { return role == RoleNone || RoleRank(role) > 0 }

// Where a user or user group came from.
const (
	SourceLocal = "local"
	SourceSCIM  = "scim"
)

// User is a person in the tenant's directory. Users come from the console
// (local) or from an identity provider over SCIM. A user with a console
// role, directly or through a group, can sign in to the console.
type User struct {
	ID         string `json:"id"`
	UserName   string `json:"user_name"`
	ExternalID string `json:"external_id,omitempty"`
	GivenName  string `json:"given_name"`
	FamilyName string `json:"family_name"`
	// DisplayName defaults to "given family" when empty.
	DisplayName string `json:"display_name"`
	Email       string `json:"email"`
	Department  string `json:"department"`
	Title       string `json:"title"`
	Active      bool   `json:"active"`
	// State is the lifecycle state: invited, active, suspended or
	// deprovisioned. Active is true for invited and active users.
	State string `json:"state"`
	// DeprovisionedAt is when the user was deprovisioned.
	DeprovisionedAt *time.Time `json:"deprovisioned_at,omitempty"`
	// IdPDeleted is set when the identity provider deleted the user: the
	// record stays for device history but SCIM no longer sees it.
	IdPDeleted bool `json:"idp_deleted,omitempty"`
	// Role is the console role given to the user directly. Groups can
	// give a higher one; see the server's effective role.
	Role   string `json:"role"`
	Source string `json:"source"`
	// PasswordHash is a local console password. SCIM never sets it.
	PasswordHash string    `json:"-"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

// UserGroup is a group of users, such as an Okta group pushed over SCIM.
// Its Role is given to every member.
type UserGroup struct {
	ID          string `json:"id"`
	DisplayName string `json:"display_name"`
	ExternalID  string `json:"external_id,omitempty"`
	Role        string `json:"role"`
	Source      string `json:"source"`
	// Members are user IDs.
	Members   []string  `json:"members"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// Session is a signed-in console session.
type Session struct {
	TokenHash []byte
	TenantID  string
	UserID    string
	CreatedAt time.Time
	ExpiresAt time.Time
}

// API token kinds.
const TokenSCIM = "scim"

// APIToken is a long-lived bearer token for a machine client, such as the
// identity provider's SCIM client.
type APIToken struct {
	ID         string     `json:"id"`
	TenantID   string     `json:"tenant_id"`
	Kind       string     `json:"kind"`
	Label      string     `json:"label"`
	TokenHash  []byte     `json:"-"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
}
