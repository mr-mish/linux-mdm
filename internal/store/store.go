// Package store persists tenants, enrollment tokens, devices and the
// audit log. Postgres is the production backend; Memory is used in tests
// and for quick local runs.
package store

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"time"
)

// DefaultTenant is the tenant used by the single-tenant demo.
const DefaultTenant = "default"

var (
	ErrNotFound     = errors.New("not found")
	ErrTokenInvalid = errors.New("enrollment token is invalid, expired or already used")
)

// Device is an enrolled device.
type Device struct {
	ID           string     `json:"id"`
	TenantID     string     `json:"tenant_id"`
	Hostname     string     `json:"hostname"`
	OSID         string     `json:"os_id"`
	OSVersion    string     `json:"os_version"`
	OSPretty     string     `json:"os_pretty_name"`
	Kernel       string     `json:"kernel"`
	Arch         string     `json:"arch"`
	AgentVersion string     `json:"agent_version"`
	MachineID    string     `json:"machine_id"`
	CertSerial   string     `json:"cert_serial"`
	EnrolledAt   time.Time  `json:"enrolled_at"`
	LastSeenAt   *time.Time `json:"last_seen_at,omitempty"`
	RevokedAt    *time.Time `json:"revoked_at,omitempty"`
	RetiredAt    *time.Time `json:"retired_at,omitempty"`
	// Crypto is how the device's last connection was secured.
	Crypto CryptoPosture `json:"crypto"`

	// Serial is the hardware serial number the agent reports (DMI), if any.
	Serial string `json:"serial"`
	// Ownership is company, personal or shared.
	Ownership string `json:"ownership"`
	AssetTag  string `json:"asset_tag"`
	// LostAt is set while the device is in Lost mode: the agent keeps
	// every session locked and shows LostMessage and LostPhone.
	LostAt      *time.Time `json:"lost_at,omitempty"`
	LostMessage string     `json:"lost_message,omitempty"`
	LostPhone   string     `json:"lost_phone,omitempty"`
	// ReviewReason is set when the device needs an admin's attention,
	// such as after its owner was deprovisioned.
	ReviewReason string `json:"review_reason,omitempty"`
	// ReplacedBy is the device record that took over after the same
	// machine enrolled again.
	ReplacedBy string `json:"replaced_by,omitempty"`
	// PrestageID is the pre-stage record this device claimed at enrollment.
	PrestageID string `json:"prestage_id,omitempty"`
}

// CryptoPosture records how a device's last gateway connection was
// secured, for the console and for crypto-profile checks. The server fills
// the TLS fields from the connection; the FIPS fields come from the agent.
type CryptoPosture struct {
	TLSVersion string `json:"tls_version,omitempty"` // e.g. "TLS 1.3"
	TLSGroup   string `json:"tls_group,omitempty"`   // key exchange, e.g. "SecP384r1MLKEM1024"
	TLSCipher  string `json:"tls_cipher,omitempty"`  // e.g. "TLS_AES_128_GCM_SHA256"
	// PostQuantum reports whether the key exchange resists a quantum
	// attacker (an ML-KEM group).
	PostQuantum bool `json:"post_quantum"`
	// CertAlgorithm is the public key algorithm of the device certificate,
	// e.g. "ECDSA" or "ML-DSA-87".
	CertAlgorithm string `json:"cert_algorithm,omitempty"`
	FIPSMode      bool   `json:"fips_mode"`
	FIPSModule    string `json:"fips_module,omitempty"`
	// PQRootKeyID is the ML-DSA-87 root the agent has pinned; empty means
	// it verifies bundles with ed25519 only.
	PQRootKeyID string `json:"pq_root_key_id,omitempty"`
	// ServerCertAlgorithm is the server certificate's key algorithm as the
	// agent saw it; empty for agents before 0.15.0.
	ServerCertAlgorithm string `json:"server_cert_algorithm,omitempty"`
	// SeenAt is when this posture was recorded; nil before the device
	// first connected with a server that records it.
	SeenAt *time.Time `json:"seen_at,omitempty"`
}

// AuditEntry is one row of the audit log.
type AuditEntry struct {
	TenantID string          `json:"tenant_id"`
	At       time.Time       `json:"at"`
	Actor    string          `json:"actor"`
	Action   string          `json:"action"`
	Target   string          `json:"target"`
	Detail   json.RawMessage `json:"detail,omitempty"`
}

// HashToken returns the stored form of an enrollment token.
func HashToken(token string) []byte {
	sum := sha256.Sum256([]byte(token))
	return sum[:]
}

// Store is the persistence interface used by the server.
type Store interface {
	EnsureTenant(ctx context.Context, id, name string) error
	// InstallID returns the installation ID recorded in the store, or ""
	// for a store that has never been claimed by a server.
	InstallID(ctx context.Context) (string, error)
	// SetInstallID records the installation ID if none is recorded yet.
	SetInstallID(ctx context.Context, id string) error
	// Setting returns a server setting, or "" if it was never set.
	Setting(ctx context.Context, key string) (string, error)
	// PutSetting stores a server setting.
	PutSetting(ctx context.Context, key, value string) error

	CreateEnrollmentToken(ctx context.Context, tenantID string, tokenHash []byte, label string, expiresAt time.Time) error
	// EnrollDevice atomically consumes the token and creates the device.
	// It returns ErrTokenInvalid if the token is unknown, expired or used.
	EnrollDevice(ctx context.Context, tokenHash []byte, d *Device) error

	GetDevice(ctx context.Context, id string) (*Device, error)
	ListDevices(ctx context.Context, tenantID string) ([]Device, error)
	UpdateDeviceInfo(ctx context.Context, d *Device) error
	TouchDevice(ctx context.Context, id string, at time.Time) error
	RevokeDevice(ctx context.Context, id string, at time.Time) error

	// PutProfile creates or replaces a profile's declarations and
	// enforcement level. It fills in Version and ServerToken on each
	// declaration. Assignments are left unchanged.
	PutProfile(ctx context.Context, tenantID string, p *Profile) error
	GetProfile(ctx context.Context, tenantID, name string) (*Profile, error)
	ListProfiles(ctx context.Context, tenantID string) ([]Profile, error)
	DeleteProfile(ctx context.Context, tenantID, name string) error
	// SetAssignments replaces a profile's scope.
	SetAssignments(ctx context.Context, tenantID, profile string, scope Scope) error
	// DeviceDeclarations returns every declaration assigned to a device.
	DeviceDeclarations(ctx context.Context, tenantID, deviceID string) ([]AssignedDeclaration, error)

	PutDeclarationStatus(ctx context.Context, deviceID string, st []DeclarationStatus) error
	ListDeclarationStatus(ctx context.Context, deviceID string) ([]DeclarationStatus, error)
	PutStatusItems(ctx context.Context, deviceID string, items []StatusItem) error
	ListStatusItems(ctx context.Context, deviceID string) ([]StatusItem, error)

	CreateCommand(ctx context.Context, c *Command) error
	GetCommand(ctx context.Context, id string) (*Command, error)
	ListCommands(ctx context.Context, deviceID string, openOnly bool) ([]Command, error)
	UpdateCommand(ctx context.Context, id, state, detail string) error
	// SetDeviceCert records a device's new certificate after re-enrollment.
	SetDeviceCert(ctx context.Context, id, serial string) error
	// RetireDevice marks a device retired and revoked.
	RetireDevice(ctx context.Context, id string, at time.Time) error

	// PutGroup creates or replaces a group. A static group's members are
	// replaced; a smart group's members are left for SetGroupMembers.
	PutGroup(ctx context.Context, tenantID string, g *Group) error
	GetGroup(ctx context.Context, tenantID, name string) (*Group, error)
	ListGroups(ctx context.Context, tenantID string) ([]Group, error)
	DeleteGroup(ctx context.Context, tenantID, name string) error
	// SetGroupMembers replaces a group's members (device IDs).
	SetGroupMembers(ctx context.Context, tenantID, name string, members []string) error

	PutAttribute(ctx context.Context, tenantID string, a *Attribute) error
	GetAttribute(ctx context.Context, tenantID, name string) (*Attribute, error)
	ListAttributes(ctx context.Context, tenantID string) ([]Attribute, error)
	DeleteAttribute(ctx context.Context, tenantID, name string) error

	PutScript(ctx context.Context, tenantID string, s *Script) error
	GetScript(ctx context.Context, tenantID, name string) (*Script, error)
	ListScripts(ctx context.Context, tenantID string) ([]Script, error)
	DeleteScript(ctx context.Context, tenantID, name string) error

	// PutPolicy creates or replaces a policy and sets its Version: kept
	// when nothing changed, otherwise higher than any version the policy
	// had before, even across deletion.
	PutPolicy(ctx context.Context, tenantID string, p *Policy) error
	GetPolicy(ctx context.Context, tenantID, name string) (*Policy, error)
	ListPolicies(ctx context.Context, tenantID string) ([]Policy, error)
	DeletePolicy(ctx context.Context, tenantID, name string) error
	// AddPolicyRuns records runs a device reported.
	AddPolicyRuns(ctx context.Context, tenantID, deviceID string, runs []PolicyRun) error
	// ListPolicyRuns returns runs, newest first.
	ListPolicyRuns(ctx context.Context, tenantID string, f RunFilter) ([]PolicyRun, error)
	// FlushPolicy deletes a policy's runs on one device ("" = every
	// device) and records when, so devices start counting again.
	FlushPolicy(ctx context.Context, tenantID, policy, deviceID string, at time.Time) error
	// PolicyFlushes returns the last flush per device ("" = every device).
	PolicyFlushes(ctx context.Context, tenantID, policy string) (map[string]time.Time, error)

	// CreateUser adds a user. It returns ErrConflict if the user name
	// (compared without case) is taken in the tenant.
	CreateUser(ctx context.Context, tenantID string, u *User) error
	// UpdateUser replaces a user's fields, except the password and
	// CreatedAt. It returns ErrNotFound or ErrConflict.
	UpdateUser(ctx context.Context, tenantID string, u *User) error
	GetUser(ctx context.Context, tenantID, id string) (*User, error)
	// GetUserByName finds a user by user name, without case.
	GetUserByName(ctx context.Context, tenantID, userName string) (*User, error)
	ListUsers(ctx context.Context, tenantID string) ([]User, error)
	// DeleteUser removes a user, their group memberships, sessions and
	// device assignments.
	DeleteUser(ctx context.Context, tenantID, id string) error
	SetUserPassword(ctx context.Context, tenantID, id, hash string) error

	// CreateUserGroup adds a group with its members. It returns
	// ErrConflict if the display name is taken.
	CreateUserGroup(ctx context.Context, tenantID string, g *UserGroup) error
	// UpdateUserGroup replaces a group's name, external ID and role, and
	// its members unless Members is nil.
	UpdateUserGroup(ctx context.Context, tenantID string, g *UserGroup) error
	// ChangeUserGroupMembers adds and removes members in one step. User
	// IDs that do not exist are ignored.
	ChangeUserGroupMembers(ctx context.Context, tenantID, id string, add, remove []string) error
	GetUserGroup(ctx context.Context, tenantID, id string) (*UserGroup, error)
	ListUserGroups(ctx context.Context, tenantID string) ([]UserGroup, error)
	DeleteUserGroup(ctx context.Context, tenantID, id string) error

	CreateSession(ctx context.Context, s *Session) error
	// GetSession returns an unexpired session.
	GetSession(ctx context.Context, tokenHash []byte, now time.Time) (*Session, error)
	DeleteSession(ctx context.Context, tokenHash []byte) error
	DeleteUserSessions(ctx context.Context, tenantID, userID string) error

	CreateAPIToken(ctx context.Context, t *APIToken) error
	// LookupAPIToken finds a token by hash and records that it was used.
	LookupAPIToken(ctx context.Context, tokenHash []byte, now time.Time) (*APIToken, error)
	ListAPITokens(ctx context.Context, tenantID string) ([]APIToken, error)
	DeleteAPIToken(ctx context.Context, tenantID, id string) error

	// SetDeviceUser assigns a device to a user; an empty userID clears it.
	SetDeviceUser(ctx context.Context, tenantID, deviceID, userID string) error
	// DeviceUsers maps device IDs to the user each is assigned to.
	DeviceUsers(ctx context.Context, tenantID string) (map[string]string, error)

	AppendAudit(ctx context.Context, e AuditEntry) error
	ListAudit(ctx context.Context, tenantID string, limit int) ([]AuditEntry, error)
	// ListAuditFor returns a timeline's entries, newest first.
	ListAuditFor(ctx context.Context, tenantID string, f AuditFilter) ([]AuditEntry, error)

	// SetDeviceDetails sets a device's ownership and asset tag.
	SetDeviceDetails(ctx context.Context, id, ownership, assetTag string) error
	// SetLostMode turns Lost mode on (at set) or off (at nil).
	SetLostMode(ctx context.Context, id string, at *time.Time, message, phone string) error
	// SetDeviceReview sets or clears ("") why a device needs review.
	SetDeviceReview(ctx context.Context, id, reason string) error
	// SetReplacedBy records that newID took over from device id.
	SetReplacedBy(ctx context.Context, id, newID string) error
	// SetDevicePrestage records the pre-stage record a device claimed.
	SetDevicePrestage(ctx context.Context, id, prestageID string) error
	// DeleteDevice removes a device and everything kept for it except
	// the audit log.
	DeleteDevice(ctx context.Context, id string) error

	// CreatePrestage adds a pre-stage record.
	CreatePrestage(ctx context.Context, p *Prestage) error
	// UpdatePrestage replaces an unclaimed record's fields.
	UpdatePrestage(ctx context.Context, p *Prestage) error
	GetPrestage(ctx context.Context, tenantID, id string) (*Prestage, error)
	ListPrestages(ctx context.Context, tenantID string) ([]Prestage, error)
	DeletePrestage(ctx context.Context, tenantID, id string) error
	// ClaimPrestage marks a record claimed by a device. It returns
	// ErrConflict if another device claimed it first.
	ClaimPrestage(ctx context.Context, tenantID, id, deviceID string, at time.Time) error

	// CreateInvite stores an invite and drops the user's older ones.
	CreateInvite(ctx context.Context, inv *Invite) error
	// UseInvite consumes an unexpired invite.
	UseInvite(ctx context.Context, tokenHash []byte, now time.Time) (*Invite, error)

	Close()
}
