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

	"github.com/mr-mish/linux-mdm/internal/protocol"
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

	// SetSelfServiceProfile offers a profile in Self Service (nil stops
	// offering it). Offered profiles reach only devices that installed them.
	SetSelfServiceProfile(ctx context.Context, tenantID, profile string, s *protocol.SelfService) error
	SelfServiceProfiles(ctx context.Context, tenantID string) (map[string]protocol.SelfService, error)
	// SetSelfServiceInstall records that a device's user installed (or
	// removed) a Self Service profile.
	SetSelfServiceInstall(ctx context.Context, tenantID, deviceID, profile, user string, installed bool) error
	SelfServiceInstalls(ctx context.Context, tenantID, deviceID string) (map[string]SelfServiceInstall, error)

	AppendAudit(ctx context.Context, e AuditEntry) error
	ListAudit(ctx context.Context, tenantID string, limit int) ([]AuditEntry, error)

	Close()
}
