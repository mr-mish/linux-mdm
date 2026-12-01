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

	CreateEnrollmentToken(ctx context.Context, tenantID string, tokenHash []byte, label string, expiresAt time.Time) error
	// EnrollDevice atomically consumes the token and creates the device.
	// It returns ErrTokenInvalid if the token is unknown, expired or used.
	EnrollDevice(ctx context.Context, tokenHash []byte, d *Device) error

	GetDevice(ctx context.Context, id string) (*Device, error)
	ListDevices(ctx context.Context, tenantID string) ([]Device, error)
	UpdateDeviceInfo(ctx context.Context, d *Device) error
	TouchDevice(ctx context.Context, id string, at time.Time) error
	RevokeDevice(ctx context.Context, id string, at time.Time) error

	AppendAudit(ctx context.Context, e AuditEntry) error
	ListAudit(ctx context.Context, tenantID string, limit int) ([]AuditEntry, error)

	Close()
}
