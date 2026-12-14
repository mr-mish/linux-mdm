package store

import (
	"strings"
	"time"
)

// Device lifecycle states. A device's state is worked out from its record
// (see Device.State); pre-staged devices are Prestage records, not devices.
const (
	DevicePrestaged = "prestaged"
	DeviceEnrolled  = "enrolled"
	DeviceInactive  = "inactive"
	DeviceLost      = "lost"
	DeviceRevoked   = "revoked"
	DeviceRetired   = "retired"
	DeviceReplaced  = "replaced"
)

// Device ownership.
const (
	OwnershipCompany  = "company"
	OwnershipPersonal = "personal"
	OwnershipShared   = "shared"
)

// ValidOwnership reports whether o is a known ownership type.
func ValidOwnership(o string) bool {
	return o == OwnershipCompany || o == OwnershipPersonal || o == OwnershipShared
}

// State is the device's lifecycle state. A device that has not checked in
// for inactiveAfter is inactive; zero turns that off.
func (d *Device) State(now time.Time, inactiveAfter time.Duration) string {
	switch {
	case d.ReplacedBy != "":
		return DeviceReplaced
	case d.RetiredAt != nil:
		return DeviceRetired
	case d.RevokedAt != nil:
		return DeviceRevoked
	case d.LostAt != nil:
		return DeviceLost
	}
	if inactiveAfter > 0 {
		seen := d.EnrolledAt
		if d.LastSeenAt != nil {
			seen = *d.LastSeenAt
		}
		if now.Sub(seen) > inactiveAfter {
			return DeviceInactive
		}
	}
	return DeviceEnrolled
}

// Managed reports whether the device is still under management: not
// revoked, retired or replaced.
func (d *Device) Managed() bool {
	return d.RevokedAt == nil && d.RetiredAt == nil && d.ReplacedBy == ""
}

// User lifecycle states. Active is kept in step: it is true for invited
// and active users.
const (
	UserInvited       = "invited"
	UserActive        = "active"
	UserSuspended     = "suspended"
	UserDeprovisioned = "deprovisioned"
)

// SetState moves a user to a lifecycle state and keeps Active in step.
func (u *User) SetState(state string, now time.Time) {
	u.State = state
	u.Active = state == UserActive || state == UserInvited
	if state == UserDeprovisioned {
		if u.DeprovisionedAt == nil {
			u.DeprovisionedAt = &now
		}
	} else {
		u.DeprovisionedAt = nil
		u.IdPDeleted = false
	}
}

// Prestage is a device record made before the device enrolls. The first
// enrollment whose serial, machine ID or hostname matches claims it and
// gets its user, ownership, asset tag and static groups.
type Prestage struct {
	ID        string `json:"id"`
	TenantID  string `json:"tenant_id"`
	Serial    string `json:"serial"`
	MachineID string `json:"machine_id"`
	Hostname  string `json:"hostname"`
	UserID    string `json:"user_id"`
	Ownership string `json:"ownership"`
	AssetTag  string `json:"asset_tag"`
	// Groups are static device groups the device joins on enrollment.
	Groups    []string   `json:"groups"`
	Note      string     `json:"note"`
	CreatedAt time.Time  `json:"created_at"`
	ClaimedBy string     `json:"claimed_by,omitempty"`
	ClaimedAt *time.Time `json:"claimed_at,omitempty"`
}

// Matches reports whether an enrolling device fits this record. Serial
// and machine ID compare exactly (without case); hostname without case.
func (p *Prestage) Matches(serial, machineID, hostname string) bool {
	eq := func(a, b string) bool { return a != "" && b != "" && strings.EqualFold(a, b) }
	return eq(p.Serial, serial) || eq(p.MachineID, machineID) || eq(p.Hostname, hostname)
}

// AuditFilter picks audit entries for a timeline: entries whose target is
// one of Targets, or whose detail names UserID as user_id or
// previous_user_id.
type AuditFilter struct {
	Targets []string
	UserID  string
	Limit   int
}

// Invite is a one-time link for a user to set their console password.
type Invite struct {
	TokenHash []byte
	TenantID  string
	UserID    string
	ExpiresAt time.Time
}

// fillState keeps a user's State in step with Active for writers that
// only set Active: an inactive user is suspended, an active one active.
func fillState(u *User) {
	if u.State == "" {
		u.State = UserActive
	}
	if !u.Active && (u.State == UserActive || u.State == UserInvited) {
		u.State = UserSuspended
	}
	if u.Active && (u.State == UserSuspended || u.State == UserDeprovisioned) {
		u.State = UserActive
		u.DeprovisionedAt, u.IdPDeleted = nil, false
	}
}
