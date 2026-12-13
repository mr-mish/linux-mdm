package store

import (
	"context"
	"fmt"
	"sort"
	"sync"
	"time"
)

type memToken struct {
	tenantID  string
	expiresAt time.Time
	used      bool
}

// Memory is an in-memory Store.
type Memory struct {
	mu       sync.Mutex
	tenants  map[string]string
	tokens   map[string]*memToken
	devices  map[string]*Device
	audit    []AuditEntry
	now      func() time.Time
	x        *memState
	commands map[string]*Command
	pol      *memPolicies
	install  string
	settings map[string]string
	u        *memUsers
	lc       *memLifecycle
}

// NewMemory returns an empty in-memory store.
func NewMemory() *Memory {
	return &Memory{
		tenants: map[string]string{},
		tokens:  map[string]*memToken{},
		devices: map[string]*Device{},
		now:     time.Now,
	}
}

func (m *Memory) InstallID(context.Context) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.install, nil
}

func (m *Memory) SetInstallID(_ context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.install == "" {
		m.install = id
	}
	return nil
}

func (m *Memory) Setting(_ context.Context, key string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.settings[key], nil
}

func (m *Memory) PutSetting(_ context.Context, key, value string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.settings == nil {
		m.settings = map[string]string{}
	}
	m.settings[key] = value
	return nil
}

func (m *Memory) EnsureTenant(_ context.Context, id, name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.tenants[id]; !ok {
		m.tenants[id] = name
	}
	return nil
}

func (m *Memory) CreateEnrollmentToken(_ context.Context, tenantID string, tokenHash []byte, _ string, expiresAt time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.tenants[tenantID]; !ok {
		return fmt.Errorf("tenant %q: %w", tenantID, ErrNotFound)
	}
	m.tokens[string(tokenHash)] = &memToken{tenantID: tenantID, expiresAt: expiresAt}
	return nil
}

func (m *Memory) EnrollDevice(_ context.Context, tokenHash []byte, d *Device) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	t, ok := m.tokens[string(tokenHash)]
	if !ok || t.used || m.now().After(t.expiresAt) {
		return ErrTokenInvalid
	}
	t.used = true
	cp := *d
	cp.TenantID = t.tenantID
	if cp.Ownership == "" {
		cp.Ownership = OwnershipCompany
	}
	if cp.EnrolledAt.IsZero() {
		cp.EnrolledAt = m.now()
	}
	m.devices[cp.ID] = &cp
	*d = cp
	return nil
}

func (m *Memory) GetDevice(_ context.Context, id string) (*Device, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.devices[id]
	if !ok {
		return nil, ErrNotFound
	}
	cp := *d
	return &cp, nil
}

func (m *Memory) ListDevices(_ context.Context, tenantID string) ([]Device, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []Device
	for _, d := range m.devices {
		if d.TenantID == tenantID {
			out = append(out, *d)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].EnrolledAt.Before(out[j].EnrolledAt) })
	return out, nil
}

func (m *Memory) UpdateDeviceInfo(_ context.Context, d *Device) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cur, ok := m.devices[d.ID]
	if !ok {
		return ErrNotFound
	}
	cur.Hostname, cur.OSID, cur.OSVersion, cur.OSPretty = d.Hostname, d.OSID, d.OSVersion, d.OSPretty
	cur.Kernel, cur.Arch, cur.AgentVersion, cur.MachineID = d.Kernel, d.Arch, d.AgentVersion, d.MachineID
	cur.Crypto = d.Crypto
	if d.Serial != "" {
		cur.Serial = d.Serial
	}
	return nil
}

func (m *Memory) TouchDevice(_ context.Context, id string, at time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.devices[id]
	if !ok {
		return ErrNotFound
	}
	d.LastSeenAt = &at
	return nil
}

func (m *Memory) RevokeDevice(_ context.Context, id string, at time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.devices[id]
	if !ok {
		return ErrNotFound
	}
	if d.RevokedAt == nil {
		d.RevokedAt = &at
	}
	return nil
}

func (m *Memory) AppendAudit(_ context.Context, e AuditEntry) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if e.At.IsZero() {
		e.At = m.now()
	}
	m.audit = append(m.audit, e)
	return nil
}

func (m *Memory) ListAudit(_ context.Context, tenantID string, limit int) ([]AuditEntry, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []AuditEntry
	for i := len(m.audit) - 1; i >= 0 && len(out) < limit; i-- {
		if m.audit[i].TenantID == tenantID {
			out = append(out, m.audit[i])
		}
	}
	return out, nil
}

func (m *Memory) Close() {}
