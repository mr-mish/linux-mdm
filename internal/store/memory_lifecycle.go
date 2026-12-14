package store

import (
	"context"
	"encoding/json"
	"slices"
	"sort"
	"strings"
	"time"
)

type memLifecycle struct {
	prestages map[string]*Prestage // tenant/id
	invites   map[string]*Invite   // token hash
}

func (m *Memory) life() *memLifecycle {
	if m.lc == nil {
		m.lc = &memLifecycle{prestages: map[string]*Prestage{}, invites: map[string]*Invite{}}
	}
	return m.lc
}

func (m *Memory) ListAuditFor(_ context.Context, tenantID string, f AuditFilter) ([]AuditEntry, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if f.Limit <= 0 {
		f.Limit = 200
	}
	names := func(e AuditEntry) bool {
		if f.UserID == "" || len(e.Detail) == 0 {
			return false
		}
		var d map[string]any
		if json.Unmarshal(e.Detail, &d) != nil {
			return false
		}
		return d["user_id"] == f.UserID || d["previous_user_id"] == f.UserID
	}
	out := []AuditEntry{}
	for i := len(m.audit) - 1; i >= 0 && len(out) < f.Limit; i-- {
		e := m.audit[i]
		if e.TenantID == tenantID && (slices.Contains(f.Targets, e.Target) || names(e)) {
			out = append(out, e)
		}
	}
	return out, nil
}

// device runs fn on a device under the lock.
func (m *Memory) device(id string, fn func(d *Device)) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.devices[id]
	if !ok {
		return ErrNotFound
	}
	fn(d)
	return nil
}

func (m *Memory) SetDeviceDetails(_ context.Context, id, ownership, assetTag string) error {
	return m.device(id, func(d *Device) { d.Ownership, d.AssetTag = ownership, assetTag })
}

func (m *Memory) SetLostMode(_ context.Context, id string, at *time.Time, message, phone string) error {
	if at == nil {
		message, phone = "", ""
	} else {
		c := *at
		at = &c
	}
	return m.device(id, func(d *Device) { d.LostAt, d.LostMessage, d.LostPhone = at, message, phone })
}

func (m *Memory) SetDeviceReview(_ context.Context, id, reason string) error {
	return m.device(id, func(d *Device) { d.ReviewReason = reason })
}

func (m *Memory) SetReplacedBy(_ context.Context, id, newID string) error {
	return m.device(id, func(d *Device) { d.ReplacedBy = newID })
}

func (m *Memory) SetDevicePrestage(_ context.Context, id, prestageID string) error {
	return m.device(id, func(d *Device) { d.PrestageID = prestageID })
}

func (m *Memory) DeleteDevice(_ context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.devices[id]
	if !ok {
		return ErrNotFound
	}
	delete(m.devices, id)
	if m.x != nil {
		delete(m.x.status, id)
		delete(m.x.items, id)
		for _, g := range m.x.groups {
			g.Members = slices.DeleteFunc(g.Members, func(s string) bool { return s == id })
		}
	}
	for k, c := range m.commands {
		if c.DeviceID == id {
			delete(m.commands, k)
		}
	}
	if m.pol != nil {
		m.pol.runs = slices.DeleteFunc(m.pol.runs, func(r memRun) bool { return r.DeviceID == id })
		for _, f := range m.pol.flushes {
			delete(f, id)
		}
	}
	if m.u != nil {
		delete(m.u.deviceUsers, d.TenantID+"/"+id)
	}
	return nil
}

func copyPrestage(x *Prestage) Prestage {
	c := *x
	c.Groups = append([]string{}, x.Groups...)
	return c
}

func (m *Memory) CreatePrestage(_ context.Context, x *Prestage) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := x.TenantID + "/" + x.ID
	if _, ok := m.life().prestages[k]; ok {
		return ErrConflict
	}
	c := copyPrestage(x)
	if c.Ownership == "" {
		c.Ownership = OwnershipCompany
	}
	c.CreatedAt, c.ClaimedBy, c.ClaimedAt = m.now(), "", nil
	m.life().prestages[k] = &c
	*x = copyPrestage(&c)
	return nil
}

func (m *Memory) UpdatePrestage(_ context.Context, x *Prestage) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cur, ok := m.life().prestages[x.TenantID+"/"+x.ID]
	if !ok {
		return ErrNotFound
	}
	c := copyPrestage(x)
	c.CreatedAt, c.ClaimedBy, c.ClaimedAt = cur.CreatedAt, cur.ClaimedBy, cur.ClaimedAt
	*cur = c
	*x = copyPrestage(&c)
	return nil
}

func (m *Memory) GetPrestage(_ context.Context, tenantID, id string) (*Prestage, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	x, ok := m.life().prestages[tenantID+"/"+id]
	if !ok {
		return nil, ErrNotFound
	}
	c := copyPrestage(x)
	return &c, nil
}

func (m *Memory) ListPrestages(_ context.Context, tenantID string) ([]Prestage, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []Prestage{}
	for k, x := range m.life().prestages {
		if strings.HasPrefix(k, tenantID+"/") {
			out = append(out, copyPrestage(x))
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.Before(out[j].CreatedAt)
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}

func (m *Memory) DeletePrestage(_ context.Context, tenantID, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.life().prestages[tenantID+"/"+id]; !ok {
		return ErrNotFound
	}
	delete(m.life().prestages, tenantID+"/"+id)
	return nil
}

func (m *Memory) ClaimPrestage(_ context.Context, tenantID, id, deviceID string, at time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	x, ok := m.life().prestages[tenantID+"/"+id]
	if !ok {
		return ErrNotFound
	}
	if x.ClaimedBy != "" {
		return ErrConflict
	}
	x.ClaimedBy, x.ClaimedAt = deviceID, &at
	return nil
}

func (m *Memory) CreateInvite(_ context.Context, inv *Invite) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for k, i := range m.life().invites {
		if i.TenantID == inv.TenantID && i.UserID == inv.UserID {
			delete(m.life().invites, k)
		}
	}
	c := *inv
	m.life().invites[string(inv.TokenHash)] = &c
	return nil
}

func (m *Memory) UseInvite(_ context.Context, hash []byte, now time.Time) (*Invite, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	inv, ok := m.life().invites[string(hash)]
	if !ok || !now.Before(inv.ExpiresAt) {
		return nil, ErrNotFound
	}
	delete(m.life().invites, string(hash))
	if _, ok := m.usr().users[inv.TenantID+"/"+inv.UserID]; !ok {
		return nil, ErrNotFound
	}
	c := *inv
	return &c, nil
}
