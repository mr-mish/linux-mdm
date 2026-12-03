package store

import (
	"context"
	"slices"
	"sort"
)

func cloneGroup(g *Group) Group {
	c := *g
	c.Criteria = slices.Clone(g.Criteria)
	c.Members = slices.Clone(g.Members)
	if c.Members == nil {
		c.Members = []string{}
	}
	return c
}

// members keeps the device IDs that exist in the tenant, sorted.
func (m *Memory) members(tenantID string, ids []string) []string {
	out := []string{}
	for _, id := range ids {
		if d, ok := m.devices[id]; ok && d.TenantID == tenantID {
			out = append(out, id)
		}
	}
	sort.Strings(out)
	return slices.Compact(out)
}

func (m *Memory) PutGroup(_ context.Context, tenantID string, g *Group) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	x := m.ext()
	key := tenantID + "/" + g.Name
	cur, ok := x.groups[key]
	if !ok {
		cur = &Group{Name: g.Name}
		x.groups[key] = cur
	}
	cur.Description, cur.Smart, cur.Criteria, cur.UpdatedAt = g.Description, g.Smart, slices.Clone(g.Criteria), m.now()
	if !g.Smart {
		cur.Members = m.members(tenantID, g.Members)
	}
	*g = cloneGroup(cur)
	return nil
}

func (m *Memory) SetGroupMembers(_ context.Context, tenantID, name string, members []string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	g, ok := m.ext().groups[tenantID+"/"+name]
	if !ok {
		return ErrNotFound
	}
	g.Members = m.members(tenantID, members)
	return nil
}

func (m *Memory) GetGroup(_ context.Context, tenantID, name string) (*Group, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	g, ok := m.ext().groups[tenantID+"/"+name]
	if !ok {
		return nil, ErrNotFound
	}
	c := cloneGroup(g)
	return &c, nil
}

func (m *Memory) ListGroups(_ context.Context, tenantID string) ([]Group, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []Group
	for k, g := range m.ext().groups {
		if k == tenantID+"/"+g.Name {
			out = append(out, cloneGroup(g))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (m *Memory) DeleteGroup(_ context.Context, tenantID, name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := tenantID + "/" + name
	if _, ok := m.ext().groups[key]; !ok {
		return ErrNotFound
	}
	delete(m.x.groups, key)
	return nil
}

func (m *Memory) PutAttribute(_ context.Context, tenantID string, a *Attribute) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	c := *a
	c.Choices = slices.Clone(a.Choices)
	c.UpdatedAt = m.now()
	m.ext().attrs[tenantID+"/"+a.Name] = &c
	a.UpdatedAt = c.UpdatedAt
	return nil
}

func (m *Memory) GetAttribute(_ context.Context, tenantID, name string) (*Attribute, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	a, ok := m.ext().attrs[tenantID+"/"+name]
	if !ok {
		return nil, ErrNotFound
	}
	c := *a
	c.Choices = slices.Clone(a.Choices)
	return &c, nil
}

func (m *Memory) ListAttributes(_ context.Context, tenantID string) ([]Attribute, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []Attribute
	for k, a := range m.ext().attrs {
		if k == tenantID+"/"+a.Name {
			c := *a
			c.Choices = slices.Clone(a.Choices)
			out = append(out, c)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (m *Memory) DeleteAttribute(_ context.Context, tenantID, name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := tenantID + "/" + name
	if _, ok := m.ext().attrs[key]; !ok {
		return ErrNotFound
	}
	delete(m.x.attrs, key)
	return nil
}
