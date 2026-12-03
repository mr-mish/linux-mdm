package store

import (
	"context"
	"slices"
	"sort"

	"github.com/mr-mish/linux-mdm/internal/declaration"
)

type memProfile struct {
	Profile
	tenantID string
}

type memState struct {
	profiles map[string]*memProfile // tenant/name
	highest  map[string]uint64      // tenant/identifier
	status   map[string]map[string]DeclarationStatus
	items    map[string]map[string]StatusItem
	groups   map[string]*Group     // tenant/name
	attrs    map[string]*Attribute // tenant/name
}

func (m *Memory) ext() *memState {
	if m.x == nil {
		m.x = &memState{
			profiles: map[string]*memProfile{},
			highest:  map[string]uint64{},
			status:   map[string]map[string]DeclarationStatus{},
			items:    map[string]map[string]StatusItem{},
			groups:   map[string]*Group{},
			attrs:    map[string]*Attribute{},
		}
	}
	return m.x
}

func (m *Memory) PutProfile(_ context.Context, tenantID string, p *Profile) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	x := m.ext()
	current := map[string]declaration.Declaration{}
	for _, other := range x.profiles {
		if other.tenantID != tenantID {
			continue
		}
		for _, d := range other.Declarations {
			if other.Name != p.Name {
				for _, nd := range p.Declarations {
					if nd.Identifier == d.Identifier {
						return ErrIdentifierOwned
					}
				}
			} else {
				current[d.Identifier] = d
			}
		}
	}
	highest := map[string]uint64{}
	for _, d := range p.Declarations {
		highest[d.Identifier] = x.highest[tenantID+"/"+d.Identifier]
	}
	decls := slices.Clone(p.Declarations)
	if err := assignVersions(decls, current, highest); err != nil {
		return err
	}
	for _, d := range decls {
		k := tenantID + "/" + d.Identifier
		if d.Version > x.highest[k] {
			x.highest[k] = d.Version
		}
	}
	key := tenantID + "/" + p.Name
	mp, ok := x.profiles[key]
	if !ok {
		mp = &memProfile{tenantID: tenantID}
		x.profiles[key] = mp
	}
	mp.Name, mp.Enforcement, mp.Declarations, mp.UpdatedAt = p.Name, p.Enforcement, decls, m.now()
	p.Declarations, p.Targets, p.Exclusions, p.UpdatedAt = slices.Clone(decls), slices.Clone(mp.Targets), slices.Clone(mp.Exclusions), mp.UpdatedAt
	return nil
}

func (m *Memory) GetProfile(_ context.Context, tenantID, name string) (*Profile, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	mp, ok := m.ext().profiles[tenantID+"/"+name]
	if !ok {
		return nil, ErrNotFound
	}
	p := mp.Profile
	p.Declarations, p.Targets, p.Exclusions = slices.Clone(p.Declarations), slices.Clone(p.Targets), slices.Clone(p.Exclusions)
	return &p, nil
}

func (m *Memory) ListProfiles(_ context.Context, tenantID string) ([]Profile, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []Profile
	for _, mp := range m.ext().profiles {
		if mp.tenantID == tenantID {
			p := mp.Profile
			p.Declarations, p.Targets, p.Exclusions = slices.Clone(p.Declarations), slices.Clone(p.Targets), slices.Clone(p.Exclusions)
			out = append(out, p)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (m *Memory) DeleteProfile(_ context.Context, tenantID, name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := tenantID + "/" + name
	if _, ok := m.ext().profiles[key]; !ok {
		return ErrNotFound
	}
	delete(m.x.profiles, key)
	delete(m.ss().profiles, key)
	return nil
}

func (m *Memory) SetAssignments(_ context.Context, tenantID, profile string, scope Scope) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	mp, ok := m.ext().profiles[tenantID+"/"+profile]
	if !ok {
		return ErrNotFound
	}
	norm := func(l []string) []string {
		t := slices.Clone(l)
		sort.Strings(t)
		return slices.Compact(t)
	}
	mp.Targets, mp.Exclusions = norm(scope.Targets), norm(scope.Exclusions)
	return nil
}

func (m *Memory) DeviceDeclarations(_ context.Context, tenantID, deviceID string) ([]AssignedDeclaration, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []AssignedDeclaration
	x := m.ext()
	matches := func(list []string) bool {
		for _, t := range list {
			if t == AssignAll || t == deviceID {
				return true
			}
			if g, ok := GroupName(t); ok {
				if mg, ok := x.groups[tenantID+"/"+g]; ok && slices.Contains(mg.Members, deviceID) {
					return true
				}
			}
		}
		return false
	}
	for _, mp := range x.profiles {
		if mp.tenantID != tenantID || !matches(mp.Targets) || matches(mp.Exclusions) {
			continue
		}
		for _, d := range mp.Declarations {
			out = append(out, AssignedDeclaration{Declaration: d, Profile: mp.Name, Enforcement: mp.Enforcement})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Identifier < out[j].Identifier })
	return out, nil
}

func (m *Memory) PutDeclarationStatus(_ context.Context, deviceID string, st []DeclarationStatus) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	x := m.ext()
	if _, ok := m.devices[deviceID]; !ok {
		return ErrNotFound
	}
	if x.status[deviceID] == nil {
		x.status[deviceID] = map[string]DeclarationStatus{}
	}
	for _, s := range st {
		if s.UpdatedAt.IsZero() {
			s.UpdatedAt = m.now()
		}
		x.status[deviceID][s.Identifier] = s
	}
	return nil
}

func (m *Memory) ListDeclarationStatus(_ context.Context, deviceID string) ([]DeclarationStatus, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []DeclarationStatus
	for _, s := range m.ext().status[deviceID] {
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Identifier < out[j].Identifier })
	return out, nil
}

func (m *Memory) PutStatusItems(_ context.Context, deviceID string, items []StatusItem) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	x := m.ext()
	if _, ok := m.devices[deviceID]; !ok {
		return ErrNotFound
	}
	if x.items[deviceID] == nil {
		x.items[deviceID] = map[string]StatusItem{}
	}
	for _, it := range items {
		if it.UpdatedAt.IsZero() {
			it.UpdatedAt = m.now()
		}
		x.items[deviceID][it.Key] = it
	}
	return nil
}

func (m *Memory) ListStatusItems(_ context.Context, deviceID string) ([]StatusItem, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []StatusItem
	for _, it := range m.ext().items[deviceID] {
		out = append(out, it)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out, nil
}
