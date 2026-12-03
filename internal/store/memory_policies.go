package store

import (
	"context"
	"sort"
	"time"
)

type memPolicies struct {
	scripts  map[string]*Script // tenant/name
	policies map[string]*Policy // tenant/name
	versions map[string]uint64  // tenant/name: highest version ever
	runs     []memRun
	nextRun  int64
	flushes  map[string]map[string]time.Time // tenant/policy -> device ("" = all) -> at
}

type memRun struct {
	tenant string
	PolicyRun
}

func (m *Memory) pols() *memPolicies {
	if m.pol == nil {
		m.pol = &memPolicies{scripts: map[string]*Script{}, policies: map[string]*Policy{}, versions: map[string]uint64{}, flushes: map[string]map[string]time.Time{}}
	}
	return m.pol
}

func (m *Memory) PutScript(_ context.Context, tenantID string, s *Script) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	c := cloneScript(s)
	c.UpdatedAt = m.now()
	m.pols().scripts[tenantID+"/"+s.Name] = &c
	s.UpdatedAt = c.UpdatedAt
	return nil
}

func (m *Memory) GetScript(_ context.Context, tenantID, name string) (*Script, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.pols().scripts[tenantID+"/"+name]
	if !ok {
		return nil, ErrNotFound
	}
	c := cloneScript(s)
	return &c, nil
}

func (m *Memory) ListScripts(_ context.Context, tenantID string) ([]Script, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []Script
	for k, s := range m.pols().scripts {
		if k == tenantID+"/"+s.Name {
			out = append(out, cloneScript(s))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (m *Memory) DeleteScript(_ context.Context, tenantID, name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := tenantID + "/" + name
	if _, ok := m.pols().scripts[k]; !ok {
		return ErrNotFound
	}
	delete(m.pol.scripts, k)
	return nil
}

func (m *Memory) PutPolicy(_ context.Context, tenantID string, p *Policy) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	x := m.pols()
	k := tenantID + "/" + p.Name
	old := x.policies[k]
	if old == nil && x.versions[k] > 0 {
		old = &Policy{Version: x.versions[k]}
	}
	p.Version = nextVersion(p, old, m.now())
	if p.Version > x.versions[k] {
		x.versions[k] = p.Version
	}
	if x.policies[k] == nil || p.Version != x.policies[k].Version {
		p.UpdatedAt = m.now()
	} else {
		p.UpdatedAt = x.policies[k].UpdatedAt
	}
	c := clonePolicy(p)
	x.policies[k] = &c
	return nil
}

func (m *Memory) GetPolicy(_ context.Context, tenantID, name string) (*Policy, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.pols().policies[tenantID+"/"+name]
	if !ok {
		return nil, ErrNotFound
	}
	c := clonePolicy(p)
	return &c, nil
}

func (m *Memory) ListPolicies(_ context.Context, tenantID string) ([]Policy, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []Policy
	for k, p := range m.pols().policies {
		if k == tenantID+"/"+p.Name {
			out = append(out, clonePolicy(p))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (m *Memory) DeletePolicy(_ context.Context, tenantID, name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := tenantID + "/" + name
	if _, ok := m.pols().policies[k]; !ok {
		return ErrNotFound
	}
	delete(m.pol.policies, k)
	delete(m.pol.flushes, k)
	return nil
}

func (m *Memory) AddPolicyRuns(_ context.Context, tenantID, deviceID string, runs []PolicyRun) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if d, ok := m.devices[deviceID]; !ok || d.TenantID != tenantID {
		return ErrNotFound
	}
	x := m.pols()
	for _, r := range runs {
		x.nextRun++
		r.ID, r.DeviceID = x.nextRun, deviceID
		x.runs = append(x.runs, memRun{tenant: tenantID, PolicyRun: r})
	}
	return nil
}

func (m *Memory) ListPolicyRuns(_ context.Context, tenantID string, f RunFilter) ([]PolicyRun, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []PolicyRun{}
	runs := m.pols().runs
	for i := len(runs) - 1; i >= 0 && len(out) < f.limit(); i-- {
		r := runs[i]
		if r.tenant == tenantID && (f.DeviceID == "" || r.DeviceID == f.DeviceID) && (f.Policy == "" || r.Policy == f.Policy) {
			out = append(out, r.PolicyRun)
		}
	}
	return out, nil
}

func (m *Memory) FlushPolicy(_ context.Context, tenantID, policy, deviceID string, at time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	x := m.pols()
	kept := x.runs[:0]
	for _, r := range x.runs {
		if r.tenant == tenantID && r.Policy == policy && (deviceID == "" || r.DeviceID == deviceID) {
			continue
		}
		kept = append(kept, r)
	}
	x.runs = kept
	k := tenantID + "/" + policy
	if x.flushes[k] == nil {
		x.flushes[k] = map[string]time.Time{}
	}
	x.flushes[k][deviceID] = at
	return nil
}

func (m *Memory) PolicyFlushes(_ context.Context, tenantID, policy string) (map[string]time.Time, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := map[string]time.Time{}
	for d, at := range m.pols().flushes[tenantID+"/"+policy] {
		out[d] = at
	}
	return out, nil
}
