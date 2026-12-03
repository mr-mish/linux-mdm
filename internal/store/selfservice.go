package store

import (
	"context"
	"time"

	"github.com/mr-mish/linux-mdm/internal/protocol"
)

// SelfServiceInstall is a Self Service profile a device's user installed.
type SelfServiceInstall struct {
	Profile     string    `json:"profile"`
	User        string    `json:"user,omitempty"`
	InstalledAt time.Time `json:"installed_at"`
}

type memSelfService struct {
	profiles map[string]protocol.SelfService          // tenant/profile
	installs map[string]map[string]SelfServiceInstall // tenant/device -> profile
}

func (m *Memory) ss() *memSelfService {
	if m.self == nil {
		m.self = &memSelfService{profiles: map[string]protocol.SelfService{}, installs: map[string]map[string]SelfServiceInstall{}}
	}
	return m.self
}

func (m *Memory) SetSelfServiceProfile(_ context.Context, tenantID, profile string, s *protocol.SelfService) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := tenantID + "/" + profile
	if s == nil {
		delete(m.ss().profiles, key)
		return nil
	}
	if _, ok := m.ext().profiles[key]; !ok {
		return ErrNotFound
	}
	m.ss().profiles[key] = *s
	return nil
}

func (m *Memory) SelfServiceProfiles(_ context.Context, tenantID string) (map[string]protocol.SelfService, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := map[string]protocol.SelfService{}
	for k, v := range m.ss().profiles {
		if len(k) > len(tenantID) && k[:len(tenantID)+1] == tenantID+"/" {
			out[k[len(tenantID)+1:]] = v
		}
	}
	return out, nil
}

func (m *Memory) SetSelfServiceInstall(_ context.Context, tenantID, deviceID, profile, user string, installed bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := tenantID + "/" + deviceID
	ins := m.ss().installs[key]
	if !installed {
		delete(ins, profile)
		return nil
	}
	if ins == nil {
		ins = map[string]SelfServiceInstall{}
		m.ss().installs[key] = ins
	}
	if _, ok := ins[profile]; !ok {
		ins[profile] = SelfServiceInstall{Profile: profile, User: user, InstalledAt: m.now().UTC()}
	}
	return nil
}

func (m *Memory) SelfServiceInstalls(_ context.Context, tenantID, deviceID string) (map[string]SelfServiceInstall, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := map[string]SelfServiceInstall{}
	for k, v := range m.ss().installs[tenantID+"/"+deviceID] {
		out[k] = v
	}
	return out, nil
}

func (p *Postgres) SetSelfServiceProfile(ctx context.Context, tenantID, profile string, s *protocol.SelfService) error {
	if s == nil {
		_, err := p.Pool.Exec(ctx, `DELETE FROM self_service_profiles WHERE tenant_id = $1 AND profile = $2`, tenantID, profile)
		return err
	}
	tag, err := p.Pool.Exec(ctx, `INSERT INTO self_service_profiles (tenant_id, profile, doc)
		SELECT $1, $2, $3 WHERE EXISTS (SELECT 1 FROM profiles WHERE tenant_id = $1 AND name = $2)
		ON CONFLICT (tenant_id, profile) DO UPDATE SET doc = EXCLUDED.doc`, tenantID, profile, s)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (p *Postgres) SelfServiceProfiles(ctx context.Context, tenantID string) (map[string]protocol.SelfService, error) {
	rows, err := p.Pool.Query(ctx, `SELECT profile, doc FROM self_service_profiles WHERE tenant_id = $1`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]protocol.SelfService{}
	for rows.Next() {
		var name string
		var s protocol.SelfService
		if err := rows.Scan(&name, &s); err != nil {
			return nil, err
		}
		out[name] = s
	}
	return out, rows.Err()
}

func (p *Postgres) SetSelfServiceInstall(ctx context.Context, tenantID, deviceID, profile, user string, installed bool) error {
	var err error
	if installed {
		_, err = p.Pool.Exec(ctx, `INSERT INTO self_service_installs (tenant_id, device_id, profile, user_name) VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING`, tenantID, deviceID, profile, user)
	} else {
		_, err = p.Pool.Exec(ctx, `DELETE FROM self_service_installs WHERE tenant_id = $1 AND device_id = $2 AND profile = $3`, tenantID, deviceID, profile)
	}
	return err
}

func (p *Postgres) SelfServiceInstalls(ctx context.Context, tenantID, deviceID string) (map[string]SelfServiceInstall, error) {
	rows, err := p.Pool.Query(ctx, `SELECT profile, user_name, installed_at FROM self_service_installs WHERE tenant_id = $1 AND device_id = $2`, tenantID, deviceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]SelfServiceInstall{}
	for rows.Next() {
		var i SelfServiceInstall
		if err := rows.Scan(&i.Profile, &i.User, &i.InstalledAt); err != nil {
			return nil, err
		}
		out[i.Profile] = i
	}
	return out, rows.Err()
}
