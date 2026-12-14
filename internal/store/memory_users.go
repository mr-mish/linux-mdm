package store

import (
	"context"
	"slices"
	"sort"
	"strings"
	"time"
)

type memUsers struct {
	users       map[string]*User      // tenant/id
	groups      map[string]*UserGroup // tenant/id
	sessions    map[string]*Session   // token hash
	tokens      map[string]*APIToken  // tenant/id
	deviceUsers map[string]string     // tenant/device -> user id
}

func (m *Memory) usr() *memUsers {
	if m.u == nil {
		m.u = &memUsers{
			users:       map[string]*User{},
			groups:      map[string]*UserGroup{},
			sessions:    map[string]*Session{},
			tokens:      map[string]*APIToken{},
			deviceUsers: map[string]string{},
		}
	}
	return m.u
}

func (m *Memory) userNameTaken(tenantID, name, exceptID string) bool {
	for k, u := range m.usr().users {
		if strings.HasPrefix(k, tenantID+"/") && u.ID != exceptID && strings.EqualFold(u.UserName, name) {
			return true
		}
	}
	return false
}

func (m *Memory) CreateUser(_ context.Context, tenantID string, u *User) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	x := m.usr()
	if _, ok := x.users[tenantID+"/"+u.ID]; ok || m.userNameTaken(tenantID, u.UserName, "") {
		return ErrConflict
	}
	fillState(u)
	now := m.now()
	c := *u
	c.CreatedAt, c.UpdatedAt = now, now
	x.users[tenantID+"/"+u.ID] = &c
	*u = c
	return nil
}

func (m *Memory) UpdateUser(_ context.Context, tenantID string, u *User) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cur, ok := m.usr().users[tenantID+"/"+u.ID]
	if !ok {
		return ErrNotFound
	}
	if m.userNameTaken(tenantID, u.UserName, u.ID) {
		return ErrConflict
	}
	fillState(u)
	c := *u
	c.PasswordHash, c.CreatedAt, c.UpdatedAt = cur.PasswordHash, cur.CreatedAt, m.now()
	*cur = c
	*u = c
	return nil
}

func (m *Memory) GetUser(_ context.Context, tenantID, id string) (*User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.usr().users[tenantID+"/"+id]
	if !ok {
		return nil, ErrNotFound
	}
	c := *u
	return &c, nil
}

func (m *Memory) GetUserByName(_ context.Context, tenantID, name string) (*User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for k, u := range m.usr().users {
		if strings.HasPrefix(k, tenantID+"/") && strings.EqualFold(u.UserName, name) {
			c := *u
			return &c, nil
		}
	}
	return nil, ErrNotFound
}

func (m *Memory) ListUsers(_ context.Context, tenantID string) ([]User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []User{}
	for k, u := range m.usr().users {
		if strings.HasPrefix(k, tenantID+"/") {
			out = append(out, *u)
		}
	}
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i].UserName) < strings.ToLower(out[j].UserName) })
	return out, nil
}

func (m *Memory) DeleteUser(_ context.Context, tenantID, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	x := m.usr()
	if _, ok := x.users[tenantID+"/"+id]; !ok {
		return ErrNotFound
	}
	delete(x.users, tenantID+"/"+id)
	for k, g := range x.groups {
		if strings.HasPrefix(k, tenantID+"/") {
			g.Members = slices.DeleteFunc(g.Members, func(s string) bool { return s == id })
		}
	}
	for k, s := range x.sessions {
		if s.TenantID == tenantID && s.UserID == id {
			delete(x.sessions, k)
		}
	}
	for k, u := range x.deviceUsers {
		if strings.HasPrefix(k, tenantID+"/") && u == id {
			delete(x.deviceUsers, k)
		}
	}
	return nil
}

func (m *Memory) SetUserPassword(_ context.Context, tenantID, id, hash string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.usr().users[tenantID+"/"+id]
	if !ok {
		return ErrNotFound
	}
	u.PasswordHash = hash
	u.UpdatedAt = m.now()
	return nil
}

// userIDs keeps the IDs of users that exist in the tenant, sorted.
func (m *Memory) userIDs(tenantID string, ids []string) []string {
	out := []string{}
	for _, id := range ids {
		if _, ok := m.usr().users[tenantID+"/"+id]; ok {
			out = append(out, id)
		}
	}
	sort.Strings(out)
	return slices.Compact(out)
}

func (m *Memory) groupNameTaken(tenantID, name, exceptID string) bool {
	for k, g := range m.usr().groups {
		if strings.HasPrefix(k, tenantID+"/") && g.ID != exceptID && strings.EqualFold(g.DisplayName, name) {
			return true
		}
	}
	return false
}

func cloneUserGroup(g *UserGroup) *UserGroup {
	c := *g
	c.Members = slices.Clone(g.Members)
	if c.Members == nil {
		c.Members = []string{}
	}
	return &c
}

func (m *Memory) CreateUserGroup(_ context.Context, tenantID string, g *UserGroup) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	x := m.usr()
	if _, ok := x.groups[tenantID+"/"+g.ID]; ok || m.groupNameTaken(tenantID, g.DisplayName, "") {
		return ErrConflict
	}
	c := cloneUserGroup(g)
	c.Members = m.userIDs(tenantID, g.Members)
	c.CreatedAt, c.UpdatedAt = m.now(), m.now()
	x.groups[tenantID+"/"+g.ID] = c
	*g = *cloneUserGroup(c)
	return nil
}

func (m *Memory) UpdateUserGroup(_ context.Context, tenantID string, g *UserGroup) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cur, ok := m.usr().groups[tenantID+"/"+g.ID]
	if !ok {
		return ErrNotFound
	}
	if m.groupNameTaken(tenantID, g.DisplayName, g.ID) {
		return ErrConflict
	}
	cur.DisplayName, cur.ExternalID, cur.Role, cur.Source, cur.UpdatedAt = g.DisplayName, g.ExternalID, g.Role, g.Source, m.now()
	if g.Members != nil {
		cur.Members = m.userIDs(tenantID, g.Members)
	}
	*g = *cloneUserGroup(cur)
	return nil
}

func (m *Memory) ChangeUserGroupMembers(_ context.Context, tenantID, id string, add, remove []string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	g, ok := m.usr().groups[tenantID+"/"+id]
	if !ok {
		return ErrNotFound
	}
	members := slices.DeleteFunc(slices.Clone(g.Members), func(s string) bool { return slices.Contains(remove, s) })
	g.Members = m.userIDs(tenantID, append(members, add...))
	g.UpdatedAt = m.now()
	return nil
}

func (m *Memory) GetUserGroup(_ context.Context, tenantID, id string) (*UserGroup, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	g, ok := m.usr().groups[tenantID+"/"+id]
	if !ok {
		return nil, ErrNotFound
	}
	return cloneUserGroup(g), nil
}

func (m *Memory) ListUserGroups(_ context.Context, tenantID string) ([]UserGroup, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []UserGroup{}
	for k, g := range m.usr().groups {
		if strings.HasPrefix(k, tenantID+"/") {
			out = append(out, *cloneUserGroup(g))
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return strings.ToLower(out[i].DisplayName) < strings.ToLower(out[j].DisplayName)
	})
	return out, nil
}

func (m *Memory) DeleteUserGroup(_ context.Context, tenantID, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.usr().groups[tenantID+"/"+id]; !ok {
		return ErrNotFound
	}
	delete(m.usr().groups, tenantID+"/"+id)
	return nil
}

func (m *Memory) CreateSession(_ context.Context, s *Session) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	c := *s
	if c.CreatedAt.IsZero() {
		c.CreatedAt = m.now()
	}
	m.usr().sessions[string(s.TokenHash)] = &c
	return nil
}

func (m *Memory) GetSession(_ context.Context, hash []byte, now time.Time) (*Session, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.usr().sessions[string(hash)]
	if !ok || !now.Before(s.ExpiresAt) {
		return nil, ErrNotFound
	}
	c := *s
	return &c, nil
}

func (m *Memory) DeleteSession(_ context.Context, hash []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.usr().sessions, string(hash))
	return nil
}

func (m *Memory) DeleteUserSessions(_ context.Context, tenantID, userID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for k, s := range m.usr().sessions {
		if s.TenantID == tenantID && s.UserID == userID {
			delete(m.usr().sessions, k)
		}
	}
	return nil
}

func (m *Memory) CreateAPIToken(_ context.Context, t *APIToken) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	c := *t
	c.CreatedAt = m.now()
	m.usr().tokens[t.TenantID+"/"+t.ID] = &c
	*t = c
	return nil
}

func (m *Memory) LookupAPIToken(_ context.Context, hash []byte, now time.Time) (*APIToken, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, t := range m.usr().tokens {
		if string(t.TokenHash) == string(hash) {
			at := now
			t.LastUsedAt = &at
			c := *t
			return &c, nil
		}
	}
	return nil, ErrNotFound
}

func (m *Memory) ListAPITokens(_ context.Context, tenantID string) ([]APIToken, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []APIToken{}
	for _, t := range m.usr().tokens {
		if t.TenantID == tenantID {
			out = append(out, *t)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out, nil
}

func (m *Memory) DeleteAPIToken(_ context.Context, tenantID, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.usr().tokens[tenantID+"/"+id]; !ok {
		return ErrNotFound
	}
	delete(m.usr().tokens, tenantID+"/"+id)
	return nil
}

func (m *Memory) SetDeviceUser(_ context.Context, tenantID, deviceID, userID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if d, ok := m.devices[deviceID]; !ok || d.TenantID != tenantID {
		return ErrNotFound
	}
	x := m.usr()
	if userID == "" {
		delete(x.deviceUsers, tenantID+"/"+deviceID)
		return nil
	}
	if _, ok := x.users[tenantID+"/"+userID]; !ok {
		return ErrNotFound
	}
	x.deviceUsers[tenantID+"/"+deviceID] = userID
	return nil
}

func (m *Memory) DeviceUsers(_ context.Context, tenantID string) (map[string]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := map[string]string{}
	for k, u := range m.usr().deviceUsers {
		if dev, ok := strings.CutPrefix(k, tenantID+"/"); ok {
			out[dev] = u
		}
	}
	return out, nil
}
