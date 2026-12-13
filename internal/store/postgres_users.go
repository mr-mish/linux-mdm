package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// isUnique reports whether err is a unique constraint violation.
func isUnique(err error) bool {
	var pe *pgconn.PgError
	return errors.As(err, &pe) && pe.Code == "23505"
}

const userCols = `id, user_name, external_id, given_name, family_name, display_name, email, department, title, active, role, source, password_hash, created_at, updated_at, state, deprovisioned_at, idp_deleted`

func scanUser(row pgx.Row) (*User, error) {
	var u User
	err := row.Scan(&u.ID, &u.UserName, &u.ExternalID, &u.GivenName, &u.FamilyName, &u.DisplayName, &u.Email,
		&u.Department, &u.Title, &u.Active, &u.Role, &u.Source, &u.PasswordHash, &u.CreatedAt, &u.UpdatedAt, &u.State, &u.DeprovisionedAt, &u.IdPDeleted)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return &u, err
}

func (p *Postgres) CreateUser(ctx context.Context, tenantID string, u *User) error {
	fillState(u)
	got, err := scanUser(p.Pool.QueryRow(ctx, `
		INSERT INTO users (tenant_id, id, user_name, external_id, given_name, family_name, display_name, email, department, title, active, role, source, password_hash, state, deprovisioned_at, idp_deleted)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17)
		RETURNING `+userCols,
		tenantID, u.ID, u.UserName, u.ExternalID, u.GivenName, u.FamilyName, u.DisplayName, u.Email, u.Department, u.Title, u.Active, u.Role, u.Source, u.PasswordHash,
		u.State, u.DeprovisionedAt, u.IdPDeleted))
	if isUnique(err) {
		return ErrConflict
	}
	if err != nil {
		return err
	}
	*u = *got
	return nil
}

func (p *Postgres) UpdateUser(ctx context.Context, tenantID string, u *User) error {
	fillState(u)
	got, err := scanUser(p.Pool.QueryRow(ctx, `
		UPDATE users SET user_name = $3, external_id = $4, given_name = $5, family_name = $6, display_name = $7, email = $8,
			department = $9, title = $10, active = $11, role = $12, source = $13, state = $14, deprovisioned_at = $15, idp_deleted = $16, updated_at = now()
		WHERE tenant_id = $1 AND id = $2
		RETURNING `+userCols,
		tenantID, u.ID, u.UserName, u.ExternalID, u.GivenName, u.FamilyName, u.DisplayName, u.Email, u.Department, u.Title, u.Active, u.Role, u.Source,
		u.State, u.DeprovisionedAt, u.IdPDeleted))
	if isUnique(err) {
		return ErrConflict
	}
	if err != nil {
		return err
	}
	*u = *got
	return nil
}

func (p *Postgres) GetUser(ctx context.Context, tenantID, id string) (*User, error) {
	return scanUser(p.Pool.QueryRow(ctx, `SELECT `+userCols+` FROM users WHERE tenant_id = $1 AND id = $2`, tenantID, id))
}

func (p *Postgres) GetUserByName(ctx context.Context, tenantID, name string) (*User, error) {
	return scanUser(p.Pool.QueryRow(ctx, `SELECT `+userCols+` FROM users WHERE tenant_id = $1 AND lower(user_name) = lower($2)`, tenantID, name))
}

func (p *Postgres) ListUsers(ctx context.Context, tenantID string) ([]User, error) {
	rows, err := p.Pool.Query(ctx, `SELECT `+userCols+` FROM users WHERE tenant_id = $1 ORDER BY lower(user_name)`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []User{}
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *u)
	}
	return out, rows.Err()
}

func (p *Postgres) DeleteUser(ctx context.Context, tenantID, id string) error {
	tag, err := p.Pool.Exec(ctx, `DELETE FROM users WHERE tenant_id = $1 AND id = $2`, tenantID, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (p *Postgres) SetUserPassword(ctx context.Context, tenantID, id, hash string) error {
	tag, err := p.Pool.Exec(ctx, `UPDATE users SET password_hash = $3, updated_at = now() WHERE tenant_id = $1 AND id = $2`, tenantID, id, hash)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func addGroupMembers(ctx context.Context, tx pgx.Tx, tenantID, id string, members []string) error {
	for _, m := range members {
		if _, err := tx.Exec(ctx, `
			INSERT INTO user_group_members (tenant_id, group_id, user_id)
			SELECT $1, $2, id FROM users WHERE tenant_id = $1 AND id = $3
			ON CONFLICT DO NOTHING`, tenantID, id, m); err != nil {
			return err
		}
	}
	return nil
}

func (p *Postgres) CreateUserGroup(ctx context.Context, tenantID string, g *UserGroup) error {
	tx, err := p.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	_, err = tx.Exec(ctx, `INSERT INTO user_groups (tenant_id, id, display_name, external_id, role, source) VALUES ($1, $2, $3, $4, $5, $6)`,
		tenantID, g.ID, g.DisplayName, g.ExternalID, g.Role, g.Source)
	if isUnique(err) {
		return ErrConflict
	}
	if err != nil {
		return err
	}
	if err := addGroupMembers(ctx, tx, tenantID, g.ID, g.Members); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	got, err := p.GetUserGroup(ctx, tenantID, g.ID)
	if err != nil {
		return err
	}
	*g = *got
	return nil
}

func (p *Postgres) UpdateUserGroup(ctx context.Context, tenantID string, g *UserGroup) error {
	tx, err := p.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	tag, err := tx.Exec(ctx, `UPDATE user_groups SET display_name = $3, external_id = $4, role = $5, source = $6, updated_at = now() WHERE tenant_id = $1 AND id = $2`,
		tenantID, g.ID, g.DisplayName, g.ExternalID, g.Role, g.Source)
	if isUnique(err) {
		return ErrConflict
	}
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	if g.Members != nil {
		if _, err := tx.Exec(ctx, `DELETE FROM user_group_members WHERE tenant_id = $1 AND group_id = $2`, tenantID, g.ID); err != nil {
			return err
		}
		if err := addGroupMembers(ctx, tx, tenantID, g.ID, g.Members); err != nil {
			return err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	got, err := p.GetUserGroup(ctx, tenantID, g.ID)
	if err != nil {
		return err
	}
	*g = *got
	return nil
}

func (p *Postgres) ChangeUserGroupMembers(ctx context.Context, tenantID, id string, add, remove []string) error {
	tx, err := p.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	tag, err := tx.Exec(ctx, `UPDATE user_groups SET updated_at = now() WHERE tenant_id = $1 AND id = $2`, tenantID, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	if len(remove) > 0 {
		if _, err := tx.Exec(ctx, `DELETE FROM user_group_members WHERE tenant_id = $1 AND group_id = $2 AND user_id = ANY($3)`, tenantID, id, remove); err != nil {
			return err
		}
	}
	if err := addGroupMembers(ctx, tx, tenantID, id, add); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (p *Postgres) groupMembers(ctx context.Context, tenantID string) (map[string][]string, error) {
	rows, err := p.Pool.Query(ctx, `SELECT group_id, user_id FROM user_group_members WHERE tenant_id = $1 ORDER BY user_id`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][]string{}
	for rows.Next() {
		var g, u string
		if err := rows.Scan(&g, &u); err != nil {
			return nil, err
		}
		out[g] = append(out[g], u)
	}
	return out, rows.Err()
}

func (p *Postgres) GetUserGroup(ctx context.Context, tenantID, id string) (*UserGroup, error) {
	var g UserGroup
	err := p.Pool.QueryRow(ctx, `SELECT id, display_name, external_id, role, source, created_at, updated_at FROM user_groups WHERE tenant_id = $1 AND id = $2`, tenantID, id).
		Scan(&g.ID, &g.DisplayName, &g.ExternalID, &g.Role, &g.Source, &g.CreatedAt, &g.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	rows, err := p.Pool.Query(ctx, `SELECT user_id FROM user_group_members WHERE tenant_id = $1 AND group_id = $2 ORDER BY user_id`, tenantID, id)
	if err != nil {
		return nil, err
	}
	g.Members, err = pgx.CollectRows(rows, pgx.RowTo[string])
	if g.Members == nil {
		g.Members = []string{}
	}
	return &g, err
}

func (p *Postgres) ListUserGroups(ctx context.Context, tenantID string) ([]UserGroup, error) {
	members, err := p.groupMembers(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	rows, err := p.Pool.Query(ctx, `SELECT id, display_name, external_id, role, source, created_at, updated_at FROM user_groups WHERE tenant_id = $1 ORDER BY lower(display_name)`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []UserGroup{}
	for rows.Next() {
		var g UserGroup
		if err := rows.Scan(&g.ID, &g.DisplayName, &g.ExternalID, &g.Role, &g.Source, &g.CreatedAt, &g.UpdatedAt); err != nil {
			return nil, err
		}
		g.Members = members[g.ID]
		if g.Members == nil {
			g.Members = []string{}
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

func (p *Postgres) DeleteUserGroup(ctx context.Context, tenantID, id string) error {
	tag, err := p.Pool.Exec(ctx, `DELETE FROM user_groups WHERE tenant_id = $1 AND id = $2`, tenantID, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (p *Postgres) CreateSession(ctx context.Context, s *Session) error {
	_, err := p.Pool.Exec(ctx, `INSERT INTO console_sessions (token_hash, tenant_id, user_id, expires_at) VALUES ($1, $2, $3, $4)`,
		s.TokenHash, s.TenantID, s.UserID, s.ExpiresAt)
	return err
}

func (p *Postgres) GetSession(ctx context.Context, hash []byte, now time.Time) (*Session, error) {
	s := Session{TokenHash: hash}
	err := p.Pool.QueryRow(ctx, `SELECT tenant_id, user_id, created_at, expires_at FROM console_sessions WHERE token_hash = $1 AND expires_at > $2`, hash, now).
		Scan(&s.TenantID, &s.UserID, &s.CreatedAt, &s.ExpiresAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	// Expired sessions are cleared out now and then.
	_, _ = p.Pool.Exec(ctx, `DELETE FROM console_sessions WHERE expires_at < $1 - interval '1 day'`, now)
	return &s, nil
}

func (p *Postgres) DeleteSession(ctx context.Context, hash []byte) error {
	_, err := p.Pool.Exec(ctx, `DELETE FROM console_sessions WHERE token_hash = $1`, hash)
	return err
}

func (p *Postgres) DeleteUserSessions(ctx context.Context, tenantID, userID string) error {
	_, err := p.Pool.Exec(ctx, `DELETE FROM console_sessions WHERE tenant_id = $1 AND user_id = $2`, tenantID, userID)
	return err
}

func (p *Postgres) CreateAPIToken(ctx context.Context, t *APIToken) error {
	return p.Pool.QueryRow(ctx, `INSERT INTO api_tokens (tenant_id, id, kind, label, token_hash) VALUES ($1, $2, $3, $4, $5) RETURNING created_at`,
		t.TenantID, t.ID, t.Kind, t.Label, t.TokenHash).Scan(&t.CreatedAt)
}

func (p *Postgres) LookupAPIToken(ctx context.Context, hash []byte, now time.Time) (*APIToken, error) {
	var t APIToken
	err := p.Pool.QueryRow(ctx, `
		UPDATE api_tokens SET last_used_at = $2 WHERE token_hash = $1
		RETURNING tenant_id, id, kind, label, token_hash, created_at, last_used_at`, hash, now).
		Scan(&t.TenantID, &t.ID, &t.Kind, &t.Label, &t.TokenHash, &t.CreatedAt, &t.LastUsedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return &t, err
}

func (p *Postgres) ListAPITokens(ctx context.Context, tenantID string) ([]APIToken, error) {
	rows, err := p.Pool.Query(ctx, `SELECT tenant_id, id, kind, label, created_at, last_used_at FROM api_tokens WHERE tenant_id = $1 ORDER BY created_at`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []APIToken{}
	for rows.Next() {
		var t APIToken
		if err := rows.Scan(&t.TenantID, &t.ID, &t.Kind, &t.Label, &t.CreatedAt, &t.LastUsedAt); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (p *Postgres) DeleteAPIToken(ctx context.Context, tenantID, id string) error {
	tag, err := p.Pool.Exec(ctx, `DELETE FROM api_tokens WHERE tenant_id = $1 AND id = $2`, tenantID, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (p *Postgres) SetDeviceUser(ctx context.Context, tenantID, deviceID, userID string) error {
	var ok bool
	if err := p.Pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM devices WHERE id = $1 AND tenant_id = $2)`, deviceID, tenantID).Scan(&ok); err != nil {
		return err
	}
	if !ok {
		return ErrNotFound
	}
	if userID == "" {
		_, err := p.Pool.Exec(ctx, `DELETE FROM device_users WHERE device_id = $1`, deviceID)
		return err
	}
	tag, err := p.Pool.Exec(ctx, `
		INSERT INTO device_users (device_id, tenant_id, user_id)
		SELECT $1, $2, id FROM users WHERE tenant_id = $2 AND id = $3
		ON CONFLICT (device_id) DO UPDATE SET user_id = EXCLUDED.user_id`, deviceID, tenantID, userID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (p *Postgres) DeviceUsers(ctx context.Context, tenantID string) (map[string]string, error) {
	rows, err := p.Pool.Query(ctx, `SELECT device_id, user_id FROM device_users WHERE tenant_id = $1`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var d, u string
		if err := rows.Scan(&d, &u); err != nil {
			return nil, err
		}
		out[d] = u
	}
	return out, rows.Err()
}
