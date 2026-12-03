package store

import (
	"context"
	"errors"
	"sort"

	"github.com/jackc/pgx/v5"

	"github.com/mr-mish/linux-mdm/internal/declaration"
)

var _ Store = (*Postgres)(nil)
var _ Store = (*Memory)(nil)

func (p *Postgres) PutProfile(ctx context.Context, tenantID string, pr *Profile) error {
	tx, err := p.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	// Serialize profile writes per tenant so version numbers stay monotonic.
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(724101, hashtext($1))`, tenantID); err != nil {
		return err
	}
	ids := make([]string, len(pr.Declarations))
	for i, d := range pr.Declarations {
		ids[i] = d.Identifier
	}
	rows, err := tx.Query(ctx, `SELECT identifier, profile_name, type, version, payload FROM declarations WHERE tenant_id = $1 AND identifier = ANY($2)`, tenantID, ids)
	if err != nil {
		return err
	}
	current := map[string]declaration.Declaration{}
	for rows.Next() {
		var d declaration.Declaration
		var owner string
		if err := rows.Scan(&d.Identifier, &owner, &d.Type, &d.Version, &d.Payload); err != nil {
			rows.Close()
			return err
		}
		if owner != pr.Name {
			rows.Close()
			return ErrIdentifierOwned
		}
		current[d.Identifier] = d
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	highest := map[string]uint64{}
	rows, err = tx.Query(ctx, `SELECT identifier, version FROM declaration_versions WHERE tenant_id = $1 AND identifier = ANY($2)`, tenantID, ids)
	if err != nil {
		return err
	}
	for rows.Next() {
		var id string
		var v uint64
		if err := rows.Scan(&id, &v); err != nil {
			rows.Close()
			return err
		}
		highest[id] = v
	}
	rows.Close()
	if err := assignVersions(pr.Declarations, current, highest); err != nil {
		return err
	}

	if err := tx.QueryRow(ctx, `
		INSERT INTO profiles (tenant_id, name, enforcement) VALUES ($1, $2, $3)
		ON CONFLICT (tenant_id, name) DO UPDATE SET enforcement = EXCLUDED.enforcement, updated_at = now()
		RETURNING updated_at`, tenantID, pr.Name, pr.Enforcement).Scan(&pr.UpdatedAt); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM declarations WHERE tenant_id = $1 AND profile_name = $2 AND NOT (identifier = ANY($3))`, tenantID, pr.Name, ids); err != nil {
		return err
	}
	for _, d := range pr.Declarations {
		if _, err := tx.Exec(ctx, `
			INSERT INTO declarations (tenant_id, identifier, profile_name, type, version, payload, server_token)
			VALUES ($1, $2, $3, $4, $5, $6, $7)
			ON CONFLICT (tenant_id, identifier) DO UPDATE
			SET type = EXCLUDED.type, version = EXCLUDED.version, payload = EXCLUDED.payload,
			    server_token = EXCLUDED.server_token,
			    updated_at = CASE WHEN declarations.version = EXCLUDED.version THEN declarations.updated_at ELSE now() END`,
			tenantID, d.Identifier, pr.Name, d.Type, d.Version, d.Payload, d.ServerToken); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO declaration_versions (tenant_id, identifier, version) VALUES ($1, $2, $3)
			ON CONFLICT (tenant_id, identifier) DO UPDATE SET version = GREATEST(declaration_versions.version, EXCLUDED.version)`,
			tenantID, d.Identifier, d.Version); err != nil {
			return err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	got, err := p.GetProfile(ctx, tenantID, pr.Name)
	if err != nil {
		return err
	}
	pr.Targets, pr.Exclusions = got.Targets, got.Exclusions
	return nil
}

func (p *Postgres) loadProfiles(ctx context.Context, tenantID, name string) ([]Profile, error) {
	q := `SELECT name, enforcement, updated_at FROM profiles WHERE tenant_id = $1 AND ($2 = '' OR name = $2) ORDER BY name`
	rows, err := p.Pool.Query(ctx, q, tenantID, name)
	if err != nil {
		return nil, err
	}
	var out []Profile
	idx := map[string]int{}
	for rows.Next() {
		var pr Profile
		if err := rows.Scan(&pr.Name, &pr.Enforcement, &pr.UpdatedAt); err != nil {
			rows.Close()
			return nil, err
		}
		idx[pr.Name] = len(out)
		out = append(out, pr)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows, err = p.Pool.Query(ctx, `SELECT profile_name, identifier, type, version, payload, server_token FROM declarations WHERE tenant_id = $1 AND ($2 = '' OR profile_name = $2) ORDER BY identifier`, tenantID, name)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var pn string
		var d declaration.Declaration
		if err := rows.Scan(&pn, &d.Identifier, &d.Type, &d.Version, &d.Payload, &d.ServerToken); err != nil {
			rows.Close()
			return nil, err
		}
		if i, ok := idx[pn]; ok {
			out[i].Declarations = append(out[i].Declarations, d)
		}
	}
	rows.Close()
	rows, err = p.Pool.Query(ctx, `SELECT profile_name, kind, target FROM assignments WHERE tenant_id = $1 AND ($2 = '' OR profile_name = $2) ORDER BY target`, tenantID, name)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var pn, kind, t string
		if err := rows.Scan(&pn, &kind, &t); err != nil {
			return nil, err
		}
		if i, ok := idx[pn]; ok {
			if kind == "exclusion" {
				out[i].Exclusions = append(out[i].Exclusions, t)
			} else {
				out[i].Targets = append(out[i].Targets, t)
			}
		}
	}
	return out, rows.Err()
}

func (p *Postgres) GetProfile(ctx context.Context, tenantID, name string) (*Profile, error) {
	if name == "" {
		return nil, ErrNotFound
	}
	ps, err := p.loadProfiles(ctx, tenantID, name)
	if err != nil {
		return nil, err
	}
	if len(ps) == 0 {
		return nil, ErrNotFound
	}
	return &ps[0], nil
}

func (p *Postgres) ListProfiles(ctx context.Context, tenantID string) ([]Profile, error) {
	return p.loadProfiles(ctx, tenantID, "")
}

func (p *Postgres) DeleteProfile(ctx context.Context, tenantID, name string) error {
	return p.exec1(ctx, `DELETE FROM profiles WHERE tenant_id = $1 AND name = $2`, tenantID, name)
}

func (p *Postgres) SetAssignments(ctx context.Context, tenantID, profile string, scope Scope) error {
	tx, err := p.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	var exists bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM profiles WHERE tenant_id = $1 AND name = $2)`, tenantID, profile).Scan(&exists); err != nil {
		return err
	}
	if !exists {
		return ErrNotFound
	}
	if _, err := tx.Exec(ctx, `DELETE FROM assignments WHERE tenant_id = $1 AND profile_name = $2`, tenantID, profile); err != nil {
		return err
	}
	for kind, list := range map[string][]string{"target": scope.Targets, "exclusion": scope.Exclusions} {
		for _, t := range list {
			if _, err := tx.Exec(ctx, `INSERT INTO assignments (tenant_id, profile_name, kind, target) VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING`, tenantID, profile, kind, t); err != nil {
				return err
			}
		}
	}
	return tx.Commit(ctx)
}

func (p *Postgres) DeviceDeclarations(ctx context.Context, tenantID, deviceID string) ([]AssignedDeclaration, error) {
	rows, err := p.Pool.Query(ctx, `
		WITH member_of AS (
			SELECT 'group:' || group_name AS target FROM device_group_members WHERE tenant_id = $1 AND device_id = $2
		), in_scope AS (
			SELECT a.profile_name FROM assignments a
			WHERE a.tenant_id = $1 AND a.kind = 'target'
			  AND (a.target = 'all' OR a.target = $2 OR a.target IN (SELECT target FROM member_of))
			EXCEPT
			SELECT a.profile_name FROM assignments a
			WHERE a.tenant_id = $1 AND a.kind = 'exclusion'
			  AND (a.target = 'all' OR a.target = $2 OR a.target IN (SELECT target FROM member_of))
		)
		SELECT d.identifier, d.type, d.version, d.payload, d.server_token, pr.name, pr.enforcement
		FROM declarations d
		JOIN profiles pr ON pr.tenant_id = d.tenant_id AND pr.name = d.profile_name
		WHERE d.tenant_id = $1 AND pr.name IN (SELECT profile_name FROM in_scope)
		ORDER BY d.identifier`, tenantID, deviceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AssignedDeclaration
	for rows.Next() {
		var a AssignedDeclaration
		if err := rows.Scan(&a.Identifier, &a.Type, &a.Version, &a.Payload, &a.ServerToken, &a.Profile, &a.Enforcement); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (p *Postgres) PutDeclarationStatus(ctx context.Context, deviceID string, st []DeclarationStatus) error {
	batch := &pgx.Batch{}
	for _, s := range st {
		batch.Queue(`
			INSERT INTO device_declaration_status (device_id, identifier, version, state, reason) VALUES ($1, $2, $3, $4, $5)
			ON CONFLICT (device_id, identifier) DO UPDATE
			SET version = EXCLUDED.version, state = EXCLUDED.state, reason = EXCLUDED.reason, updated_at = now()`,
			deviceID, s.Identifier, s.Version, s.State, s.Reason)
	}
	return p.sendBatch(ctx, batch)
}

func (p *Postgres) sendBatch(ctx context.Context, batch *pgx.Batch) error {
	if batch.Len() == 0 {
		return nil
	}
	br := p.Pool.SendBatch(ctx, batch)
	defer br.Close()
	for i := 0; i < batch.Len(); i++ {
		if _, err := br.Exec(); err != nil {
			var fk interface{ SQLState() string }
			if errors.As(err, &fk) && fk.SQLState() == "23503" {
				return ErrNotFound
			}
			return err
		}
	}
	return nil
}

func (p *Postgres) ListDeclarationStatus(ctx context.Context, deviceID string) ([]DeclarationStatus, error) {
	rows, err := p.Pool.Query(ctx, `SELECT identifier, version, state, reason, updated_at FROM device_declaration_status WHERE device_id = $1 ORDER BY identifier`, deviceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DeclarationStatus
	for rows.Next() {
		var s DeclarationStatus
		if err := rows.Scan(&s.Identifier, &s.Version, &s.State, &s.Reason, &s.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

func (p *Postgres) PutStatusItems(ctx context.Context, deviceID string, items []StatusItem) error {
	batch := &pgx.Batch{}
	for _, it := range items {
		batch.Queue(`
			INSERT INTO device_status_items (device_id, key, value) VALUES ($1, $2, $3)
			ON CONFLICT (device_id, key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()`,
			deviceID, it.Key, it.Value)
	}
	return p.sendBatch(ctx, batch)
}

func (p *Postgres) ListStatusItems(ctx context.Context, deviceID string) ([]StatusItem, error) {
	rows, err := p.Pool.Query(ctx, `SELECT key, value, updated_at FROM device_status_items WHERE device_id = $1 ORDER BY key`, deviceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []StatusItem
	for rows.Next() {
		var it StatusItem
		if err := rows.Scan(&it.Key, &it.Value, &it.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, it)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out, rows.Err()
}
