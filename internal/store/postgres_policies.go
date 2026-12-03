package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

func jsonList(v []string) []byte {
	if v == nil {
		v = []string{}
	}
	b, _ := json.Marshal(v)
	return b
}

func (p *Postgres) PutScript(ctx context.Context, tenantID string, s *Script) error {
	return p.Pool.QueryRow(ctx, `
		INSERT INTO scripts (tenant_id, name, category, notes, body, parameters, timeout_seconds, os_ids)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		ON CONFLICT (tenant_id, name) DO UPDATE
		SET category = EXCLUDED.category, notes = EXCLUDED.notes, body = EXCLUDED.body, parameters = EXCLUDED.parameters,
		    timeout_seconds = EXCLUDED.timeout_seconds, os_ids = EXCLUDED.os_ids, updated_at = now()
		RETURNING updated_at`,
		tenantID, s.Name, s.Category, s.Notes, s.Body, jsonList(s.Parameters), s.TimeoutSeconds, jsonList(s.OSIDs)).Scan(&s.UpdatedAt)
}

func (p *Postgres) loadScripts(ctx context.Context, tenantID, name string) ([]Script, error) {
	rows, err := p.Pool.Query(ctx, `
		SELECT name, category, notes, body, parameters, timeout_seconds, os_ids, updated_at FROM scripts
		WHERE tenant_id = $1 AND ($2 = '' OR name = $2) ORDER BY name`, tenantID, name)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Script
	for rows.Next() {
		var s Script
		var params, osids []byte
		if err := rows.Scan(&s.Name, &s.Category, &s.Notes, &s.Body, &params, &s.TimeoutSeconds, &osids, &s.UpdatedAt); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(params, &s.Parameters); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(osids, &s.OSIDs); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

func (p *Postgres) GetScript(ctx context.Context, tenantID, name string) (*Script, error) {
	if name == "" {
		return nil, ErrNotFound
	}
	ss, err := p.loadScripts(ctx, tenantID, name)
	if err != nil {
		return nil, err
	}
	if len(ss) == 0 {
		return nil, ErrNotFound
	}
	return &ss[0], nil
}

func (p *Postgres) ListScripts(ctx context.Context, tenantID string) ([]Script, error) {
	return p.loadScripts(ctx, tenantID, "")
}

func (p *Postgres) DeleteScript(ctx context.Context, tenantID, name string) error {
	return p.exec1(ctx, `DELETE FROM scripts WHERE tenant_id = $1 AND name = $2`, tenantID, name)
}

func (p *Postgres) PutPolicy(ctx context.Context, tenantID string, pol *Policy) error {
	tx, err := p.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	// Lock the name's version row so concurrent saves can't both pick
	// the same version.
	var highest uint64
	err = tx.QueryRow(ctx, `SELECT version FROM policy_versions WHERE tenant_id = $1 AND name = $2 FOR UPDATE`, tenantID, pol.Name).Scan(&highest)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	var old *Policy
	var doc []byte
	var ver uint64
	var updated time.Time
	switch err := tx.QueryRow(ctx, `SELECT doc, version, updated_at FROM policies WHERE tenant_id = $1 AND name = $2`, tenantID, pol.Name).Scan(&doc, &ver, &updated); {
	case err == nil:
		old = &Policy{}
		if err := json.Unmarshal(doc, old); err != nil {
			return err
		}
		old.Version, old.UpdatedAt = ver, updated
	case errors.Is(err, pgx.ErrNoRows):
		if highest > 0 {
			old = &Policy{Version: highest}
		}
	default:
		return err
	}
	pol.Version = nextVersion(pol, old, time.Now())
	if pol.Version > highest {
		if _, err := tx.Exec(ctx, `
			INSERT INTO policy_versions (tenant_id, name, version) VALUES ($1, $2, $3)
			ON CONFLICT (tenant_id, name) DO UPDATE SET version = EXCLUDED.version`, tenantID, pol.Name, pol.Version); err != nil {
			return err
		}
	}
	body := pol.content()
	if err := tx.QueryRow(ctx, `
		INSERT INTO policies (tenant_id, name, doc, version) VALUES ($1, $2, $3, $4)
		ON CONFLICT (tenant_id, name) DO UPDATE
		SET doc = EXCLUDED.doc, version = EXCLUDED.version,
		    updated_at = CASE WHEN policies.version = EXCLUDED.version THEN policies.updated_at ELSE now() END
		RETURNING updated_at`, tenantID, pol.Name, body, pol.Version).Scan(&pol.UpdatedAt); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (p *Postgres) loadPolicies(ctx context.Context, tenantID, name string) ([]Policy, error) {
	rows, err := p.Pool.Query(ctx, `
		SELECT doc, version, updated_at FROM policies
		WHERE tenant_id = $1 AND ($2 = '' OR name = $2) ORDER BY name`, tenantID, name)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Policy
	for rows.Next() {
		var pol Policy
		var doc []byte
		var ver uint64
		var updated time.Time
		if err := rows.Scan(&doc, &ver, &updated); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(doc, &pol); err != nil {
			return nil, err
		}
		pol.Version, pol.UpdatedAt = ver, updated
		out = append(out, pol)
	}
	return out, rows.Err()
}

func (p *Postgres) GetPolicy(ctx context.Context, tenantID, name string) (*Policy, error) {
	if name == "" {
		return nil, ErrNotFound
	}
	ps, err := p.loadPolicies(ctx, tenantID, name)
	if err != nil {
		return nil, err
	}
	if len(ps) == 0 {
		return nil, ErrNotFound
	}
	return &ps[0], nil
}

func (p *Postgres) ListPolicies(ctx context.Context, tenantID string) ([]Policy, error) {
	return p.loadPolicies(ctx, tenantID, "")
}

func (p *Postgres) DeletePolicy(ctx context.Context, tenantID, name string) error {
	if err := p.exec1(ctx, `DELETE FROM policies WHERE tenant_id = $1 AND name = $2`, tenantID, name); err != nil {
		return err
	}
	_, err := p.Pool.Exec(ctx, `DELETE FROM policy_flushes WHERE tenant_id = $1 AND policy = $2`, tenantID, name)
	return err
}

func (p *Postgres) AddPolicyRuns(ctx context.Context, tenantID, deviceID string, runs []PolicyRun) error {
	if len(runs) == 0 {
		return nil
	}
	batch := &pgx.Batch{}
	for _, r := range runs {
		batch.Queue(`
			INSERT INTO policy_runs (tenant_id, device_id, policy, version, trigger, username, status, output, started_at, finished_at)
			SELECT $1, id, $3, $4, $5, $6, $7, $8, $9, $10 FROM devices WHERE id = $2 AND tenant_id = $1`,
			tenantID, deviceID, r.Policy, r.Version, r.Trigger, r.User, r.Status, r.Output, r.StartedAt, r.FinishedAt)
	}
	return p.Pool.SendBatch(ctx, batch).Close()
}

func (p *Postgres) ListPolicyRuns(ctx context.Context, tenantID string, f RunFilter) ([]PolicyRun, error) {
	rows, err := p.Pool.Query(ctx, `
		SELECT id, device_id, policy, version, trigger, username, status, output, started_at, finished_at FROM policy_runs
		WHERE tenant_id = $1 AND ($2 = '' OR device_id = $2) AND ($3 = '' OR policy = $3)
		ORDER BY id DESC LIMIT $4`, tenantID, f.DeviceID, f.Policy, f.limit())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []PolicyRun{}
	for rows.Next() {
		var r PolicyRun
		if err := rows.Scan(&r.ID, &r.DeviceID, &r.Policy, &r.Version, &r.Trigger, &r.User, &r.Status, &r.Output, &r.StartedAt, &r.FinishedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (p *Postgres) FlushPolicy(ctx context.Context, tenantID, policy, deviceID string, at time.Time) error {
	tx, err := p.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `DELETE FROM policy_runs WHERE tenant_id = $1 AND policy = $2 AND ($3 = '' OR device_id = $3)`, tenantID, policy, deviceID); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO policy_flushes (tenant_id, policy, device_id, at) VALUES ($1, $2, $3, $4)
		ON CONFLICT (tenant_id, policy, device_id) DO UPDATE SET at = EXCLUDED.at`, tenantID, policy, deviceID, at); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (p *Postgres) PolicyFlushes(ctx context.Context, tenantID, policy string) (map[string]time.Time, error) {
	rows, err := p.Pool.Query(ctx, `SELECT device_id, at FROM policy_flushes WHERE tenant_id = $1 AND policy = $2`, tenantID, policy)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]time.Time{}
	for rows.Next() {
		var d string
		var at time.Time
		if err := rows.Scan(&d, &at); err != nil {
			return nil, err
		}
		out[d] = at
	}
	return out, rows.Err()
}
