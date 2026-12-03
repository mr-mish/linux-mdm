package store

import (
	"context"
	"encoding/json"

	"github.com/jackc/pgx/v5"

	"github.com/mr-mish/linux-mdm/internal/groups"
)

func (p *Postgres) PutGroup(ctx context.Context, tenantID string, g *Group) error {
	crit := g.Criteria
	if crit == nil {
		crit = []groups.Criterion{}
	}
	raw, err := json.Marshal(crit)
	if err != nil {
		return err
	}
	tx, err := p.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `
		INSERT INTO device_groups (tenant_id, name, description, smart, criteria) VALUES ($1, $2, $3, $4, $5)
		ON CONFLICT (tenant_id, name) DO UPDATE
		SET description = EXCLUDED.description, smart = EXCLUDED.smart, criteria = EXCLUDED.criteria, updated_at = now()`,
		tenantID, g.Name, g.Description, g.Smart, raw); err != nil {
		return err
	}
	if !g.Smart {
		if err := replaceMembers(ctx, tx, tenantID, g.Name, g.Members); err != nil {
			return err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	got, err := p.GetGroup(ctx, tenantID, g.Name)
	if err != nil {
		return err
	}
	*g = *got
	return nil
}

func replaceMembers(ctx context.Context, tx pgx.Tx, tenantID, name string, members []string) error {
	if _, err := tx.Exec(ctx, `DELETE FROM device_group_members WHERE tenant_id = $1 AND group_name = $2`, tenantID, name); err != nil {
		return err
	}
	for _, m := range members {
		if _, err := tx.Exec(ctx, `
			INSERT INTO device_group_members (tenant_id, group_name, device_id)
			SELECT $1, $2, id FROM devices WHERE id = $3 AND tenant_id = $1
			ON CONFLICT DO NOTHING`, tenantID, name, m); err != nil {
			return err
		}
	}
	return nil
}

func (p *Postgres) SetGroupMembers(ctx context.Context, tenantID, name string, members []string) error {
	tx, err := p.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	var exists bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM device_groups WHERE tenant_id = $1 AND name = $2)`, tenantID, name).Scan(&exists); err != nil {
		return err
	}
	if !exists {
		return ErrNotFound
	}
	if err := replaceMembers(ctx, tx, tenantID, name, members); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (p *Postgres) loadGroups(ctx context.Context, tenantID, name string) ([]Group, error) {
	rows, err := p.Pool.Query(ctx, `
		SELECT name, description, smart, criteria, updated_at FROM device_groups
		WHERE tenant_id = $1 AND ($2 = '' OR name = $2) ORDER BY name`, tenantID, name)
	if err != nil {
		return nil, err
	}
	var out []Group
	idx := map[string]int{}
	for rows.Next() {
		var g Group
		var raw []byte
		if err := rows.Scan(&g.Name, &g.Description, &g.Smart, &raw, &g.UpdatedAt); err != nil {
			rows.Close()
			return nil, err
		}
		if err := json.Unmarshal(raw, &g.Criteria); err != nil {
			rows.Close()
			return nil, err
		}
		g.Members = []string{}
		idx[g.Name] = len(out)
		out = append(out, g)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows, err = p.Pool.Query(ctx, `
		SELECT group_name, device_id FROM device_group_members
		WHERE tenant_id = $1 AND ($2 = '' OR group_name = $2) ORDER BY device_id`, tenantID, name)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var gn, id string
		if err := rows.Scan(&gn, &id); err != nil {
			return nil, err
		}
		if i, ok := idx[gn]; ok {
			out[i].Members = append(out[i].Members, id)
		}
	}
	return out, rows.Err()
}

func (p *Postgres) GetGroup(ctx context.Context, tenantID, name string) (*Group, error) {
	if name == "" {
		return nil, ErrNotFound
	}
	gs, err := p.loadGroups(ctx, tenantID, name)
	if err != nil {
		return nil, err
	}
	if len(gs) == 0 {
		return nil, ErrNotFound
	}
	return &gs[0], nil
}

func (p *Postgres) ListGroups(ctx context.Context, tenantID string) ([]Group, error) {
	return p.loadGroups(ctx, tenantID, "")
}

func (p *Postgres) DeleteGroup(ctx context.Context, tenantID, name string) error {
	return p.exec1(ctx, `DELETE FROM device_groups WHERE tenant_id = $1 AND name = $2`, tenantID, name)
}

func (p *Postgres) PutAttribute(ctx context.Context, tenantID string, a *Attribute) error {
	choices := a.Choices
	if choices == nil {
		choices = []string{}
	}
	raw, err := json.Marshal(choices)
	if err != nil {
		return err
	}
	return p.Pool.QueryRow(ctx, `
		INSERT INTO extension_attributes (tenant_id, name, description, data_type, input_type, script, choices, enabled)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		ON CONFLICT (tenant_id, name) DO UPDATE
		SET description = EXCLUDED.description, data_type = EXCLUDED.data_type, input_type = EXCLUDED.input_type,
		    script = EXCLUDED.script, choices = EXCLUDED.choices, enabled = EXCLUDED.enabled, updated_at = now()
		RETURNING updated_at`,
		tenantID, a.Name, a.Description, a.DataType, a.InputType, a.Script, raw, a.Enabled).Scan(&a.UpdatedAt)
}

func (p *Postgres) loadAttributes(ctx context.Context, tenantID, name string) ([]Attribute, error) {
	rows, err := p.Pool.Query(ctx, `
		SELECT name, description, data_type, input_type, script, choices, enabled, updated_at FROM extension_attributes
		WHERE tenant_id = $1 AND ($2 = '' OR name = $2) ORDER BY name`, tenantID, name)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Attribute
	for rows.Next() {
		var a Attribute
		var raw []byte
		if err := rows.Scan(&a.Name, &a.Description, &a.DataType, &a.InputType, &a.Script, &raw, &a.Enabled, &a.UpdatedAt); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(raw, &a.Choices); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (p *Postgres) GetAttribute(ctx context.Context, tenantID, name string) (*Attribute, error) {
	if name == "" {
		return nil, ErrNotFound
	}
	as, err := p.loadAttributes(ctx, tenantID, name)
	if err != nil {
		return nil, err
	}
	if len(as) == 0 {
		return nil, ErrNotFound
	}
	return &as[0], nil
}

func (p *Postgres) ListAttributes(ctx context.Context, tenantID string) ([]Attribute, error) {
	return p.loadAttributes(ctx, tenantID, "")
}

func (p *Postgres) DeleteAttribute(ctx context.Context, tenantID, name string) error {
	return p.exec1(ctx, `DELETE FROM extension_attributes WHERE tenant_id = $1 AND name = $2`, tenantID, name)
}
