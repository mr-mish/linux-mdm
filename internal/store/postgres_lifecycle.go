package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

func (p *Postgres) ListAuditFor(ctx context.Context, tenantID string, f AuditFilter) ([]AuditEntry, error) {
	if f.Limit <= 0 {
		f.Limit = 200
	}
	targets := f.Targets
	if targets == nil {
		targets = []string{}
	}
	rows, err := p.Pool.Query(ctx, `
		SELECT tenant_id, at, actor, action, target, detail FROM audit_log
		WHERE tenant_id = $1 AND (target = ANY($2) OR ($3 <> '' AND (detail->>'user_id' = $3 OR detail->>'previous_user_id' = $3)))
		ORDER BY id DESC LIMIT $4`, tenantID, targets, f.UserID, f.Limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AuditEntry{}
	for rows.Next() {
		var e AuditEntry
		if err := rows.Scan(&e.TenantID, &e.At, &e.Actor, &e.Action, &e.Target, &e.Detail); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func (p *Postgres) SetDeviceDetails(ctx context.Context, id, ownership, assetTag string) error {
	return p.exec1(ctx, `UPDATE devices SET ownership = $2, asset_tag = $3 WHERE id = $1`, id, ownership, assetTag)
}

func (p *Postgres) SetLostMode(ctx context.Context, id string, at *time.Time, message, phone string) error {
	if at == nil {
		message, phone = "", ""
	}
	return p.exec1(ctx, `UPDATE devices SET lost_at = $2, lost_message = $3, lost_phone = $4 WHERE id = $1`, id, at, message, phone)
}

func (p *Postgres) SetDeviceReview(ctx context.Context, id, reason string) error {
	return p.exec1(ctx, `UPDATE devices SET review_reason = $2 WHERE id = $1`, id, reason)
}

func (p *Postgres) SetReplacedBy(ctx context.Context, id, newID string) error {
	return p.exec1(ctx, `UPDATE devices SET replaced_by = $2 WHERE id = $1`, id, newID)
}

func (p *Postgres) SetDevicePrestage(ctx context.Context, id, prestageID string) error {
	return p.exec1(ctx, `UPDATE devices SET prestage_id = $2 WHERE id = $1`, id, prestageID)
}

func (p *Postgres) DeleteDevice(ctx context.Context, id string) error {
	tx, err := p.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	// Tables without a foreign key to devices.
	if _, err := tx.Exec(ctx, `DELETE FROM policy_flushes WHERE device_id = $1`, id); err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, `DELETE FROM devices WHERE id = $1`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return tx.Commit(ctx)
}

const prestageCols = `tenant_id, id, serial, machine_id, hostname, user_id, ownership, asset_tag, groups, note, created_at, claimed_by, claimed_at`

func scanPrestage(row pgx.Row) (*Prestage, error) {
	var x Prestage
	err := row.Scan(&x.TenantID, &x.ID, &x.Serial, &x.MachineID, &x.Hostname, &x.UserID, &x.Ownership, &x.AssetTag, &x.Groups, &x.Note, &x.CreatedAt, &x.ClaimedBy, &x.ClaimedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if x.Groups == nil {
		x.Groups = []string{}
	}
	return &x, err
}

func (p *Postgres) CreatePrestage(ctx context.Context, x *Prestage) error {
	if x.Groups == nil {
		x.Groups = []string{}
	}
	got, err := scanPrestage(p.Pool.QueryRow(ctx, `
		INSERT INTO prestaged_devices (tenant_id, id, serial, machine_id, hostname, user_id, ownership, asset_tag, groups, note)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) RETURNING `+prestageCols,
		x.TenantID, x.ID, x.Serial, x.MachineID, x.Hostname, x.UserID, x.Ownership, x.AssetTag, x.Groups, x.Note))
	if isUnique(err) {
		return ErrConflict
	}
	if err != nil {
		return err
	}
	*x = *got
	return nil
}

func (p *Postgres) UpdatePrestage(ctx context.Context, x *Prestage) error {
	if x.Groups == nil {
		x.Groups = []string{}
	}
	got, err := scanPrestage(p.Pool.QueryRow(ctx, `
		UPDATE prestaged_devices SET serial = $3, machine_id = $4, hostname = $5, user_id = $6, ownership = $7, asset_tag = $8, groups = $9, note = $10
		WHERE tenant_id = $1 AND id = $2 RETURNING `+prestageCols,
		x.TenantID, x.ID, x.Serial, x.MachineID, x.Hostname, x.UserID, x.Ownership, x.AssetTag, x.Groups, x.Note))
	if err != nil {
		return err
	}
	*x = *got
	return nil
}

func (p *Postgres) GetPrestage(ctx context.Context, tenantID, id string) (*Prestage, error) {
	return scanPrestage(p.Pool.QueryRow(ctx, `SELECT `+prestageCols+` FROM prestaged_devices WHERE tenant_id = $1 AND id = $2`, tenantID, id))
}

func (p *Postgres) ListPrestages(ctx context.Context, tenantID string) ([]Prestage, error) {
	rows, err := p.Pool.Query(ctx, `SELECT `+prestageCols+` FROM prestaged_devices WHERE tenant_id = $1 ORDER BY created_at, id`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Prestage{}
	for rows.Next() {
		x, err := scanPrestage(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *x)
	}
	return out, rows.Err()
}

func (p *Postgres) DeletePrestage(ctx context.Context, tenantID, id string) error {
	return p.exec1(ctx, `DELETE FROM prestaged_devices WHERE tenant_id = $1 AND id = $2`, tenantID, id)
}

func (p *Postgres) ClaimPrestage(ctx context.Context, tenantID, id, deviceID string, at time.Time) error {
	tag, err := p.Pool.Exec(ctx, `UPDATE prestaged_devices SET claimed_by = $3, claimed_at = $4 WHERE tenant_id = $1 AND id = $2 AND claimed_by = ''`,
		tenantID, id, deviceID, at)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		if _, err := p.GetPrestage(ctx, tenantID, id); err != nil {
			return err
		}
		return ErrConflict
	}
	return nil
}

func (p *Postgres) CreateInvite(ctx context.Context, inv *Invite) error {
	tx, err := p.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `DELETE FROM user_invites WHERE tenant_id = $1 AND user_id = $2`, inv.TenantID, inv.UserID); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO user_invites (token_hash, tenant_id, user_id, expires_at) VALUES ($1, $2, $3, $4)`,
		inv.TokenHash, inv.TenantID, inv.UserID, inv.ExpiresAt); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (p *Postgres) UseInvite(ctx context.Context, hash []byte, now time.Time) (*Invite, error) {
	inv := Invite{TokenHash: hash}
	err := p.Pool.QueryRow(ctx, `DELETE FROM user_invites WHERE token_hash = $1 AND expires_at > $2 RETURNING tenant_id, user_id, expires_at`, hash, now).
		Scan(&inv.TenantID, &inv.UserID, &inv.ExpiresAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return &inv, err
}
