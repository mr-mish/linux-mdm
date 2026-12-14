package store

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"sort"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed migrations/*.sql
var migrations embed.FS

// Postgres is the production Store.
type Postgres struct {
	Pool *pgxpool.Pool
}

// OpenPostgres connects and applies pending migrations.
func OpenPostgres(ctx context.Context, url string) (*Postgres, error) {
	pool, err := pgxpool.New(ctx, url)
	if err != nil {
		return nil, err
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("connect to postgres: %w", err)
	}
	p := &Postgres{Pool: pool}
	if err := p.migrate(ctx); err != nil {
		pool.Close()
		return nil, err
	}
	return p, nil
}

func (p *Postgres) migrate(ctx context.Context) error {
	tx, err := p.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	// Serialize concurrent server starts.
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(724100)`); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (name text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())`); err != nil {
		return err
	}
	names, err := fs.Glob(migrations, "migrations/*.sql")
	if err != nil {
		return err
	}
	sort.Strings(names)
	for _, name := range names {
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM schema_migrations WHERE name = $1)`, name).Scan(&exists); err != nil {
			return err
		}
		if exists {
			continue
		}
		sql, err := migrations.ReadFile(name)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, string(sql)); err != nil {
			return fmt.Errorf("migration %s: %w", name, err)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO schema_migrations (name) VALUES ($1)`, name); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

func (p *Postgres) Close() { p.Pool.Close() }

func (p *Postgres) InstallID(ctx context.Context) (string, error) {
	var id string
	err := p.Pool.QueryRow(ctx, `SELECT value FROM server_meta WHERE key = 'install_id'`).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	return id, err
}

func (p *Postgres) SetInstallID(ctx context.Context, id string) error {
	_, err := p.Pool.Exec(ctx, `INSERT INTO server_meta (key, value) VALUES ('install_id', $1) ON CONFLICT (key) DO NOTHING`, id)
	return err
}

// Settings share server_meta with install_id under a "setting." prefix.
func (p *Postgres) Setting(ctx context.Context, key string) (string, error) {
	var v string
	err := p.Pool.QueryRow(ctx, `SELECT value FROM server_meta WHERE key = $1`, "setting."+key).Scan(&v)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	return v, err
}

func (p *Postgres) PutSetting(ctx context.Context, key, value string) error {
	_, err := p.Pool.Exec(ctx, `INSERT INTO server_meta (key, value) VALUES ($1, $2) ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value`, "setting."+key, value)
	return err
}

func (p *Postgres) EnsureTenant(ctx context.Context, id, name string) error {
	_, err := p.Pool.Exec(ctx, `INSERT INTO tenants (id, name) VALUES ($1, $2) ON CONFLICT (id) DO NOTHING`, id, name)
	return err
}

func (p *Postgres) CreateEnrollmentToken(ctx context.Context, tenantID string, tokenHash []byte, label string, expiresAt time.Time) error {
	_, err := p.Pool.Exec(ctx, `INSERT INTO enrollment_tokens (token_hash, tenant_id, label, expires_at) VALUES ($1, $2, $3, $4)`, tokenHash, tenantID, label, expiresAt)
	return err
}

func (p *Postgres) EnrollDevice(ctx context.Context, tokenHash []byte, d *Device) error {
	tx, err := p.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	var tenantID string
	err = tx.QueryRow(ctx, `
		UPDATE enrollment_tokens SET used_at = now(), device_id = $2
		WHERE token_hash = $1 AND used_at IS NULL AND expires_at > now()
		RETURNING tenant_id`, tokenHash, d.ID).Scan(&tenantID)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrTokenInvalid
	}
	if err != nil {
		return err
	}
	d.TenantID = tenantID
	err = tx.QueryRow(ctx, `
		INSERT INTO devices (id, tenant_id, hostname, os_id, os_version, os_pretty_name, kernel, arch, agent_version, machine_id, cert_serial, serial)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
		RETURNING enrolled_at, ownership`,
		d.ID, d.TenantID, d.Hostname, d.OSID, d.OSVersion, d.OSPretty, d.Kernel, d.Arch, d.AgentVersion, d.MachineID, d.CertSerial, d.Serial,
	).Scan(&d.EnrolledAt, &d.Ownership)
	if err != nil {
		return err
	}
	return tx.Commit(ctx)
}

const deviceCols = `id, tenant_id, hostname, os_id, os_version, os_pretty_name, kernel, arch, agent_version, machine_id, cert_serial, enrolled_at, last_seen_at, revoked_at, retired_at, crypto,
	serial, ownership, asset_tag, lost_at, lost_message, lost_phone, review_reason, replaced_by, prestage_id`

func scanDevice(row pgx.Row) (*Device, error) {
	var d Device
	err := row.Scan(&d.ID, &d.TenantID, &d.Hostname, &d.OSID, &d.OSVersion, &d.OSPretty, &d.Kernel, &d.Arch, &d.AgentVersion, &d.MachineID, &d.CertSerial, &d.EnrolledAt, &d.LastSeenAt, &d.RevokedAt, &d.RetiredAt, &d.Crypto,
		&d.Serial, &d.Ownership, &d.AssetTag, &d.LostAt, &d.LostMessage, &d.LostPhone, &d.ReviewReason, &d.ReplacedBy, &d.PrestageID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return &d, err
}

func (p *Postgres) GetDevice(ctx context.Context, id string) (*Device, error) {
	return scanDevice(p.Pool.QueryRow(ctx, `SELECT `+deviceCols+` FROM devices WHERE id = $1`, id))
}

func (p *Postgres) ListDevices(ctx context.Context, tenantID string) ([]Device, error) {
	rows, err := p.Pool.Query(ctx, `SELECT `+deviceCols+` FROM devices WHERE tenant_id = $1 ORDER BY enrolled_at`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Device
	for rows.Next() {
		d, err := scanDevice(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *d)
	}
	return out, rows.Err()
}

func (p *Postgres) exec1(ctx context.Context, sql string, args ...any) error {
	tag, err := p.Pool.Exec(ctx, sql, args...)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (p *Postgres) UpdateDeviceInfo(ctx context.Context, d *Device) error {
	return p.exec1(ctx, `UPDATE devices SET hostname=$2, os_id=$3, os_version=$4, os_pretty_name=$5, kernel=$6, arch=$7, agent_version=$8, machine_id=$9, crypto=$10,
		serial = CASE WHEN $11 = '' THEN serial ELSE $11 END WHERE id=$1`,
		d.ID, d.Hostname, d.OSID, d.OSVersion, d.OSPretty, d.Kernel, d.Arch, d.AgentVersion, d.MachineID, d.Crypto, d.Serial)
}

func (p *Postgres) TouchDevice(ctx context.Context, id string, at time.Time) error {
	return p.exec1(ctx, `UPDATE devices SET last_seen_at = $2 WHERE id = $1`, id, at)
}

func (p *Postgres) RevokeDevice(ctx context.Context, id string, at time.Time) error {
	return p.exec1(ctx, `UPDATE devices SET revoked_at = COALESCE(revoked_at, $2) WHERE id = $1`, id, at)
}

func (p *Postgres) AppendAudit(ctx context.Context, e AuditEntry) error {
	detail := e.Detail
	if len(detail) == 0 {
		detail = []byte("{}")
	}
	_, err := p.Pool.Exec(ctx, `INSERT INTO audit_log (tenant_id, actor, action, target, detail) VALUES ($1, $2, $3, $4, $5)`,
		e.TenantID, e.Actor, e.Action, e.Target, detail)
	return err
}

func (p *Postgres) ListAudit(ctx context.Context, tenantID string, limit int) ([]AuditEntry, error) {
	rows, err := p.Pool.Query(ctx, `SELECT tenant_id, at, actor, action, target, detail FROM audit_log WHERE tenant_id = $1 ORDER BY id DESC LIMIT $2`, tenantID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AuditEntry
	for rows.Next() {
		var e AuditEntry
		if err := rows.Scan(&e.TenantID, &e.At, &e.Actor, &e.Action, &e.Target, &e.Detail); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}
