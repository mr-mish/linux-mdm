package store

import (
	"context"
	"errors"
	"sort"
	"time"

	"github.com/jackc/pgx/v5"
)

// Remote actions.
const (
	ActionLock     = "lock"
	ActionReenroll = "reenroll"
	ActionRetire   = "retire"
	// ActionLostMode turns Lost mode on: the agent keeps every session
	// locked and shows a message until ActionClearLostMode.
	ActionLostMode      = "lost_mode"
	ActionClearLostMode = "clear_lost_mode"
	// ActionUpdateAgent installs the server's agent package (Command.Version).
	ActionUpdateAgent = "update_agent"
)

// Command states.
const (
	CmdPending   = "pending"
	CmdSent      = "sent"
	CmdSucceeded = "succeeded"
	CmdFailed    = "failed"
	CmdCancelled = "cancelled"
)

// Command is a remote action queued for a device.
type Command struct {
	ID       string `json:"id"`
	TenantID string `json:"tenant_id"`
	DeviceID string `json:"device_id"`
	Action   string `json:"action"`
	// Version is the agent version an update_agent command installs.
	Version   string    `json:"version,omitempty"`
	State     string    `json:"state"`
	Detail    string    `json:"detail,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// Open reports whether the command still waits for the device.
func (c *Command) Open() bool { return c.State == CmdPending || c.State == CmdSent }

// --- memory ---

func (m *Memory) cmds() map[string]*Command {
	if m.commands == nil {
		m.commands = map[string]*Command{}
	}
	return m.commands
}

func (m *Memory) CreateCommand(_ context.Context, c *Command) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.devices[c.DeviceID]; !ok {
		return ErrNotFound
	}
	now := m.now()
	cp := *c
	cp.CreatedAt, cp.UpdatedAt = now, now
	if cp.State == "" {
		cp.State = CmdPending
	}
	m.cmds()[cp.ID] = &cp
	*c = cp
	return nil
}

func (m *Memory) GetCommand(_ context.Context, id string) (*Command, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.cmds()[id]
	if !ok {
		return nil, ErrNotFound
	}
	cp := *c
	return &cp, nil
}

func (m *Memory) ListCommands(_ context.Context, deviceID string, openOnly bool) ([]Command, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []Command
	for _, c := range m.cmds() {
		if c.DeviceID == deviceID && (!openOnly || c.Open()) {
			out = append(out, *c)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out, nil
}

func (m *Memory) UpdateCommand(_ context.Context, id, state, detail string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.cmds()[id]
	if !ok {
		return ErrNotFound
	}
	if reopens(c.State, state) {
		return nil
	}
	c.State, c.Detail, c.UpdatedAt = state, detail, m.now()
	return nil
}

// reopens reports whether a change would move a finished command back to
// pending or sent. That happens when the agent's result arrives before the
// server records that it sent the command; the result must win.
func reopens(from, to string) bool {
	open := func(s string) bool { return s == CmdPending || s == CmdSent }
	return open(to) && !open(from)
}

func (m *Memory) SetDeviceCert(_ context.Context, id, serial string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.devices[id]
	if !ok {
		return ErrNotFound
	}
	d.CertSerial = serial
	return nil
}

func (m *Memory) RetireDevice(_ context.Context, id string, at time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.devices[id]
	if !ok {
		return ErrNotFound
	}
	if d.RetiredAt == nil {
		d.RetiredAt = &at
	}
	if d.RevokedAt == nil {
		d.RevokedAt = &at
	}
	return nil
}

// --- postgres ---

const commandCols = `id, tenant_id, device_id, action, version, state, detail, created_at, updated_at`

func scanCommand(row pgx.Row) (*Command, error) {
	var c Command
	err := row.Scan(&c.ID, &c.TenantID, &c.DeviceID, &c.Action, &c.Version, &c.State, &c.Detail, &c.CreatedAt, &c.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return &c, err
}

func (p *Postgres) CreateCommand(ctx context.Context, c *Command) error {
	if c.State == "" {
		c.State = CmdPending
	}
	got, err := scanCommand(p.Pool.QueryRow(ctx, `
		INSERT INTO device_commands (id, tenant_id, device_id, action, version, state) VALUES ($1, $2, $3, $4, $5, $6)
		RETURNING `+commandCols, c.ID, c.TenantID, c.DeviceID, c.Action, c.Version, c.State))
	if err != nil {
		var se interface{ SQLState() string }
		if errors.As(err, &se) && se.SQLState() == "23503" {
			return ErrNotFound
		}
		return err
	}
	*c = *got
	return nil
}

func (p *Postgres) GetCommand(ctx context.Context, id string) (*Command, error) {
	return scanCommand(p.Pool.QueryRow(ctx, `SELECT `+commandCols+` FROM device_commands WHERE id = $1`, id))
}

func (p *Postgres) ListCommands(ctx context.Context, deviceID string, openOnly bool) ([]Command, error) {
	rows, err := p.Pool.Query(ctx, `SELECT `+commandCols+` FROM device_commands
		WHERE device_id = $1 AND (NOT $2 OR state IN ('pending', 'sent')) ORDER BY created_at, id`, deviceID, openOnly)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Command
	for rows.Next() {
		c, err := scanCommand(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *c)
	}
	return out, rows.Err()
}

func (p *Postgres) UpdateCommand(ctx context.Context, id, state, detail string) error {
	if state == CmdPending || state == CmdSent {
		// Never reopen a finished command (see reopens).
		_, err := p.Pool.Exec(ctx, `UPDATE device_commands SET state = $2, detail = $3, updated_at = now() WHERE id = $1 AND state IN ('pending', 'sent')`, id, state, detail)
		return err
	}
	return p.exec1(ctx, `UPDATE device_commands SET state = $2, detail = $3, updated_at = now() WHERE id = $1`, id, state, detail)
}

func (p *Postgres) SetDeviceCert(ctx context.Context, id, serial string) error {
	return p.exec1(ctx, `UPDATE devices SET cert_serial = $2 WHERE id = $1`, id, serial)
}

func (p *Postgres) RetireDevice(ctx context.Context, id string, at time.Time) error {
	return p.exec1(ctx, `UPDATE devices SET retired_at = COALESCE(retired_at, $2), revoked_at = COALESCE(revoked_at, $2) WHERE id = $1`, id, at)
}
