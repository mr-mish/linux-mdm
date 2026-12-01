-- Tenants. The demo runs a single "default" tenant, but every row is
-- tenant-scoped so row-level security can be switched on later.
CREATE TABLE tenants (
    id          text PRIMARY KEY,
    name        text NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now()
);

-- Single-use enrollment tokens. Only the SHA-256 of the token is stored.
CREATE TABLE enrollment_tokens (
    token_hash  bytea PRIMARY KEY,
    tenant_id   text NOT NULL REFERENCES tenants(id),
    label       text NOT NULL DEFAULT '',
    created_at  timestamptz NOT NULL DEFAULT now(),
    expires_at  timestamptz NOT NULL,
    used_at     timestamptz,
    device_id   text
);

CREATE TABLE devices (
    id             text PRIMARY KEY,
    tenant_id      text NOT NULL REFERENCES tenants(id),
    hostname       text NOT NULL,
    os_id          text NOT NULL DEFAULT '',
    os_version     text NOT NULL DEFAULT '',
    os_pretty_name text NOT NULL DEFAULT '',
    kernel         text NOT NULL DEFAULT '',
    arch           text NOT NULL DEFAULT '',
    agent_version  text NOT NULL DEFAULT '',
    machine_id     text NOT NULL DEFAULT '',
    cert_serial    text NOT NULL,
    enrolled_at    timestamptz NOT NULL DEFAULT now(),
    last_seen_at   timestamptz,
    revoked_at     timestamptz
);
CREATE INDEX devices_tenant_idx ON devices (tenant_id);

-- Append-only audit log of admin and enrollment actions.
CREATE TABLE audit_log (
    id          bigserial PRIMARY KEY,
    tenant_id   text NOT NULL REFERENCES tenants(id),
    at          timestamptz NOT NULL DEFAULT now(),
    actor       text NOT NULL,
    action      text NOT NULL,
    target      text NOT NULL DEFAULT '',
    detail      jsonb NOT NULL DEFAULT '{}'
);
CREATE INDEX audit_log_tenant_at_idx ON audit_log (tenant_id, at DESC);

-- The audit log is append-only.
CREATE FUNCTION audit_log_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'audit_log is append-only';
END $$;
CREATE TRIGGER audit_log_no_update BEFORE UPDATE OR DELETE ON audit_log
    FOR EACH ROW EXECUTE FUNCTION audit_log_immutable();
