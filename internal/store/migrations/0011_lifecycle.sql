-- User and device lifecycles: device ownership, Lost mode, review flags,
-- re-enrollment links and pre-staging; user states and invites.
ALTER TABLE devices
    ADD COLUMN serial        text NOT NULL DEFAULT '',
    ADD COLUMN ownership     text NOT NULL DEFAULT 'company' CHECK (ownership IN ('company', 'personal', 'shared')),
    ADD COLUMN asset_tag     text NOT NULL DEFAULT '',
    ADD COLUMN lost_at       timestamptz,
    ADD COLUMN lost_message  text NOT NULL DEFAULT '',
    ADD COLUMN lost_phone    text NOT NULL DEFAULT '',
    ADD COLUMN review_reason text NOT NULL DEFAULT '',
    ADD COLUMN replaced_by   text NOT NULL DEFAULT '',
    ADD COLUMN prestage_id   text NOT NULL DEFAULT '';
CREATE INDEX devices_machine_id_idx ON devices (tenant_id, machine_id) WHERE machine_id <> '';

ALTER TABLE users
    ADD COLUMN state            text NOT NULL DEFAULT 'active' CHECK (state IN ('invited', 'active', 'suspended', 'deprovisioned')),
    ADD COLUMN deprovisioned_at timestamptz,
    ADD COLUMN idp_deleted      boolean NOT NULL DEFAULT false;
-- Inactive users so far: SCIM deactivation means the person left; a
-- console user switched off by hand is suspended.
UPDATE users SET state = CASE WHEN source = 'scim' THEN 'deprovisioned' ELSE 'suspended' END,
                 deprovisioned_at = CASE WHEN source = 'scim' THEN updated_at END
WHERE NOT active;

CREATE TABLE prestaged_devices (
    tenant_id   text NOT NULL REFERENCES tenants(id),
    id          text NOT NULL,
    serial      text NOT NULL DEFAULT '',
    machine_id  text NOT NULL DEFAULT '',
    hostname    text NOT NULL DEFAULT '',
    user_id     text NOT NULL DEFAULT '',
    ownership   text NOT NULL DEFAULT 'company' CHECK (ownership IN ('company', 'personal', 'shared')),
    asset_tag   text NOT NULL DEFAULT '',
    groups      text[] NOT NULL DEFAULT '{}',
    note        text NOT NULL DEFAULT '',
    created_at  timestamptz NOT NULL DEFAULT now(),
    claimed_by  text NOT NULL DEFAULT '',
    claimed_at  timestamptz,
    PRIMARY KEY (tenant_id, id)
);

-- One-time links for a user to set their console password.
CREATE TABLE user_invites (
    token_hash  bytea PRIMARY KEY,
    tenant_id   text NOT NULL,
    user_id     text NOT NULL,
    expires_at  timestamptz NOT NULL,
    FOREIGN KEY (tenant_id, user_id) REFERENCES users (tenant_id, id) ON DELETE CASCADE
);

-- Device and user timelines read the audit log by target.
CREATE INDEX audit_log_target_idx ON audit_log (tenant_id, target, id DESC);

-- Lost mode is a remote action.
ALTER TABLE device_commands DROP CONSTRAINT IF EXISTS device_commands_action_check;
ALTER TABLE device_commands ADD CONSTRAINT device_commands_action_check
    CHECK (action IN ('lock', 'reenroll', 'retire', 'update_agent', 'lost_mode', 'clear_lost_mode'));
