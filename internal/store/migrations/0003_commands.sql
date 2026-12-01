-- Remote actions (lock, re-enroll, retire). Queued until the device is
-- online, then delivered as signed commands.
CREATE TABLE device_commands (
    id          text PRIMARY KEY,
    tenant_id   text NOT NULL REFERENCES tenants(id),
    device_id   text NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    action      text NOT NULL CHECK (action IN ('lock', 'reenroll', 'retire')),
    state       text NOT NULL CHECK (state IN ('pending', 'sent', 'succeeded', 'failed', 'cancelled')),
    detail      text NOT NULL DEFAULT '',
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX device_commands_device_idx ON device_commands (device_id, created_at DESC);

ALTER TABLE devices ADD COLUMN retired_at timestamptz;
