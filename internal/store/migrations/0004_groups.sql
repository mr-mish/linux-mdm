-- Scope: a profile assignment is either a target or an exclusion.
-- target is a device ID, 'all', or 'group:<name>'.
ALTER TABLE assignments ADD COLUMN kind text NOT NULL DEFAULT 'target' CHECK (kind IN ('target', 'exclusion'));
ALTER TABLE assignments DROP CONSTRAINT assignments_pkey;
ALTER TABLE assignments ADD PRIMARY KEY (tenant_id, profile_name, kind, target);

-- Device groups. Static groups list their members; smart groups hold
-- criteria and the server keeps their members up to date.
CREATE TABLE device_groups (
    tenant_id    text NOT NULL REFERENCES tenants(id),
    name         text NOT NULL,
    description  text NOT NULL DEFAULT '',
    smart        boolean NOT NULL,
    criteria     jsonb NOT NULL DEFAULT '[]',
    updated_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, name)
);

CREATE TABLE device_group_members (
    tenant_id   text NOT NULL,
    group_name  text NOT NULL,
    device_id   text NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    PRIMARY KEY (tenant_id, group_name, device_id),
    FOREIGN KEY (tenant_id, group_name) REFERENCES device_groups (tenant_id, name) ON DELETE CASCADE
);
CREATE INDEX device_group_members_device_idx ON device_group_members (device_id);

-- Extension attributes: admin-defined inventory fields. Script attributes
-- run on devices; text and pop-up values are set by an admin and stored
-- as status items under "ea.<name>".
CREATE TABLE extension_attributes (
    tenant_id    text NOT NULL REFERENCES tenants(id),
    name         text NOT NULL,
    description  text NOT NULL DEFAULT '',
    data_type    text NOT NULL CHECK (data_type IN ('string', 'integer', 'date')),
    input_type   text NOT NULL CHECK (input_type IN ('script', 'text', 'popup')),
    script       text NOT NULL DEFAULT '',
    choices      jsonb NOT NULL DEFAULT '[]',
    enabled      boolean NOT NULL DEFAULT true,
    updated_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, name)
);
