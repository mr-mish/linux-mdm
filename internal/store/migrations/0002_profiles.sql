-- Profiles group declarations and carry an enforcement level.
CREATE TABLE profiles (
    tenant_id    text NOT NULL REFERENCES tenants(id),
    name         text NOT NULL,
    enforcement  text NOT NULL CHECK (enforcement IN ('report', 'remediate')),
    updated_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, name)
);

-- Declarations belong to exactly one profile. Versions are monotonic per
-- identifier and survive the declaration moving between profiles.
CREATE TABLE declarations (
    tenant_id     text NOT NULL REFERENCES tenants(id),
    identifier    text NOT NULL,
    profile_name  text NOT NULL,
    type          text NOT NULL,
    version       bigint NOT NULL,
    payload       jsonb NOT NULL,
    server_token  text NOT NULL,
    updated_at    timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, identifier),
    FOREIGN KEY (tenant_id, profile_name) REFERENCES profiles (tenant_id, name) ON DELETE CASCADE
);

-- Highest version ever issued per identifier, so deleting and re-adding a
-- declaration never reuses a version number.
CREATE TABLE declaration_versions (
    tenant_id   text NOT NULL REFERENCES tenants(id),
    identifier  text NOT NULL,
    version     bigint NOT NULL,
    PRIMARY KEY (tenant_id, identifier)
);

-- target is a device ID or the literal 'all'.
CREATE TABLE assignments (
    tenant_id     text NOT NULL,
    profile_name  text NOT NULL,
    target        text NOT NULL,
    PRIMARY KEY (tenant_id, profile_name, target),
    FOREIGN KEY (tenant_id, profile_name) REFERENCES profiles (tenant_id, name) ON DELETE CASCADE
);

-- Per-declaration status reported by each device.
CREATE TABLE device_declaration_status (
    device_id   text NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    identifier  text NOT NULL,
    version     bigint NOT NULL,
    state       text NOT NULL,
    reason      text NOT NULL DEFAULT '',
    updated_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (device_id, identifier)
);

-- Inventory: typed status items reported by each device.
CREATE TABLE device_status_items (
    device_id   text NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    key         text NOT NULL,
    value       jsonb NOT NULL,
    updated_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (device_id, key)
);
