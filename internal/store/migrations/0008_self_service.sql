-- Profiles offered in Self Service, and which devices installed them. A
-- Self Service profile only reaches the in-scope devices whose user
-- installed it.
CREATE TABLE self_service_profiles (
    tenant_id  text NOT NULL REFERENCES tenants(id),
    profile    text NOT NULL,
    doc        jsonb NOT NULL,
    PRIMARY KEY (tenant_id, profile),
    FOREIGN KEY (tenant_id, profile) REFERENCES profiles (tenant_id, name) ON DELETE CASCADE
);

CREATE TABLE self_service_installs (
    tenant_id     text NOT NULL REFERENCES tenants(id),
    device_id     text NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    profile       text NOT NULL,
    user_name     text NOT NULL DEFAULT '',
    installed_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, device_id, profile)
);
