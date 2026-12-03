-- Script library. Policies reference scripts by name.
CREATE TABLE scripts (
    tenant_id        text NOT NULL REFERENCES tenants(id),
    name             text NOT NULL,
    category         text NOT NULL DEFAULT '',
    notes            text NOT NULL DEFAULT '',
    body             text NOT NULL,
    parameters       jsonb NOT NULL DEFAULT '[]',
    timeout_seconds  integer NOT NULL DEFAULT 0,
    os_ids           jsonb NOT NULL DEFAULT '[]',
    updated_at       timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, name)
);

-- Policies: triggers, frequency, scope and payloads. The whole policy
-- is one JSON document; version only goes up.
CREATE TABLE policies (
    tenant_id   text NOT NULL REFERENCES tenants(id),
    name        text NOT NULL,
    doc         jsonb NOT NULL,
    version     bigint NOT NULL,
    updated_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, name)
);

-- Highest version each policy name ever had, so a policy deleted and
-- created again never goes back to a version devices have seen.
CREATE TABLE policy_versions (
    tenant_id  text NOT NULL REFERENCES tenants(id),
    name       text NOT NULL,
    version    bigint NOT NULL,
    PRIMARY KEY (tenant_id, name)
);

CREATE TABLE policy_runs (
    id           bigserial PRIMARY KEY,
    tenant_id    text NOT NULL REFERENCES tenants(id),
    device_id    text NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    policy       text NOT NULL,
    version      bigint NOT NULL,
    trigger      text NOT NULL,
    username     text NOT NULL DEFAULT '',
    status       text NOT NULL,
    output       text NOT NULL DEFAULT '',
    started_at   timestamptz NOT NULL,
    finished_at  timestamptz NOT NULL
);
CREATE INDEX policy_runs_device_idx ON policy_runs (device_id, id DESC);
CREATE INDEX policy_runs_policy_idx ON policy_runs (tenant_id, policy, id DESC);

-- Flushes reset run history; device_id '' means every device.
CREATE TABLE policy_flushes (
    tenant_id  text NOT NULL REFERENCES tenants(id),
    policy     text NOT NULL,
    device_id  text NOT NULL,
    at         timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, policy, device_id)
);
