-- Users and user groups: the tenant's directory, kept by hand in the
-- console or provisioned by an identity provider over SCIM. A user or
-- group with a role can sign in to the console.
CREATE TABLE users (
    tenant_id      text NOT NULL REFERENCES tenants(id),
    id             text NOT NULL,
    user_name      text NOT NULL,
    external_id    text NOT NULL DEFAULT '',
    given_name     text NOT NULL DEFAULT '',
    family_name    text NOT NULL DEFAULT '',
    display_name   text NOT NULL DEFAULT '',
    email          text NOT NULL DEFAULT '',
    department     text NOT NULL DEFAULT '',
    title          text NOT NULL DEFAULT '',
    active         boolean NOT NULL DEFAULT true,
    role           text NOT NULL DEFAULT '' CHECK (role IN ('', 'viewer', 'operator', 'admin')),
    source         text NOT NULL DEFAULT 'local' CHECK (source IN ('local', 'scim')),
    password_hash  text NOT NULL DEFAULT '',
    created_at     timestamptz NOT NULL DEFAULT now(),
    updated_at     timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id)
);
CREATE UNIQUE INDEX users_user_name_idx ON users (tenant_id, lower(user_name));

CREATE TABLE user_groups (
    tenant_id     text NOT NULL REFERENCES tenants(id),
    id            text NOT NULL,
    display_name  text NOT NULL,
    external_id   text NOT NULL DEFAULT '',
    role          text NOT NULL DEFAULT '' CHECK (role IN ('', 'viewer', 'operator', 'admin')),
    source        text NOT NULL DEFAULT 'local' CHECK (source IN ('local', 'scim')),
    created_at    timestamptz NOT NULL DEFAULT now(),
    updated_at    timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id)
);
CREATE UNIQUE INDEX user_groups_display_name_idx ON user_groups (tenant_id, lower(display_name));

CREATE TABLE user_group_members (
    tenant_id  text NOT NULL,
    group_id   text NOT NULL,
    user_id    text NOT NULL,
    PRIMARY KEY (tenant_id, group_id, user_id),
    FOREIGN KEY (tenant_id, group_id) REFERENCES user_groups (tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, user_id) REFERENCES users (tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX user_group_members_user_idx ON user_group_members (tenant_id, user_id);

-- Console sign-in sessions. Only the SHA-256 of the session token is kept.
CREATE TABLE console_sessions (
    token_hash  bytea PRIMARY KEY,
    tenant_id   text NOT NULL,
    user_id     text NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    expires_at  timestamptz NOT NULL,
    FOREIGN KEY (tenant_id, user_id) REFERENCES users (tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX console_sessions_user_idx ON console_sessions (tenant_id, user_id);

-- Long-lived tokens for machine clients, such as an identity provider's
-- SCIM client. Only the SHA-256 is kept.
CREATE TABLE api_tokens (
    tenant_id     text NOT NULL REFERENCES tenants(id),
    id            text NOT NULL,
    kind          text NOT NULL CHECK (kind IN ('scim')),
    label         text NOT NULL DEFAULT '',
    token_hash    bytea NOT NULL UNIQUE,
    created_at    timestamptz NOT NULL DEFAULT now(),
    last_used_at  timestamptz,
    PRIMARY KEY (tenant_id, id)
);

-- The user a device is assigned to (its owner).
CREATE TABLE device_users (
    device_id  text PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
    tenant_id  text NOT NULL,
    user_id    text NOT NULL,
    FOREIGN KEY (tenant_id, user_id) REFERENCES users (tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX device_users_user_idx ON device_users (tenant_id, user_id);
