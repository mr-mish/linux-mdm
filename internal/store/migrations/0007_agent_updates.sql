-- Agent self-update: a new remote action and the version it installs.
-- Server settings (such as automatic agent updates) live in server_meta.
ALTER TABLE device_commands DROP CONSTRAINT IF EXISTS device_commands_action_check;
ALTER TABLE device_commands ADD CONSTRAINT device_commands_action_check
    CHECK (action IN ('lock', 'reenroll', 'retire', 'update_agent'));
ALTER TABLE device_commands ADD COLUMN version text NOT NULL DEFAULT '';
