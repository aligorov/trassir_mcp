-- Upgrade 001 as the registry owner, once. All changes become visible together.
BEGIN;
SET LOCAL search_path = pg_catalog;

ALTER TABLE mcp_registry.servers
    ADD COLUMN vms_build text CHECK (btrim(vms_build) <> ''),
    ADD COLUMN vms_platform text CHECK (btrim(vms_platform) <> '');

CREATE TABLE mcp_registry.policy_state (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    revision bigint NOT NULL DEFAULT 1 CHECK (revision > 0)
);
INSERT INTO mcp_registry.policy_state DEFAULT VALUES;

CREATE TABLE mcp_registry.subjects (
    subject_role name PRIMARY KEY,
    enabled boolean NOT NULL DEFAULT true
);
INSERT INTO mcp_registry.subjects (subject_role) VALUES ('trassir_mcp');

CREATE TABLE mcp_registry.operations (
    operation text PRIMARY KEY CHECK (operation ~ '^[a-z][a-z0-9_]*$'),
    default_enabled boolean NOT NULL DEFAULT false
);
INSERT INTO mcp_registry.operations (operation, default_enabled) VALUES
    ('list_servers', true), ('check_server_health', true), ('get_objects', true),
    ('list_channels', true), ('get_channel_info', true), ('get_screenshot', true),
    ('get_events', true),
    ('settings_get', false),
    ('events_poll', false), ('lpr_events_poll', false), ('pos_events_poll', false),
    ('channel_get_settings', false), ('ip_device_list', false), ('ip_device_drivers', false),
    ('user_list', false), ('user_get_details', false);

-- An explicit override takes precedence over the operation's baseline capability.
CREATE TABLE mcp_registry.server_capabilities (
    server_id text NOT NULL REFERENCES mcp_registry.servers(id) ON DELETE CASCADE ON UPDATE CASCADE,
    operation text NOT NULL REFERENCES mcp_registry.operations ON DELETE CASCADE,
    enabled boolean NOT NULL,
    PRIMARY KEY (server_id, operation)
);

CREATE TABLE mcp_registry.grants (
    subject_role name NOT NULL REFERENCES mcp_registry.subjects ON DELETE CASCADE,
    server_id text NOT NULL REFERENCES mcp_registry.servers(id) ON DELETE CASCADE ON UPDATE CASCADE,
    operation text NOT NULL REFERENCES mcp_registry.operations ON DELETE CASCADE,
    source_server_guid text CHECK (btrim(source_server_guid) <> ''),
    resource_guid text CHECK (btrim(resource_guid) <> ''),
    CHECK (source_server_guid IS NULL OR resource_guid IS NOT NULL),
    CHECK (resource_guid IS NULL OR operation IN ('list_channels', 'get_channel_info'))
);
-- NULL resource denotes the whole node. NULL source with a resource denotes a local channel.
CREATE UNIQUE INDEX grants_scope_key ON mcp_registry.grants
    (subject_role, server_id, operation, COALESCE(source_server_guid, ''), COALESCE(resource_guid, ''));

-- Only pre-existing nodes are migrated. A newly registered node starts with no grants.
INSERT INTO mcp_registry.grants (subject_role, server_id, operation)
    SELECT 'trassir_mcp', s.id, o.operation
    FROM mcp_registry.servers AS s CROSS JOIN mcp_registry.operations AS o
    WHERE o.default_enabled;

CREATE VIEW mcp_registry.policy_revision AS
    SELECT revision FROM mcp_registry.policy_state WHERE singleton;

CREATE VIEW mcp_registry.operation_grants WITH (security_barrier = true) AS
    SELECT g.server_id, g.operation, g.source_server_guid, g.resource_guid
    FROM mcp_registry.grants AS g
    JOIN mcp_registry.subjects AS u USING (subject_role)
    JOIN mcp_registry.servers AS s ON s.id = g.server_id
    JOIN mcp_registry.operations AS o USING (operation)
    LEFT JOIN mcp_registry.server_capabilities AS c
        ON c.server_id = g.server_id AND c.operation = g.operation
    WHERE u.subject_role = CURRENT_USER AND u.enabled AND s.enabled
      AND COALESCE(c.enabled, o.default_enabled);

-- Retain the original column names and types for the executor's credential projection.
CREATE OR REPLACE VIEW mcp_registry.enabled_servers WITH (security_barrier = true) AS
    SELECT s.id, s.name, s.url, s.username, s.password, s.sdk_password, s.ca_pem,
           s.read_only, s.screenshot_profile
    FROM mcp_registry.servers AS s
    WHERE s.enabled AND EXISTS (
        SELECT 1 FROM mcp_registry.operation_grants AS g WHERE g.server_id = s.id
    );

CREATE VIEW mcp_registry.public_servers WITH (security_barrier = true) AS
    SELECT s.id, s.name, s.url, s.read_only, s.vms_build, s.vms_platform
    FROM mcp_registry.servers AS s
    WHERE s.enabled AND EXISTS (
        SELECT 1 FROM mcp_registry.operation_grants AS g
        WHERE g.server_id = s.id AND g.operation = 'list_servers'
    );

-- Serialize revision changes on one row; rollback restores both the data and its revision.
CREATE FUNCTION mcp_registry.advance_policy_revision() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
    UPDATE mcp_registry.policy_state SET revision = revision + 1 WHERE singleton;
    IF NOT FOUND THEN RAISE EXCEPTION 'Missing registry policy revision'; END IF;
    RETURN NULL;
END $$;
REVOKE ALL ON FUNCTION mcp_registry.advance_policy_revision() FROM PUBLIC;

DO $$
DECLARE
    relation text;
BEGIN
    FOREACH relation IN ARRAY ARRAY[
        'settings', 'servers', 'subjects', 'operations', 'server_capabilities', 'grants'
    ] LOOP
        EXECUTE format(
            'CREATE TRIGGER advance_policy_revision AFTER INSERT OR UPDATE OR DELETE OR TRUNCATE '
            'ON mcp_registry.%I FOR EACH STATEMENT EXECUTE FUNCTION mcp_registry.advance_policy_revision()',
            relation);
    END LOOP;
END $$;

REVOKE ALL ON ALL TABLES IN SCHEMA mcp_registry FROM PUBLIC;
GRANT SELECT ON mcp_registry.policy_revision, mcp_registry.operation_grants,
                mcp_registry.public_servers TO trassir_mcp;
COMMIT;
