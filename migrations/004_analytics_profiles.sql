-- Registry only: run once after 002. Journal 003 is independent.
BEGIN;
SET LOCAL search_path = pg_catalog;

INSERT INTO mcp_registry.operations(operation, default_enabled) VALUES
    ('pg_list_tables', false), ('pg_describe_table', false),
    ('pg_query_readonly', false), ('pg_search_analytics', false);

CREATE TABLE mcp_registry.analytics_profiles (
    server_id text NOT NULL REFERENCES mcp_registry.servers(id) ON DELETE CASCADE ON UPDATE CASCADE,
    module text NOT NULL DEFAULT 'events' CHECK (module = 'events'),
    socket_dir text NOT NULL CHECK (left(socket_dir, 1) = '/' AND socket_dir !~ '[[:cntrl:]]'),
    port integer NOT NULL DEFAULT 5432 CHECK (port BETWEEN 1 AND 65535),
    dbname text NOT NULL CHECK (dbname COLLATE "C" ~ '^[a-z][a-z0-9_]{0,62}$' AND dbname <> 'trassir_mcp'),
    vms_build text NOT NULL CHECK (btrim(vms_build) <> ''),
    adapter_version text NOT NULL DEFAULT 'events_v1' CHECK (adapter_version = 'events_v1'),
    enabled boolean NOT NULL DEFAULT false,
    PRIMARY KEY (server_id, module)
);
REVOKE ALL ON mcp_registry.analytics_profiles FROM PUBLIC;

-- Same policy predicate and compatibility rule feed credentials, discovery and exact tool authorizations.
CREATE OR REPLACE VIEW mcp_registry.operation_grants WITH (security_barrier = true) AS
    SELECT g.server_id, g.operation, g.source_server_guid, g.resource_guid
    FROM mcp_registry.grants AS g
    JOIN mcp_registry.subjects AS u USING (subject_role)
    JOIN mcp_registry.servers AS s ON s.id=g.server_id
    JOIN mcp_registry.operations AS o USING (operation)
    LEFT JOIN mcp_registry.server_capabilities AS c
        ON c.server_id=g.server_id AND c.operation=g.operation
    WHERE u.subject_role=CURRENT_USER AND u.enabled AND s.enabled
      AND COALESCE(c.enabled,o.default_enabled)
      AND (g.operation NOT IN ('pg_list_tables','pg_describe_table','pg_query_readonly','pg_search_analytics')
           OR EXISTS (
               SELECT 1 FROM mcp_registry.analytics_profiles AS p
               WHERE p.server_id=s.id AND p.module='events' AND p.enabled AND p.vms_build=s.vms_build
           ));

CREATE VIEW mcp_registry.analytics_sources WITH (security_barrier = true) AS
    SELECT p.server_id,p.module,p.socket_dir,p.port,p.dbname,p.vms_build,p.adapter_version
    FROM mcp_registry.analytics_profiles AS p
    JOIN mcp_registry.servers AS s ON s.id=p.server_id AND s.vms_build=p.vms_build
    WHERE p.enabled AND s.enabled AND EXISTS (
        SELECT 1 FROM mcp_registry.operation_grants AS g
        WHERE g.server_id=p.server_id AND g.resource_guid IS NULL
          AND g.operation IN ('pg_list_tables','pg_describe_table','pg_query_readonly','pg_search_analytics')
    );
REVOKE ALL ON mcp_registry.analytics_sources FROM PUBLIC;
GRANT SELECT ON mcp_registry.analytics_sources TO trassir_mcp;

CREATE TRIGGER analytics_profile_revision AFTER INSERT OR UPDATE OR DELETE OR TRUNCATE
    ON mcp_registry.analytics_profiles FOR EACH STATEMENT EXECUTE FUNCTION mcp_registry.advance_policy_revision();
COMMIT;
