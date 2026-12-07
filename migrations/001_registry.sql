-- Run once as owner of the dedicated configuration database.
BEGIN;

DO $$
BEGIN
    IF current_database() <> 'trassir_mcp' OR current_user = 'trassir_mcp' THEN
        RAISE EXCEPTION 'Use the owner of the dedicated trassir_mcp database';
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_roles
        WHERE rolname = 'trassir_mcp' AND rolcanlogin
          AND NOT (rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls)
    ) OR EXISTS (
        SELECT 1 FROM pg_catalog.pg_auth_members
        WHERE member = 'trassir_mcp'::regrole
    ) OR EXISTS (
        SELECT 1 FROM pg_catalog.pg_database
        WHERE datname = current_database() AND datdba = 'trassir_mcp'::regrole
    ) THEN
        RAISE EXCEPTION 'trassir_mcp must be an unprivileged login without role memberships or ownership of this database';
    END IF;
END $$;

REVOKE ALL ON DATABASE trassir_mcp FROM PUBLIC;
GRANT CONNECT ON DATABASE trassir_mcp TO trassir_mcp;
REVOKE ALL ON SCHEMA public FROM PUBLIC;

CREATE SCHEMA mcp_registry;
REVOKE ALL ON SCHEMA mcp_registry FROM PUBLIC;

CREATE TABLE mcp_registry.settings (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    log_level text NOT NULL DEFAULT 'info'
        CHECK (log_level IN ('error', 'warn', 'info', 'debug', 'trace'))
);
INSERT INTO mcp_registry.settings DEFAULT VALUES;

CREATE TABLE mcp_registry.servers (
    id text PRIMARY KEY CHECK (id ~ '^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$'),
    name text NOT NULL CHECK (btrim(name) <> ''),
    url text NOT NULL CHECK (url LIKE 'https://%'),
    username text NOT NULL CHECK (btrim(username) <> ''),
    password text NOT NULL CHECK (password <> ''),
    sdk_password text CHECK (sdk_password <> ''),
    ca_pem text CHECK (btrim(ca_pem) <> ''),
    read_only boolean NOT NULL DEFAULT true,
    screenshot_profile text NOT NULL DEFAULT 'dssl_query'
        CHECK (screenshot_profile IN ('dssl_query', 'legacy_path', 'v2_bearer')),
    enabled boolean NOT NULL DEFAULT true
);

CREATE VIEW mcp_registry.enabled_servers WITH (security_barrier = true) AS
    SELECT id, name, url, username, password, sdk_password, ca_pem, read_only, screenshot_profile
    FROM mcp_registry.servers
    WHERE enabled;

REVOKE ALL ON ALL TABLES IN SCHEMA mcp_registry FROM PUBLIC;
GRANT USAGE ON SCHEMA mcp_registry TO trassir_mcp;
GRANT SELECT ON mcp_registry.settings, mcp_registry.enabled_servers TO trassir_mcp;

ALTER ROLE trassir_mcp IN DATABASE trassir_mcp SET default_transaction_read_only = on;
ALTER ROLE trassir_mcp IN DATABASE trassir_mcp SET statement_timeout = '3s';

COMMIT;
