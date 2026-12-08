-- MCP access tokens (per-server & per-action), full operation grants in Admin UI,
-- Telegram notifications (bot, group, topics, action rules, VMS alerts), and Admin users/sessions.
BEGIN;
SET LOCAL search_path = pg_catalog;

DO $$ BEGIN
    IF current_database() <> 'trassir_mcp'
       OR to_regclass('mcp_registry.grants') IS NULL
       OR to_regclass('mcp_admin.panel_state') IS NULL THEN
        RAISE EXCEPTION 'Apply after migrations 001, 002, and 005 as registry owner';
    END IF;
END $$;

-- 1. MCP Access Tokens -------------------------------------------------------------------

CREATE TABLE mcp_registry.mcp_tokens (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name text NOT NULL CHECK (btrim(name) <> '' AND octet_length(name) <= 128 AND name !~ '[[:cntrl:]]'),
    description text NOT NULL DEFAULT '' CHECK (octet_length(description) <= 512 AND description !~ '[[:cntrl:]]'),
    token_prefix text NOT NULL CHECK (btrim(token_prefix) <> '' AND octet_length(token_prefix) <= 32),
    token_digest bytea NOT NULL UNIQUE CHECK (octet_length(token_digest) = 32),
    enabled boolean NOT NULL DEFAULT true,
    read_only boolean NOT NULL DEFAULT false,
    all_servers boolean NOT NULL DEFAULT false,
    allowed_servers text[] NOT NULL DEFAULT '{}',
    all_operations boolean NOT NULL DEFAULT false,
    allowed_operations text[] NOT NULL DEFAULT '{}',
    expires_at timestamptz,
    created_by text NOT NULL DEFAULT 'system' CHECK (octet_length(created_by) <= 128 AND created_by !~ '[[:cntrl:]]'),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TRIGGER advance_policy_revision_mcp_tokens
    AFTER INSERT OR UPDATE OR DELETE OR TRUNCATE
    ON mcp_registry.mcp_tokens
    FOR EACH STATEMENT EXECUTE FUNCTION mcp_registry.advance_policy_revision();

CREATE VIEW mcp_registry.active_mcp_tokens WITH (security_barrier = true) AS
    SELECT id::text AS id, name, token_prefix, token_digest, read_only,
           all_servers, allowed_servers, all_operations, allowed_operations
    FROM mcp_registry.mcp_tokens
    WHERE enabled AND (expires_at IS NULL OR expires_at > clock_timestamp());

-- 2. Telegram Notification Settings & Routing Rules -------------------------------------

CREATE TABLE mcp_registry.telegram_settings (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    enabled boolean NOT NULL DEFAULT false,
    bot_token text CHECK (bot_token IS NULL OR (btrim(bot_token) <> '' AND octet_length(bot_token) <= 256 AND bot_token !~ '[[:cntrl:]\s]')),
    bot_token_hint text CHECK (bot_token_hint IS NULL OR octet_length(bot_token_hint) <= 64),
    default_chat_id text CHECK (default_chat_id IS NULL OR (btrim(default_chat_id) <> '' AND octet_length(default_chat_id) <= 128 AND default_chat_id !~ '[[:cntrl:]\s]')),
    default_thread_id bigint CHECK (default_thread_id IS NULL OR default_thread_id > 0),
    notify_on_success boolean NOT NULL DEFAULT true,
    notify_on_denied boolean NOT NULL DEFAULT true,
    notify_on_error boolean NOT NULL DEFAULT true,
    notify_vms_events boolean NOT NULL DEFAULT false,
    vms_event_types text[] NOT NULL DEFAULT ARRAY[
        'Login Failed, %1 from %2',
        'Login Successful, %1 from %2',
        'Health Turns Bad',
        'Signal Lost'
    ]::text[],
    vms_poll_interval_secs integer NOT NULL DEFAULT 15 CHECK (vms_poll_interval_secs BETWEEN 5 AND 300),
    vms_thread_id bigint CHECK (vms_thread_id IS NULL OR vms_thread_id > 0),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
INSERT INTO mcp_registry.telegram_settings DEFAULT VALUES;

CREATE TABLE mcp_registry.telegram_rules (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name text NOT NULL CHECK (btrim(name) <> '' AND octet_length(name) <= 128 AND name !~ '[[:cntrl:]]'),
    enabled boolean NOT NULL DEFAULT true,
    match_kind text NOT NULL CHECK (match_kind IN ('all','writes','reads','denied','error','category','operation')),
    categories text[] NOT NULL DEFAULT '{}',
    operations text[] NOT NULL DEFAULT '{}',
    match_servers text[] NOT NULL DEFAULT '{}',
    match_tokens text[] NOT NULL DEFAULT '{}',
    include_success boolean NOT NULL DEFAULT true,
    include_denied boolean NOT NULL DEFAULT true,
    include_errors boolean NOT NULL DEFAULT true,
    chat_id text CHECK (chat_id IS NULL OR (btrim(chat_id) <> '' AND octet_length(chat_id) <= 128 AND chat_id !~ '[[:cntrl:]\s]')),
    thread_id bigint CHECK (thread_id IS NULL OR thread_id >= 0),
    priority integer NOT NULL DEFAULT 100,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE VIEW mcp_registry.runtime_telegram_rules WITH (security_barrier = true) AS
    SELECT id::text AS id, name, enabled, match_kind, categories, operations,
           match_servers, match_tokens, include_success, include_denied,
           include_errors, chat_id, thread_id, priority
    FROM mcp_registry.telegram_rules
    ORDER BY priority ASC, created_at ASC;

CREATE TRIGGER advance_policy_revision_telegram_settings
    AFTER INSERT OR UPDATE OR DELETE OR TRUNCATE
    ON mcp_registry.telegram_settings
    FOR EACH STATEMENT EXECUTE FUNCTION mcp_registry.advance_policy_revision();

CREATE TRIGGER advance_policy_revision_telegram_rules
    AFTER INSERT OR UPDATE OR DELETE OR TRUNCATE
    ON mcp_registry.telegram_rules
    FOR EACH STATEMENT EXECUTE FUNCTION mcp_registry.advance_policy_revision();

REVOKE ALL ON mcp_registry.mcp_tokens, mcp_registry.active_mcp_tokens,
    mcp_registry.telegram_settings, mcp_registry.telegram_rules,
    mcp_registry.runtime_telegram_rules FROM PUBLIC;
GRANT SELECT ON mcp_registry.active_mcp_tokens, mcp_registry.telegram_settings,
    mcp_registry.runtime_telegram_rules TO trassir_mcp;

-- 3. Admin Users, Sessions & Admin/Telegram Audit Log -----------------------------------

CREATE TABLE mcp_admin.users (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    username text NOT NULL UNIQUE CHECK (username COLLATE "C" ~ '^[a-zA-Z0-9][a-zA-Z0-9._-]{1,63}$'),
    display_name text NOT NULL DEFAULT '' CHECK (octet_length(display_name) <= 128 AND display_name !~ '[[:cntrl:]]'),
    role text NOT NULL DEFAULT 'admin' CHECK (role IN ('superadmin','admin','viewer')),
    password_hash text NOT NULL CHECK (password_hash LIKE 'pbkdf2_sha256$%'),
    enabled boolean NOT NULL DEFAULT true,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    last_login_at timestamptz
);

CREATE TABLE mcp_admin.sessions (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id uuid NOT NULL REFERENCES mcp_admin.users(id) ON DELETE CASCADE,
    token_digest bytea NOT NULL UNIQUE CHECK (octet_length(token_digest) = 32),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    expires_at timestamptz NOT NULL,
    last_seen_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX admin_sessions_expires_idx ON mcp_admin.sessions(expires_at);

CREATE TABLE mcp_admin.audit_log (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    actor text NOT NULL CHECK (octet_length(actor) <= 128 AND actor !~ '[[:cntrl:]]'),
    category text NOT NULL CHECK (octet_length(category) <= 64 AND category !~ '[[:cntrl:]]'),
    action text NOT NULL CHECK (octet_length(action) <= 128 AND action !~ '[[:cntrl:]]'),
    target text NOT NULL DEFAULT '' CHECK (octet_length(target) <= 256 AND target !~ '[[:cntrl:]]'),
    status text NOT NULL DEFAULT 'ok' CHECK (status IN ('ok','denied','error')),
    details text NOT NULL DEFAULT '' CHECK (octet_length(details) <= 1024 AND details !~ '[[:cntrl:]]')
);

-- 4. Upgrade Server Functions to Cover All Operations -----------------------------------

CREATE FUNCTION mcp_admin.all_operations()
RETURNS TABLE(operation text, default_enabled boolean)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT o.operation, o.default_enabled
    FROM mcp_registry.operations o
    ORDER BY o.operation
$$;

CREATE OR REPLACE FUNCTION mcp_admin.list_servers()
RETURNS TABLE(id text,name text,url text,username text,enabled boolean,read_only boolean,screenshot_profile text,
              vms_build text,vms_platform text,has_password boolean,has_sdk_password boolean,has_ca boolean,operations text[])
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT s.id,s.name,s.url,s.username,s.enabled,s.read_only,s.screenshot_profile,s.vms_build,s.vms_platform,
           s.password IS NOT NULL,s.sdk_password IS NOT NULL,s.ca_pem IS NOT NULL,
           ARRAY(
               SELECT g.operation
               FROM mcp_registry.grants g
               JOIN mcp_registry.operations o USING (operation)
               LEFT JOIN mcp_registry.server_capabilities c ON c.server_id = g.server_id AND c.operation = g.operation
               WHERE g.subject_role = 'trassir_mcp'
                 AND g.server_id = s.id
                 AND g.resource_guid IS NULL
                 AND g.source_server_guid IS NULL
                 AND COALESCE(c.enabled, o.default_enabled)
               ORDER BY g.operation
           )
    FROM mcp_registry.servers s
    ORDER BY s.id
$$;

CREATE OR REPLACE FUNCTION mcp_admin.upsert_server(
    p_create boolean,p_id text,p_name text,p_url text,p_username text,p_password text,p_sdk_password text,
    p_ca_pem text,p_enabled boolean,p_read_only boolean,p_screenshot_profile text,p_vms_build text,
    p_vms_platform text,p_operations text[]
) RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    saved_origin text;
    saved_sdk boolean;
    saved_ca boolean;
    url_parts text[];
BEGIN
    IF p_create IS NULL OR p_enabled IS NULL OR p_read_only IS NULL OR p_id IS NULL
       OR p_id COLLATE "C" !~ '^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$'
       OR p_name IS NULL OR btrim(p_name)='' OR octet_length(p_name)>512 OR p_name ~ '[[:cntrl:]]'
       OR p_username IS NULL OR btrim(p_username)='' OR octet_length(p_username)>512 OR p_username ~ '[[:cntrl:]]'
       OR p_url IS NULL OR octet_length(p_url)>2048 OR p_url ~ '[[:cntrl:]]'
       OR p_password='' OR (p_create AND p_password IS NULL) OR octet_length(p_password)>4096
       OR octet_length(p_sdk_password)>4096 OR octet_length(p_ca_pem)>65536
       OR (p_ca_pem IS NOT NULL AND p_ca_pem<>'' AND btrim(p_ca_pem)='')
       OR p_screenshot_profile IS NULL OR p_screenshot_profile NOT IN ('dssl_query','legacy_path','v2_bearer')
       OR (p_vms_build IS NOT NULL AND (btrim(p_vms_build)='' OR octet_length(p_vms_build)>256 OR p_vms_build ~ '[[:cntrl:]]'))
       OR (p_vms_platform IS NOT NULL AND (btrim(p_vms_platform)='' OR octet_length(p_vms_platform)>256 OR p_vms_platform ~ '[[:cntrl:]]')) THEN
        RAISE EXCEPTION 'Invalid server fields' USING ERRCODE='22023';
    END IF;
    url_parts := regexp_match(p_url COLLATE "C",'^https://([A-Za-z0-9.-]+|\[[A-Fa-f0-9:.]+\])(:([0-9]{1,5}))?/?$');
    IF url_parts IS NULL OR (url_parts[3] IS NOT NULL AND url_parts[3]::integer NOT BETWEEN 1 AND 65535) THEN
        RAISE EXCEPTION 'Expected an HTTPS origin with an optional port' USING ERRCODE='22023';
    END IF;
    IF p_operations IS NOT NULL AND (
       cardinality(p_operations) > 500
       OR (cardinality(p_operations) > 0 AND array_ndims(p_operations) <> 1)
       OR EXISTS (
           SELECT 1 FROM unnest(p_operations) op
           WHERE op IS NULL OR NOT EXISTS (SELECT 1 FROM mcp_registry.operations o WHERE o.operation = op)
       )
       OR (SELECT count(DISTINCT op) FROM unnest(p_operations) op) <> cardinality(p_operations)
    ) THEN
        RAISE EXCEPTION 'Unknown or duplicate node-wide operation' USING ERRCODE='22023';
    END IF;

    IF p_create THEN
        INSERT INTO mcp_registry.servers(id,name,url,username,password,sdk_password,ca_pem,enabled,read_only,screenshot_profile,vms_build,vms_platform)
            VALUES (p_id,p_name,p_url,p_username,p_password,nullif(p_sdk_password,''),nullif(p_ca_pem,''),p_enabled,p_read_only,p_screenshot_profile,p_vms_build,p_vms_platform);
    ELSE
        SELECT rtrim(s.url,'/'),s.sdk_password IS NOT NULL,s.ca_pem IS NOT NULL INTO saved_origin,saved_sdk,saved_ca
            FROM mcp_registry.servers s WHERE s.id=p_id FOR UPDATE;
        IF NOT FOUND THEN RAISE EXCEPTION 'Server does not exist' USING ERRCODE='P0002'; END IF;
        IF saved_origin<>rtrim(p_url,'/') AND
           (p_password IS NULL OR (saved_sdk AND p_sdk_password IS NULL) OR (saved_ca AND p_ca_pem IS NULL)) THEN
            RAISE EXCEPTION 'New origin requires explicit credentials and trust settings' USING ERRCODE='22023';
        END IF;
        UPDATE mcp_registry.servers s SET name=p_name,url=p_url,username=p_username,password=coalesce(p_password,s.password),
            sdk_password=CASE WHEN p_sdk_password IS NULL THEN s.sdk_password ELSE nullif(p_sdk_password,'') END,
            ca_pem=CASE WHEN p_ca_pem IS NULL THEN s.ca_pem ELSE nullif(p_ca_pem,'') END,
            enabled=p_enabled,read_only=p_read_only,screenshot_profile=p_screenshot_profile,
            vms_build=p_vms_build,vms_platform=p_vms_platform WHERE s.id=p_id;
    END IF;
    IF p_operations IS NOT NULL THEN
        DELETE FROM mcp_registry.grants WHERE subject_role='trassir_mcp' AND server_id=p_id
            AND resource_guid IS NULL AND source_server_guid IS NULL
            AND operation <> ALL(p_operations);
        INSERT INTO mcp_registry.server_capabilities(server_id, operation, enabled)
            SELECT p_id, o.operation, o.operation = ANY(p_operations)
            FROM mcp_registry.operations o
            ON CONFLICT (server_id, operation) DO UPDATE SET enabled = EXCLUDED.enabled;
        INSERT INTO mcp_registry.grants(subject_role,server_id,operation)
            SELECT 'trassir_mcp', p_id, op FROM unnest(p_operations) op ON CONFLICT DO NOTHING;
    END IF;
END $$;

CREATE FUNCTION mcp_admin.delete_server(p_id text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    DELETE FROM mcp_registry.servers WHERE id = p_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Server does not exist' USING ERRCODE='P0002';
    END IF;
END $$;

-- 5. MCP Token CRUD Functions -----------------------------------------------------------

CREATE FUNCTION mcp_admin.parse_uuid(p_raw text) RETURNS uuid
LANGUAGE plpgsql IMMUTABLE SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF p_raw IS NULL OR p_raw COLLATE "C" !~ '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$' THEN
        RAISE EXCEPTION 'Invalid UUID identifier' USING ERRCODE='22023';
    END IF;
    RETURN p_raw::uuid;
END $$;

CREATE FUNCTION mcp_admin.parse_opt_ts(p_raw text) RETURNS timestamptz
LANGUAGE plpgsql STABLE SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    trimmed text := nullif(btrim(coalesce(p_raw, '')), '');
BEGIN
    IF trimmed IS NULL THEN
        RETURN NULL;
    END IF;
    RETURN trimmed::timestamptz;
EXCEPTION WHEN others THEN
    RAISE EXCEPTION 'Invalid timestamp' USING ERRCODE='22023';
END $$;

CREATE FUNCTION mcp_admin.list_tokens()
RETURNS TABLE(
    id text, name text, description text, token_prefix text, enabled boolean,
    read_only boolean, all_servers boolean, allowed_servers text[],
    all_operations boolean, allowed_operations text[], expires_at text,
    created_by text, created_at text
) LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT id::text, name, description, token_prefix, enabled, read_only, all_servers,
           allowed_servers, all_operations, allowed_operations,
           to_char(expires_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
           created_by,
           to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')
    FROM mcp_registry.mcp_tokens
    ORDER BY created_at DESC, name
$$;

CREATE FUNCTION mcp_admin.validate_token_scopes(
    p_all_servers boolean, p_servers text[], p_all_operations boolean, p_operations text[]
) RETURNS void LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF p_all_servers IS NULL OR p_all_operations IS NULL OR p_servers IS NULL OR p_operations IS NULL THEN
        RAISE EXCEPTION 'Token scope flags and arrays cannot be null' USING ERRCODE='22023';
    END IF;
    IF cardinality(p_servers) > 500
       OR (cardinality(p_servers) > 0 AND array_ndims(p_servers) <> 1)
       OR EXISTS (
           SELECT 1 FROM unnest(p_servers) s
           WHERE s IS NULL OR NOT EXISTS (SELECT 1 FROM mcp_registry.servers srv WHERE srv.id = s)
       )
       OR (SELECT count(DISTINCT s) FROM unnest(p_servers) s) <> cardinality(p_servers) THEN
        RAISE EXCEPTION 'Unknown or duplicate server in token scope' USING ERRCODE='22023';
    END IF;
    IF cardinality(p_operations) > 500
       OR (cardinality(p_operations) > 0 AND array_ndims(p_operations) <> 1)
       OR EXISTS (
           SELECT 1 FROM unnest(p_operations) op
           WHERE op IS NULL OR NOT EXISTS (SELECT 1 FROM mcp_registry.operations o WHERE o.operation = op)
       )
       OR (SELECT count(DISTINCT op) FROM unnest(p_operations) op) <> cardinality(p_operations) THEN
        RAISE EXCEPTION 'Unknown or duplicate operation in token scope' USING ERRCODE='22023';
    END IF;
END $$;

CREATE FUNCTION mcp_admin.create_token(
    p_name text, p_description text, p_prefix text, p_digest bytea,
    p_enabled boolean, p_read_only boolean,
    p_all_servers boolean, p_servers text[],
    p_all_operations boolean, p_operations text[],
    p_expires_at text, p_created_by text
) RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    new_id uuid;
BEGIN
    PERFORM mcp_admin.validate_token_scopes(p_all_servers, p_servers, p_all_operations, p_operations);
    INSERT INTO mcp_registry.mcp_tokens(
        name, description, token_prefix, token_digest, enabled, read_only,
        all_servers, allowed_servers, all_operations, allowed_operations,
        expires_at, created_by
    ) VALUES (
        btrim(p_name), coalesce(p_description, ''), p_prefix, p_digest,
        coalesce(p_enabled, true), coalesce(p_read_only, false),
        p_all_servers, p_servers, p_all_operations, p_operations,
        mcp_admin.parse_opt_ts(p_expires_at), coalesce(nullif(btrim(p_created_by), ''), 'system')
    ) RETURNING id INTO new_id;
    RETURN new_id::text;
END $$;

CREATE FUNCTION mcp_admin.update_token(
    p_id text, p_name text, p_description text, p_enabled boolean, p_read_only boolean,
    p_all_servers boolean, p_servers text[],
    p_all_operations boolean, p_operations text[],
    p_expires_at text
) RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    uid uuid := mcp_admin.parse_uuid(p_id);
BEGIN
    PERFORM mcp_admin.validate_token_scopes(p_all_servers, p_servers, p_all_operations, p_operations);
    UPDATE mcp_registry.mcp_tokens SET
        name = btrim(p_name),
        description = coalesce(p_description, ''),
        enabled = p_enabled,
        read_only = p_read_only,
        all_servers = p_all_servers,
        allowed_servers = p_servers,
        all_operations = p_all_operations,
        allowed_operations = p_operations,
        expires_at = mcp_admin.parse_opt_ts(p_expires_at)
    WHERE id = uid;
    IF NOT FOUND THEN RAISE EXCEPTION 'Token not found' USING ERRCODE='P0002'; END IF;
END $$;

CREATE FUNCTION mcp_admin.rotate_token(p_id text, p_prefix text, p_digest bytea) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    uid uuid := mcp_admin.parse_uuid(p_id);
BEGIN
    UPDATE mcp_registry.mcp_tokens SET token_prefix = p_prefix, token_digest = p_digest WHERE id = uid;
    IF NOT FOUND THEN RAISE EXCEPTION 'Token not found' USING ERRCODE='P0002'; END IF;
END $$;

CREATE FUNCTION mcp_admin.delete_token(p_id text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    uid uuid := mcp_admin.parse_uuid(p_id);
BEGIN
    DELETE FROM mcp_registry.mcp_tokens WHERE id = uid;
    IF NOT FOUND THEN RAISE EXCEPTION 'Token not found' USING ERRCODE='P0002'; END IF;
END $$;

-- 6. Telegram Settings & Rules Functions ------------------------------------------------

CREATE FUNCTION mcp_admin.get_telegram_settings()
RETURNS TABLE(
    enabled boolean, has_bot_token boolean, bot_token_hint text,
    default_chat_id text, default_thread_id bigint,
    notify_on_success boolean, notify_on_denied boolean, notify_on_error boolean,
    notify_vms_events boolean, vms_event_types text[], vms_poll_interval_secs integer,
    vms_thread_id bigint, updated_at text
) LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT enabled, bot_token IS NOT NULL, bot_token_hint,
           default_chat_id, default_thread_id,
           notify_on_success, notify_on_denied, notify_on_error,
           notify_vms_events, vms_event_types, vms_poll_interval_secs,
           vms_thread_id,
           to_char(updated_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')
    FROM mcp_registry.telegram_settings
    WHERE singleton
$$;

CREATE FUNCTION mcp_admin.telegram_bot_secret()
RETURNS TABLE(enabled boolean, bot_token text, default_chat_id text, default_thread_id bigint,
              notify_vms_events boolean, vms_event_types text[], vms_poll_interval_secs integer,
              vms_thread_id bigint)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT enabled, bot_token, default_chat_id, default_thread_id,
           notify_vms_events, vms_event_types, vms_poll_interval_secs, vms_thread_id
    FROM mcp_registry.telegram_settings
    WHERE singleton
$$;

CREATE FUNCTION mcp_admin.save_telegram_settings(
    p_enabled boolean, p_bot_token text, p_bot_token_hint text, p_clear_bot_token boolean,
    p_default_chat_id text, p_default_thread_id bigint,
    p_notify_on_success boolean, p_notify_on_denied boolean, p_notify_on_error boolean,
    p_notify_vms_events boolean, p_vms_event_types text[],
    p_vms_poll_interval_secs integer, p_vms_thread_id bigint
) RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    UPDATE mcp_registry.telegram_settings SET
        enabled = coalesce(p_enabled, false),
        bot_token = CASE
            WHEN coalesce(p_clear_bot_token, false) THEN NULL
            WHEN p_bot_token IS NOT NULL THEN nullif(btrim(p_bot_token), '')
            ELSE bot_token
        END,
        bot_token_hint = CASE
            WHEN coalesce(p_clear_bot_token, false) THEN NULL
            WHEN p_bot_token IS NOT NULL THEN p_bot_token_hint
            ELSE bot_token_hint
        END,
        default_chat_id = nullif(btrim(coalesce(p_default_chat_id, '')), ''),
        default_thread_id = CASE WHEN p_default_thread_id IS NOT NULL AND p_default_thread_id > 0 THEN p_default_thread_id ELSE NULL END,
        notify_on_success = coalesce(p_notify_on_success, true),
        notify_on_denied = coalesce(p_notify_on_denied, true),
        notify_on_error = coalesce(p_notify_on_error, true),
        notify_vms_events = coalesce(p_notify_vms_events, false),
        vms_event_types = coalesce(p_vms_event_types, '{}'),
        vms_poll_interval_secs = coalesce(p_vms_poll_interval_secs, 15),
        vms_thread_id = CASE WHEN p_vms_thread_id IS NOT NULL AND p_vms_thread_id > 0 THEN p_vms_thread_id ELSE NULL END,
        updated_at = clock_timestamp()
    WHERE singleton;
END $$;

CREATE FUNCTION mcp_admin.list_telegram_rules()
RETURNS TABLE(
    id text, name text, enabled boolean, match_kind text, categories text[], operations text[],
    match_servers text[], match_tokens text[], include_success boolean, include_denied boolean,
    include_errors boolean, chat_id text, thread_id bigint, priority integer, created_at text
) LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT id::text, name, enabled, match_kind, categories, operations, match_servers, match_tokens,
           include_success, include_denied, include_errors, chat_id, thread_id, priority,
           to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')
    FROM mcp_registry.telegram_rules
    ORDER BY priority ASC, created_at ASC
$$;

CREATE FUNCTION mcp_admin.upsert_telegram_rule(
    p_id text, p_name text, p_enabled boolean, p_match_kind text,
    p_categories text[], p_operations text[], p_match_servers text[], p_match_tokens text[],
    p_include_success boolean, p_include_denied boolean, p_include_errors boolean,
    p_chat_id text, p_thread_id bigint, p_priority integer
) RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    res_id uuid;
    parsed_id uuid;
BEGIN
    IF p_operations IS NOT NULL AND EXISTS (
        SELECT 1 FROM unnest(p_operations) op
        WHERE op IS NULL OR NOT EXISTS (SELECT 1 FROM mcp_registry.operations o WHERE o.operation = op)
    ) THEN
        RAISE EXCEPTION 'Unknown operation in Telegram rule' USING ERRCODE='22023';
    END IF;
    IF p_match_tokens IS NOT NULL AND EXISTS (
        SELECT 1 FROM unnest(p_match_tokens) t
        WHERE t IS NULL OR t COLLATE "C" !~ '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$'
    ) THEN
        RAISE EXCEPTION 'Invalid token UUID in Telegram rule' USING ERRCODE='22023';
    END IF;
    IF p_id IS NULL THEN
        INSERT INTO mcp_registry.telegram_rules(
            name, enabled, match_kind, categories, operations, match_servers, match_tokens,
            include_success, include_denied, include_errors, chat_id, thread_id, priority
        ) VALUES (
            btrim(p_name), coalesce(p_enabled, true), p_match_kind,
            coalesce(p_categories, '{}'), coalesce(p_operations, '{}'),
            coalesce(p_match_servers, '{}'), coalesce(p_match_tokens, '{}'),
            coalesce(p_include_success, true), coalesce(p_include_denied, true), coalesce(p_include_errors, true),
            nullif(btrim(coalesce(p_chat_id, '')), ''), p_thread_id, coalesce(p_priority, 100)
        ) RETURNING id INTO res_id;
    ELSE
        parsed_id := mcp_admin.parse_uuid(p_id);
        UPDATE mcp_registry.telegram_rules SET
            name = btrim(p_name),
            enabled = p_enabled,
            match_kind = p_match_kind,
            categories = coalesce(p_categories, '{}'),
            operations = coalesce(p_operations, '{}'),
            match_servers = coalesce(p_match_servers, '{}'),
            match_tokens = coalesce(p_match_tokens, '{}'),
            include_success = p_include_success,
            include_denied = p_include_denied,
            include_errors = p_include_errors,
            chat_id = nullif(btrim(coalesce(p_chat_id, '')), ''),
            thread_id = p_thread_id,
            priority = coalesce(p_priority, 100)
        WHERE id = parsed_id
        RETURNING id INTO res_id;
        IF res_id IS NULL THEN RAISE EXCEPTION 'Telegram rule not found' USING ERRCODE='P0002'; END IF;
    END IF;
    RETURN res_id::text;
END $$;

CREATE FUNCTION mcp_admin.delete_telegram_rule(p_id text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    uid uuid := mcp_admin.parse_uuid(p_id);
BEGIN
    DELETE FROM mcp_registry.telegram_rules WHERE id = uid;
    IF NOT FOUND THEN RAISE EXCEPTION 'Telegram rule not found' USING ERRCODE='P0002'; END IF;
END $$;

-- 7. Admin Users, Sessions & Audit Log Functions ----------------------------------------

CREATE FUNCTION mcp_admin.list_users()
RETURNS TABLE(id text, username text, display_name text, role text, enabled boolean, created_at text, last_login_at text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT id::text, username, display_name, role, enabled,
           to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
           to_char(last_login_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')
    FROM mcp_admin.users
    ORDER BY username
$$;

CREATE FUNCTION mcp_admin.get_user_auth(p_username text)
RETURNS TABLE(id text, username text, display_name text, role text, password_hash text, enabled boolean)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT id::text, username, display_name, role, password_hash, enabled
    FROM mcp_admin.users
    WHERE username = p_username
$$;

CREATE FUNCTION mcp_admin.upsert_user(
    p_id text, p_username text, p_display_name text, p_role text, p_password_hash text, p_enabled boolean
) RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    res_id uuid;
    parsed_id uuid;
BEGIN
    IF p_id IS NULL THEN
        IF p_password_hash IS NULL THEN
            RAISE EXCEPTION 'Password is required when creating admin user' USING ERRCODE='22023';
        END IF;
        INSERT INTO mcp_admin.users(username, display_name, role, password_hash, enabled)
        VALUES (btrim(p_username), btrim(coalesce(p_display_name, '')), coalesce(p_role, 'admin'), p_password_hash, coalesce(p_enabled, true))
        ON CONFLICT (username) DO UPDATE SET
            display_name = EXCLUDED.display_name,
            role = EXCLUDED.role,
            password_hash = EXCLUDED.password_hash,
            enabled = EXCLUDED.enabled
        RETURNING id INTO res_id;
    ELSE
        parsed_id := mcp_admin.parse_uuid(p_id);
        UPDATE mcp_admin.users SET
            display_name = btrim(coalesce(p_display_name, display_name)),
            role = coalesce(p_role, role),
            password_hash = coalesce(p_password_hash, password_hash),
            enabled = coalesce(p_enabled, enabled)
        WHERE id = parsed_id
        RETURNING id INTO res_id;
        IF res_id IS NULL THEN RAISE EXCEPTION 'Admin user not found' USING ERRCODE='P0002'; END IF;
        IF NOT coalesce(p_enabled, true) THEN
            DELETE FROM mcp_admin.sessions WHERE user_id = parsed_id;
        END IF;
    END IF;
    RETURN res_id::text;
END $$;

CREATE FUNCTION mcp_admin.update_own_password(p_user_id text, p_password_hash text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    uid uuid := mcp_admin.parse_uuid(p_user_id);
BEGIN
    UPDATE mcp_admin.users SET password_hash = p_password_hash WHERE id = uid AND enabled;
    IF NOT FOUND THEN RAISE EXCEPTION 'Admin user not found' USING ERRCODE='P0002'; END IF;
END $$;

CREATE FUNCTION mcp_admin.delete_user(p_id text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    uid uuid := mcp_admin.parse_uuid(p_id);
BEGIN
    DELETE FROM mcp_admin.users WHERE id = uid;
    IF NOT FOUND THEN RAISE EXCEPTION 'Admin user not found' USING ERRCODE='P0002'; END IF;
END $$;

CREATE FUNCTION mcp_admin.create_session(p_user_id text, p_digest bytea, p_ttl_secs integer) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    uid uuid := mcp_admin.parse_uuid(p_user_id);
BEGIN
    DELETE FROM mcp_admin.sessions WHERE expires_at <= clock_timestamp();
    INSERT INTO mcp_admin.sessions(user_id, token_digest, expires_at)
    VALUES (uid, p_digest, clock_timestamp() + make_interval(secs => greatest(60, p_ttl_secs)));
    UPDATE mcp_admin.users SET last_login_at = clock_timestamp() WHERE id = uid;
END $$;

CREATE FUNCTION mcp_admin.session_user(p_digest bytea)
RETURNS TABLE(user_id text, username text, display_name text, role text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    RETURN QUERY
    SELECT u.id::text, u.username, u.display_name, u.role
    FROM mcp_admin.sessions s
    JOIN mcp_admin.users u ON u.id = s.user_id
    WHERE s.token_digest = p_digest
      AND s.expires_at > clock_timestamp()
      AND u.enabled;
    UPDATE mcp_admin.sessions SET last_seen_at = clock_timestamp()
    WHERE token_digest = p_digest AND expires_at > clock_timestamp();
END $$;

CREATE FUNCTION mcp_admin.revoke_session(p_digest bytea) RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    DELETE FROM mcp_admin.sessions WHERE token_digest = p_digest
$$;

CREATE FUNCTION mcp_admin.record_admin_event(
    p_actor text, p_category text, p_action text, p_target text, p_status text, p_details text
) RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    INSERT INTO mcp_admin.audit_log(actor, category, action, target, status, details)
    VALUES (
        left(coalesce(p_actor, 'system'), 128),
        left(coalesce(p_category, 'admin'), 64),
        left(coalesce(p_action, ''), 128),
        left(coalesce(p_target, ''), 256),
        CASE WHEN p_status IN ('ok','denied','error') THEN p_status ELSE 'ok' END,
        left(coalesce(p_details, ''), 1024)
    );
    DELETE FROM mcp_admin.audit_log
    WHERE id IN (
        SELECT id FROM mcp_admin.audit_log ORDER BY id DESC OFFSET 500
    );
END $$;

CREATE FUNCTION mcp_admin.list_admin_events(p_limit integer)
RETURNS TABLE(id bigint, recorded_at text, actor text, category text, action text, target text, status text, details text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT id,
           to_char(recorded_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
           actor, category, action, target, status, details
    FROM mcp_admin.audit_log
    ORDER BY id DESC
    LIMIT least(greatest(coalesce(p_limit, 100), 1), 500)
$$;

-- 8. Privileges -------------------------------------------------------------------------

REVOKE ALL ON ALL TABLES IN SCHEMA mcp_admin FROM PUBLIC, trassir_admin, trassir_mcp;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA mcp_admin FROM PUBLIC, trassir_admin, trassir_mcp;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA mcp_admin FROM PUBLIC, trassir_admin, trassir_mcp;

GRANT EXECUTE ON FUNCTION
    mcp_admin.set_token_digest(bytea),
    mcp_admin.token_matches(bytea),
    mcp_admin.connection(text),
    mcp_admin.parse_uuid(text),
    mcp_admin.parse_opt_ts(text),
    mcp_admin.all_operations(),
    mcp_admin.list_servers(),
    mcp_admin.upsert_server(boolean,text,text,text,text,text,text,text,boolean,boolean,text,text,text,text[]),
    mcp_admin.delete_server(text),
    mcp_admin.list_tokens(),
    mcp_admin.validate_token_scopes(boolean,text[],boolean,text[]),
    mcp_admin.create_token(text,text,text,bytea,boolean,boolean,boolean,text[],boolean,text[],text,text),
    mcp_admin.update_token(text,text,text,boolean,boolean,boolean,text[],boolean,text[],text),
    mcp_admin.rotate_token(text,text,bytea),
    mcp_admin.delete_token(text),
    mcp_admin.get_telegram_settings(),
    mcp_admin.telegram_bot_secret(),
    mcp_admin.save_telegram_settings(boolean,text,text,boolean,text,bigint,boolean,boolean,boolean,boolean,text[],integer,bigint),
    mcp_admin.list_telegram_rules(),
    mcp_admin.upsert_telegram_rule(text,text,boolean,text,text[],text[],text[],text[],boolean,boolean,boolean,text,bigint,integer),
    mcp_admin.delete_telegram_rule(text),
    mcp_admin.list_users(),
    mcp_admin.get_user_auth(text),
    mcp_admin.upsert_user(text,text,text,text,text,boolean),
    mcp_admin.update_own_password(text,text),
    mcp_admin.delete_user(text),
    mcp_admin.create_session(text,bytea,integer),
    mcp_admin.session_user(bytea),
    mcp_admin.revoke_session(bytea),
    mcp_admin.record_admin_event(text,text,text,text,text,text),
    mcp_admin.list_admin_events(integer)
    TO trassir_admin;

COMMIT;
