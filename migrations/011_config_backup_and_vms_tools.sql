-- Register TRASSIR VMS config export/import operations and add trassir_admin config backup/restore functions.
BEGIN;
SET LOCAL search_path = pg_catalog;

DO $$ BEGIN
    IF current_database() <> 'trassir_mcp'
       OR to_regclass('mcp_registry.grants') IS NULL
       OR to_regclass('mcp_registry.mcp_tokens') IS NULL
       OR to_regclass('mcp_admin.users') IS NULL THEN
        RAISE EXCEPTION 'Apply after migrations 001..010 as registry owner';
    END IF;
END $$;

-- 1. Register settings_export and settings_import MCP operations ---------------------------

INSERT INTO mcp_registry.operations (operation, default_enabled) VALUES
    ('settings_export', false),
    ('settings_import', false)
ON CONFLICT (operation) DO NOTHING;

-- Enable settings_export on existing nodes that can read settings, and settings_import on writable nodes.
INSERT INTO mcp_registry.server_capabilities (server_id, operation, enabled)
SELECT s.id, 'settings_export', true
FROM mcp_registry.servers AS s
WHERE EXISTS (
    SELECT 1 FROM mcp_registry.grants g
    WHERE g.subject_role = 'trassir_mcp' AND g.server_id = s.id AND g.operation = 'settings_read'
)
ON CONFLICT (server_id, operation) DO UPDATE SET enabled = true;

INSERT INTO mcp_registry.grants (subject_role, server_id, operation)
SELECT 'trassir_mcp', s.id, 'settings_export'
FROM mcp_registry.servers AS s
WHERE EXISTS (
    SELECT 1 FROM mcp_registry.grants g
    WHERE g.subject_role = 'trassir_mcp' AND g.server_id = s.id AND g.operation = 'settings_read'
)
ON CONFLICT DO NOTHING;

INSERT INTO mcp_registry.server_capabilities (server_id, operation, enabled)
SELECT s.id, 'settings_import', true
FROM mcp_registry.servers AS s
WHERE NOT s.read_only
ON CONFLICT (server_id, operation) DO UPDATE SET enabled = true;

INSERT INTO mcp_registry.grants (subject_role, server_id, operation)
SELECT 'trassir_mcp', s.id, 'settings_import'
FROM mcp_registry.servers AS s
WHERE NOT s.read_only
ON CONFLICT DO NOTHING;

-- 2. Registry & Backup Functions for trassir_admin ---------------------------------------

CREATE FUNCTION mcp_admin.get_registry_log_level() RETURNS text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT log_level FROM mcp_registry.settings WHERE singleton
$$;

CREATE FUNCTION mcp_admin.set_registry_log_level(p_level text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF p_level IS NULL OR p_level NOT IN ('error', 'warn', 'info', 'debug', 'trace') THEN
        RAISE EXCEPTION 'Invalid log level' USING ERRCODE = '22023';
    END IF;
    UPDATE mcp_registry.settings SET log_level = p_level WHERE singleton;
END $$;

CREATE FUNCTION mcp_admin.export_servers(p_include_secrets boolean)
RETURNS TABLE(
    id text, name text, url text, username text,
    password text, sdk_password text, ca_pem text,
    has_password boolean, has_sdk_password boolean, has_ca boolean,
    enabled boolean, read_only boolean, screenshot_profile text,
    vms_build text, vms_platform text,
    operations text[],
    channel_grants text
) LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT
        s.id, s.name, s.url, s.username,
        CASE WHEN coalesce(p_include_secrets, false) THEN s.password ELSE NULL END,
        CASE WHEN coalesce(p_include_secrets, false) THEN s.sdk_password ELSE NULL END,
        CASE WHEN coalesce(p_include_secrets, false) THEN s.ca_pem ELSE NULL END,
        s.password IS NOT NULL, s.sdk_password IS NOT NULL, s.ca_pem IS NOT NULL,
        s.enabled, s.read_only, s.screenshot_profile,
        s.vms_build, s.vms_platform,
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
        ),
        COALESCE(
            (
                SELECT jsonb_agg(
                    jsonb_build_object(
                        'operation', g.operation,
                        'source_server_guid', g.source_server_guid,
                        'resource_guid', g.resource_guid
                    )
                    ORDER BY g.operation, g.source_server_guid NULLS FIRST, g.resource_guid
                )
                FROM mcp_registry.grants g
                WHERE g.subject_role = 'trassir_mcp'
                  AND g.server_id = s.id
                  AND g.resource_guid IS NOT NULL
            ),
            '[]'::jsonb
        )::text
    FROM mcp_registry.servers s
    ORDER BY s.id
$$;

CREATE FUNCTION mcp_admin.set_server_channel_grants(p_server_id text, p_grants text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    parsed jsonb;
    elem jsonb;
    v_op text;
    v_src text;
    v_res text;
BEGIN
    IF NOT EXISTS (SELECT 1 FROM mcp_registry.servers WHERE id = p_server_id) THEN
        RAISE EXCEPTION 'Server does not exist' USING ERRCODE = 'P0002';
    END IF;
    IF p_grants IS NULL OR btrim(p_grants) = '' THEN
        RETURN;
    END IF;
    BEGIN
        parsed := p_grants::jsonb;
    EXCEPTION WHEN others THEN
        RAISE EXCEPTION 'Invalid channel grants JSON' USING ERRCODE = '22023';
    END;
    IF jsonb_typeof(parsed) <> 'array' OR jsonb_array_length(parsed) > 10000 THEN
        RAISE EXCEPTION 'Invalid channel grants array' USING ERRCODE = '22023';
    END IF;
    DELETE FROM mcp_registry.grants
    WHERE subject_role = 'trassir_mcp' AND server_id = p_server_id AND resource_guid IS NOT NULL;
    FOR elem IN SELECT * FROM jsonb_array_elements(parsed) LOOP
        v_op := elem ->> 'operation';
        v_src := nullif(btrim(coalesce(elem ->> 'source_server_guid', '')), '');
        v_res := nullif(btrim(coalesce(elem ->> 'resource_guid', '')), '');
        IF v_op IS NULL OR v_op NOT IN ('list_channels', 'get_channel_info') OR v_res IS NULL THEN
            RAISE EXCEPTION 'Invalid channel grant entry' USING ERRCODE = '22023';
        END IF;
        INSERT INTO mcp_registry.grants(subject_role, server_id, operation, source_server_guid, resource_guid)
        VALUES ('trassir_mcp', p_server_id, v_op, v_src, v_res)
        ON CONFLICT DO NOTHING;
    END LOOP;
END $$;

CREATE FUNCTION mcp_admin.export_tokens(p_include_secrets boolean)
RETURNS TABLE(
    id text, name text, description text, token_prefix text,
    token_digest_hex text, enabled boolean, read_only boolean,
    all_servers boolean, allowed_servers text[],
    all_operations boolean, allowed_operations text[],
    expires_at text, created_by text, created_at text
) LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT
        id::text, name, description, token_prefix,
        CASE WHEN coalesce(p_include_secrets, false) THEN encode(token_digest, 'hex') ELSE NULL END,
        enabled, read_only, all_servers, allowed_servers,
        all_operations, allowed_operations,
        to_char(expires_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
        created_by,
        to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')
    FROM mcp_registry.mcp_tokens
    ORDER BY created_at ASC, name ASC
$$;

CREATE FUNCTION mcp_admin.create_token_with_id(
    p_id text, p_name text, p_description text, p_prefix text, p_digest bytea,
    p_enabled boolean, p_read_only boolean,
    p_all_servers boolean, p_servers text[],
    p_all_operations boolean, p_operations text[],
    p_expires_at text, p_created_by text
) RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    uid uuid;
BEGIN
    PERFORM mcp_admin.validate_token_scopes(p_all_servers, p_servers, p_all_operations, p_operations);
    IF p_id IS NOT NULL AND btrim(p_id) <> '' THEN
        uid := mcp_admin.parse_uuid(p_id);
        INSERT INTO mcp_registry.mcp_tokens(
            id, name, description, token_prefix, token_digest, enabled, read_only,
            all_servers, allowed_servers, all_operations, allowed_operations,
            expires_at, created_by
        ) VALUES (
            uid, btrim(p_name), coalesce(p_description, ''), p_prefix, p_digest,
            coalesce(p_enabled, true), coalesce(p_read_only, false),
            p_all_servers, p_servers, p_all_operations, p_operations,
            mcp_admin.parse_opt_ts(p_expires_at), coalesce(nullif(btrim(p_created_by), ''), 'import')
        );
    ELSE
        INSERT INTO mcp_registry.mcp_tokens(
            name, description, token_prefix, token_digest, enabled, read_only,
            all_servers, allowed_servers, all_operations, allowed_operations,
            expires_at, created_by
        ) VALUES (
            btrim(p_name), coalesce(p_description, ''), p_prefix, p_digest,
            coalesce(p_enabled, true), coalesce(p_read_only, false),
            p_all_servers, p_servers, p_all_operations, p_operations,
            mcp_admin.parse_opt_ts(p_expires_at), coalesce(nullif(btrim(p_created_by), ''), 'import')
        ) RETURNING id INTO uid;
    END IF;
    RETURN uid::text;
END $$;

CREATE FUNCTION mcp_admin.restore_token_secret(
    p_id text, p_prefix text, p_digest bytea
) RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    uid uuid := mcp_admin.parse_uuid(p_id);
BEGIN
    UPDATE mcp_registry.mcp_tokens
    SET token_prefix = p_prefix, token_digest = p_digest
    WHERE id = uid;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Token not found' USING ERRCODE = 'P0002';
    END IF;
END $$;

CREATE FUNCTION mcp_admin.clear_registry_for_replace() RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    DELETE FROM mcp_registry.telegram_rules;
    DELETE FROM mcp_registry.mcp_tokens;
    DELETE FROM mcp_registry.servers;
    UPDATE mcp_registry.telegram_settings SET
        enabled = false,
        bot_token = NULL,
        bot_token_hint = NULL,
        default_chat_id = NULL,
        default_thread_id = NULL,
        notify_on_success = true,
        notify_on_denied = true,
        notify_on_error = true,
        notify_vms_events = false,
        vms_event_types = ARRAY[
            'Login Failed, %1 from %2',
            'Login Successful, %1 from %2',
            'Health Turns Bad',
            'Signal Lost'
        ]::text[],
        vms_poll_interval_secs = 15,
        vms_thread_id = NULL,
        updated_at = clock_timestamp()
    WHERE singleton;
END $$;

REVOKE ALL ON FUNCTION
    mcp_admin.get_registry_log_level(),
    mcp_admin.set_registry_log_level(text),
    mcp_admin.export_servers(boolean),
    mcp_admin.set_server_channel_grants(text, text),
    mcp_admin.export_tokens(boolean),
    mcp_admin.create_token_with_id(text, text, text, text, bytea, boolean, boolean, boolean, text[], boolean, text[], text, text),
    mcp_admin.restore_token_secret(text, text, bytea),
    mcp_admin.clear_registry_for_replace()
    FROM PUBLIC, trassir_admin, trassir_mcp;

GRANT EXECUTE ON FUNCTION
    mcp_admin.get_registry_log_level(),
    mcp_admin.set_registry_log_level(text),
    mcp_admin.export_servers(boolean),
    mcp_admin.set_server_channel_grants(text, text),
    mcp_admin.export_tokens(boolean),
    mcp_admin.create_token_with_id(text, text, text, text, bytea, boolean, boolean, boolean, text[], boolean, text[], text, text),
    mcp_admin.restore_token_secret(text, text, bytea),
    mcp_admin.clear_registry_for_replace()
    TO trassir_admin;

COMMIT;
