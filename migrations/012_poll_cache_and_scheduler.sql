-- Server poll cache (shared read-only projection for MCP), persistent scheduler jobs/state/runs,
-- and automated VMS/registry config backup snapshots.
BEGIN;
SET LOCAL search_path = pg_catalog;

DO $$ BEGIN
    IF current_database() <> 'trassir_mcp'
       OR to_regclass('mcp_registry.servers') IS NULL
       OR to_regclass('mcp_registry.telegram_settings') IS NULL
       OR to_regclass('mcp_admin.users') IS NULL THEN
        RAISE EXCEPTION 'Apply after migrations 001..011 as registry owner';
    END IF;
END $$;

-- 1. Server Poll Cache (updated by trassir_admin scheduler, read-only SELECT for trassir_mcp) --

CREATE TABLE mcp_registry.server_poll_cache (
    server_id text PRIMARY KEY REFERENCES mcp_registry.servers(id) ON DELETE CASCADE ON UPDATE CASCADE,
    health_ok boolean,
    health_json jsonb,
    health_error text CHECK (health_error IS NULL OR octet_length(health_error) <= 1024),
    health_polled_at timestamptz,
    health_duration_ms integer,
    channels_json jsonb,
    channels_count integer,
    channels_error text CHECK (channels_error IS NULL OR octet_length(channels_error) <= 1024),
    channels_polled_at timestamptz,
    objects_json jsonb,
    objects_count integer,
    objects_error text CHECK (objects_error IS NULL OR octet_length(objects_error) <= 1024),
    objects_polled_at timestamptz,
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE FUNCTION mcp_registry.invalidate_server_poll_cache() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        PERFORM pg_catalog.pg_notify('trassir_cache_invalidate', OLD.id);
        RETURN NULL;
    END IF;
    IF OLD.url IS DISTINCT FROM NEW.url
       OR OLD.username IS DISTINCT FROM NEW.username
       OR OLD.password IS DISTINCT FROM NEW.password
       OR OLD.sdk_password IS DISTINCT FROM NEW.sdk_password
       OR OLD.ca_pem IS DISTINCT FROM NEW.ca_pem
       OR OLD.screenshot_profile IS DISTINCT FROM NEW.screenshot_profile
       OR OLD.enabled IS DISTINCT FROM NEW.enabled THEN
        DELETE FROM mcp_registry.server_poll_cache WHERE server_id = NEW.id;
        PERFORM pg_catalog.pg_notify('trassir_cache_invalidate', NEW.id);
    END IF;
    RETURN NULL;
END $$;
REVOKE ALL ON FUNCTION mcp_registry.invalidate_server_poll_cache() FROM PUBLIC;

CREATE TRIGGER invalidate_poll_cache_on_server_change
    AFTER UPDATE OR DELETE ON mcp_registry.servers
    FOR EACH ROW EXECUTE FUNCTION mcp_registry.invalidate_server_poll_cache();

REVOKE ALL ON mcp_registry.server_poll_cache FROM PUBLIC, trassir_admin;
GRANT SELECT ON mcp_registry.server_poll_cache TO trassir_mcp;

-- 2. Scheduler Tables & Backup Snapshots in mcp_admin --------------------------------------

CREATE TABLE mcp_admin.scheduler_jobs (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    slug text UNIQUE CHECK (slug IS NULL OR slug ~ '^[a-z0-9][a-z0-9_-]{1,63}$'),
    name text NOT NULL CHECK (btrim(name) <> '' AND octet_length(name) <= 128 AND name !~ '[[:cntrl:]]'),
    description text NOT NULL DEFAULT '' CHECK (octet_length(description) <= 512 AND description !~ '[[:cntrl:]]'),
    action_kind text NOT NULL CHECK (action_kind IN (
        'fleet_health_watch',
        'camera_inventory_diff',
        'vms_events_watcher',
        'trassir_vms_config_backup',
        'mcp_registry_maintenance',
        'vms_user_security_audit'
    )),
    enabled boolean NOT NULL DEFAULT true,
    schedule_kind text NOT NULL CHECK (schedule_kind IN ('interval', 'cron')),
    interval_secs integer CHECK (interval_secs IS NULL OR interval_secs BETWEEN 5 AND 604800),
    cron_expr text CHECK (cron_expr IS NULL OR (btrim(cron_expr) <> '' AND octet_length(cron_expr) <= 64 AND cron_expr !~ '[[:cntrl:]]')),
    tz_offset_mins integer NOT NULL DEFAULT 180 CHECK (tz_offset_mins BETWEEN -720 AND 840),
    server_ids text[] NOT NULL DEFAULT '{}',
    params jsonb NOT NULL DEFAULT '{}',
    cooldown_secs integer NOT NULL DEFAULT 300 CHECK (cooldown_secs BETWEEN 0 AND 86400),
    timeout_secs integer NOT NULL DEFAULT 60 CHECK (timeout_secs BETWEEN 5 AND 600),
    notify_telegram boolean NOT NULL DEFAULT true,
    telegram_chat_id text CHECK (telegram_chat_id IS NULL OR (btrim(telegram_chat_id) <> '' AND octet_length(telegram_chat_id) <= 128 AND telegram_chat_id !~ '[[:cntrl:]\s]')),
    telegram_thread_id bigint CHECK (telegram_thread_id IS NULL OR telegram_thread_id >= 0),
    next_run_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    last_run_at timestamptz,
    last_status text CHECK (last_status IS NULL OR last_status IN ('running', 'ok', 'partial', 'error', 'skipped')),
    last_summary text NOT NULL DEFAULT '',
    last_error text NOT NULL DEFAULT '',
    last_duration_ms integer,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CHECK (
        (schedule_kind = 'interval' AND interval_secs IS NOT NULL)
        OR (schedule_kind = 'cron' AND cron_expr IS NOT NULL)
    )
);

CREATE TABLE mcp_admin.scheduler_state (
    job_id uuid NOT NULL REFERENCES mcp_admin.scheduler_jobs(id) ON DELETE CASCADE,
    state_key text NOT NULL CHECK (btrim(state_key) <> '' AND octet_length(state_key) <= 256),
    state_value jsonb NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (job_id, state_key)
);

CREATE TABLE mcp_admin.scheduler_runs (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    job_id uuid NOT NULL REFERENCES mcp_admin.scheduler_jobs(id) ON DELETE CASCADE,
    action_kind text NOT NULL,
    trigger_kind text NOT NULL DEFAULT 'schedule' CHECK (trigger_kind IN ('schedule', 'manual')),
    started_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    finished_at timestamptz,
    status text NOT NULL CHECK (status IN ('running', 'ok', 'partial', 'error', 'skipped')),
    summary text NOT NULL DEFAULT '',
    details jsonb NOT NULL DEFAULT '{}',
    duration_ms integer
);
CREATE INDEX scheduler_runs_job_idx ON mcp_admin.scheduler_runs (job_id, id DESC);

CREATE TABLE mcp_admin.vms_config_snapshots (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    server_id text NOT NULL REFERENCES mcp_registry.servers(id) ON DELETE CASCADE ON UPDATE CASCADE,
    sha256_hex text NOT NULL CHECK (sha256_hex ~ '^[0-9a-f]{64}$'),
    diff_summary text NOT NULL DEFAULT '',
    payload jsonb NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX vms_config_snapshots_srv_idx ON mcp_admin.vms_config_snapshots (server_id, created_at DESC);

CREATE TABLE mcp_admin.registry_snapshots (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    sha256_hex text NOT NULL CHECK (sha256_hex ~ '^[0-9a-f]{64}$'),
    includes_secrets boolean NOT NULL DEFAULT false,
    payload jsonb NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

-- Seed 6 built-in scheduler tasks ---------------------------------------------------------

INSERT INTO mcp_admin.scheduler_jobs (
    slug, name, description, action_kind, enabled, schedule_kind, interval_secs, cron_expr,
    params, cooldown_secs, timeout_secs, notify_telegram
) VALUES
(
    'fleet-health-watch',
    'Мониторинг здоровья серверов',
    'Регулярный опрос /health всех серверов, обновление кэша опросов и уведомление при отказах или малом запасе архива.',
    'fleet_health_watch',
    true,
    'interval',
    30,
    NULL,
    '{"min_archive_days":0,"max_cpu_load":95,"fail_threshold":2}'::jsonb,
    300,
    30,
    true
),
(
    'camera-inventory-diff',
    'Контроль инвентаря камер и объектов',
    'Периодическое обновление кэша /channels и /objects/ с фиксацией пропавших или добавленных камер.',
    'camera_inventory_diff',
    true,
    'interval',
    120,
    NULL,
    '{"include_objects":true,"alert_on_diff":true}'::jsonb,
    300,
    45,
    true
),
(
    'vms-events-watcher',
    'Поток событий TRASSIR в Telegram',
    'Чтение событий VMS с сохранением курсора в БД и группировкой всплесков (работает при включении в настройках Telegram).',
    'vms_events_watcher',
    true,
    'interval',
    15,
    NULL,
    '{"use_telegram_settings":true,"attach_screenshot":false,"max_messages_per_tick":5}'::jsonb,
    0,
    25,
    true
),
(
    'trassir-vms-config-backup',
    'Ночной бэкап и diff конфигураций TRASSIR',
    'Экспорт настроек серверов VMS без паролей, сохранение при изменении SHA-256 и отчёт об отличиях в Telegram.',
    'trassir_vms_config_backup',
    true,
    'cron',
    NULL,
    '0 3 * * *',
    '{"include_channels":true,"include_ip_devices":true,"include_scripts":true,"keep_versions":14}'::jsonb,
    0,
    180,
    true
),
(
    'mcp-registry-maintenance',
    'Бэкап реестра MCP и очистка логов',
    'Ежедневный экспорт конфигурации trassir_mcp, очистка просроченных сессий/истории и контроль срока токенов tmcp_*.',
    'mcp_registry_maintenance',
    true,
    'cron',
    NULL,
    '30 3 * * *',
    '{"warn_days":[7,1],"audit_retention_days":90,"runs_retention_days":30,"keep_versions":14}'::jsonb,
    0,
    60,
    true
),
(
    'vms-user-security-audit',
    'Аудит пользователей и доступов VMS',
    'Сбор отчёта user_audit_report: новые и заблокированные учётные записи, ошибки входа и активные задачи экспорта.',
    'vms_user_security_audit',
    false,
    'cron',
    NULL,
    '0 8 * * *',
    '{"include_collector":true,"limit":20}'::jsonb,
    0,
    90,
    true
)
ON CONFLICT (slug) DO NOTHING;

-- 3. SECURITY DEFINER Functions for Poll Cache & Scheduler --------------------------------

CREATE FUNCTION mcp_admin.upsert_server_poll_health(
    p_server_id text, p_ok boolean, p_health_json text, p_error text, p_duration_ms integer
) RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_json jsonb := nullif(btrim(coalesce(p_health_json, '')), '')::jsonb;
BEGIN
    IF NOT EXISTS (SELECT 1 FROM mcp_registry.servers WHERE id = p_server_id AND enabled) THEN
        RETURN;
    END IF;
    INSERT INTO mcp_registry.server_poll_cache (
        server_id, health_ok, health_json, health_error, health_polled_at, health_duration_ms, updated_at
    ) VALUES (
        p_server_id, coalesce(p_ok, false), v_json, left(p_error, 1024),
        clock_timestamp(), p_duration_ms, clock_timestamp()
    )
    ON CONFLICT (server_id) DO UPDATE SET
        health_ok = EXCLUDED.health_ok,
        health_json = CASE WHEN EXCLUDED.health_ok THEN EXCLUDED.health_json ELSE NULL END,
        health_error = EXCLUDED.health_error,
        health_polled_at = EXCLUDED.health_polled_at,
        health_duration_ms = EXCLUDED.health_duration_ms,
        updated_at = clock_timestamp();
    PERFORM pg_catalog.pg_notify('trassir_cache_invalidate', p_server_id || ':health');
END $$;

CREATE FUNCTION mcp_admin.upsert_server_poll_channels(
    p_server_id text, p_channels_json text, p_count integer, p_error text
) RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_json jsonb := nullif(btrim(coalesce(p_channels_json, '')), '')::jsonb;
BEGIN
    IF NOT EXISTS (SELECT 1 FROM mcp_registry.servers WHERE id = p_server_id AND enabled) THEN
        RETURN;
    END IF;
    INSERT INTO mcp_registry.server_poll_cache (
        server_id, channels_json, channels_count, channels_error, channels_polled_at, updated_at
    ) VALUES (
        p_server_id, v_json, p_count, left(p_error, 1024), clock_timestamp(), clock_timestamp()
    )
    ON CONFLICT (server_id) DO UPDATE SET
        channels_json = COALESCE(EXCLUDED.channels_json, mcp_registry.server_poll_cache.channels_json),
        channels_count = COALESCE(EXCLUDED.channels_count, mcp_registry.server_poll_cache.channels_count),
        channels_error = EXCLUDED.channels_error,
        channels_polled_at = EXCLUDED.channels_polled_at,
        updated_at = clock_timestamp();
    PERFORM pg_catalog.pg_notify('trassir_cache_invalidate', p_server_id || ':channels');
END $$;

CREATE FUNCTION mcp_admin.upsert_server_poll_objects(
    p_server_id text, p_objects_json text, p_count integer, p_error text
) RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_json jsonb := nullif(btrim(coalesce(p_objects_json, '')), '')::jsonb;
BEGIN
    IF NOT EXISTS (SELECT 1 FROM mcp_registry.servers WHERE id = p_server_id AND enabled) THEN
        RETURN;
    END IF;
    INSERT INTO mcp_registry.server_poll_cache (
        server_id, objects_json, objects_count, objects_error, objects_polled_at, updated_at
    ) VALUES (
        p_server_id, v_json, p_count, left(p_error, 1024), clock_timestamp(), clock_timestamp()
    )
    ON CONFLICT (server_id) DO UPDATE SET
        objects_json = COALESCE(EXCLUDED.objects_json, mcp_registry.server_poll_cache.objects_json),
        objects_count = COALESCE(EXCLUDED.objects_count, mcp_registry.server_poll_cache.objects_count),
        objects_error = EXCLUDED.objects_error,
        objects_polled_at = EXCLUDED.objects_polled_at,
        updated_at = clock_timestamp();
    PERFORM pg_catalog.pg_notify('trassir_cache_invalidate', p_server_id || ':objects');
END $$;

CREATE FUNCTION mcp_admin.list_server_poll_statuses()
RETURNS TABLE(
    server_id text, health_ok boolean, health_json text, health_error text, health_polled_at text,
    health_duration_ms integer, channels_count integer, channels_error text, channels_polled_at text,
    objects_count integer, objects_error text, objects_polled_at text
) LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT c.server_id, c.health_ok, c.health_json::text, c.health_error,
           to_char(c.health_polled_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
           c.health_duration_ms, c.channels_count, c.channels_error,
           to_char(c.channels_polled_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
           c.objects_count, c.objects_error,
           to_char(c.objects_polled_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')
    FROM mcp_registry.server_poll_cache c
    ORDER BY c.server_id
$$;

CREATE FUNCTION mcp_admin.read_server_poll_channels(p_server_id text)
RETURNS text LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT channels_json::text FROM mcp_registry.server_poll_cache WHERE server_id = p_server_id
$$;

CREATE FUNCTION mcp_admin.list_scheduler_jobs()
RETURNS TABLE(
    id text, slug text, name text, description text, action_kind text, enabled boolean,
    schedule_kind text, interval_secs integer, cron_expr text, tz_offset_mins integer,
    server_ids text[], params_json text, cooldown_secs integer, timeout_secs integer,
    notify_telegram boolean, telegram_chat_id text, telegram_thread_id bigint,
    next_run_at text, last_run_at text, last_status text, last_summary text,
    last_error text, last_duration_ms integer
) LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT j.id::text, j.slug, j.name, j.description, j.action_kind, j.enabled,
           j.schedule_kind, j.interval_secs, j.cron_expr, j.tz_offset_mins,
           j.server_ids, j.params::text, j.cooldown_secs, j.timeout_secs,
           j.notify_telegram, j.telegram_chat_id, j.telegram_thread_id,
           to_char(j.next_run_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
           to_char(j.last_run_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
           j.last_status, j.last_summary, j.last_error, j.last_duration_ms
    FROM mcp_admin.scheduler_jobs j
    ORDER BY (j.slug IS NULL) ASC, j.created_at ASC, j.name ASC
$$;

CREATE FUNCTION mcp_admin.upsert_scheduler_job(
    p_id text, p_name text, p_description text, p_action_kind text, p_enabled boolean,
    p_schedule_kind text, p_interval_secs integer, p_cron_expr text, p_tz_offset_mins integer,
    p_server_ids text[], p_params_json text, p_cooldown_secs integer, p_timeout_secs integer,
    p_notify_telegram boolean, p_telegram_chat_id text, p_telegram_thread_id bigint,
    p_next_run_epoch bigint
) RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    uid uuid;
    parsed_params jsonb;
    next_ts timestamptz;
BEGIN
    IF p_name IS NULL OR btrim(p_name) = '' OR octet_length(p_name) > 128 OR p_name ~ '[[:cntrl:]]' THEN
        RAISE EXCEPTION 'Invalid scheduler job name' USING ERRCODE = '22023';
    END IF;
    BEGIN
        parsed_params := coalesce(nullif(btrim(p_params_json), ''), '{}')::jsonb;
    EXCEPTION WHEN others THEN
        RAISE EXCEPTION 'Invalid scheduler job params JSON' USING ERRCODE = '22023';
    END;
    IF jsonb_typeof(parsed_params) <> 'object' THEN
        RAISE EXCEPTION 'Scheduler job params must be a JSON object' USING ERRCODE = '22023';
    END IF;
    next_ts := CASE
        WHEN p_next_run_epoch IS NOT NULL THEN to_timestamp(p_next_run_epoch)
        ELSE clock_timestamp()
    END;

    IF p_id IS NULL OR btrim(p_id) = '' THEN
        INSERT INTO mcp_admin.scheduler_jobs (
            name, description, action_kind, enabled, schedule_kind, interval_secs, cron_expr,
            tz_offset_mins, server_ids, params, cooldown_secs, timeout_secs,
            notify_telegram, telegram_chat_id, telegram_thread_id, next_run_at
        ) VALUES (
            btrim(p_name), coalesce(p_description, ''), p_action_kind, coalesce(p_enabled, true),
            p_schedule_kind, p_interval_secs, nullif(btrim(coalesce(p_cron_expr, '')), ''),
            coalesce(p_tz_offset_mins, 180), coalesce(p_server_ids, '{}'), parsed_params,
            coalesce(p_cooldown_secs, 300), coalesce(p_timeout_secs, 60),
            coalesce(p_notify_telegram, true), nullif(btrim(coalesce(p_telegram_chat_id, '')), ''),
            p_telegram_thread_id, next_ts
        ) RETURNING id INTO uid;
    ELSE
        uid := mcp_admin.parse_uuid(p_id);
        UPDATE mcp_admin.scheduler_jobs SET
            name = btrim(p_name),
            description = coalesce(p_description, description),
            action_kind = CASE WHEN slug IS NULL THEN p_action_kind ELSE action_kind END,
            enabled = coalesce(p_enabled, enabled),
            schedule_kind = p_schedule_kind,
            interval_secs = p_interval_secs,
            cron_expr = nullif(btrim(coalesce(p_cron_expr, '')), ''),
            tz_offset_mins = coalesce(p_tz_offset_mins, tz_offset_mins),
            server_ids = coalesce(p_server_ids, '{}'),
            params = parsed_params,
            cooldown_secs = coalesce(p_cooldown_secs, cooldown_secs),
            timeout_secs = coalesce(p_timeout_secs, timeout_secs),
            notify_telegram = coalesce(p_notify_telegram, notify_telegram),
            telegram_chat_id = nullif(btrim(coalesce(p_telegram_chat_id, '')), ''),
            telegram_thread_id = p_telegram_thread_id,
            next_run_at = CASE WHEN p_next_run_epoch IS NOT NULL THEN next_ts ELSE next_run_at END,
            updated_at = clock_timestamp()
        WHERE id = uid;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'Scheduler job not found' USING ERRCODE = 'P0002';
        END IF;
    END IF;
    RETURN uid::text;
END $$;

CREATE FUNCTION mcp_admin.delete_scheduler_job(p_id text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    uid uuid := mcp_admin.parse_uuid(p_id);
    v_slug text;
BEGIN
    SELECT slug INTO v_slug FROM mcp_admin.scheduler_jobs WHERE id = uid;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Scheduler job not found' USING ERRCODE = 'P0002';
    END IF;
    IF v_slug IS NOT NULL THEN
        RAISE EXCEPTION 'Built-in scheduler job cannot be deleted; disable it instead' USING ERRCODE = '22023';
    END IF;
    DELETE FROM mcp_admin.scheduler_jobs WHERE id = uid;
END $$;

CREATE FUNCTION mcp_admin.claim_due_scheduler_jobs(p_limit integer)
RETURNS TABLE(
    id text, slug text, name text, action_kind text, schedule_kind text, interval_secs integer,
    cron_expr text, tz_offset_mins integer, server_ids text[], params_json text,
    cooldown_secs integer, timeout_secs integer, notify_telegram boolean,
    telegram_chat_id text, telegram_thread_id bigint
) LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    RETURN QUERY
    WITH picked AS (
        SELECT j.id
        FROM mcp_admin.scheduler_jobs j
        WHERE j.enabled
          AND j.next_run_at <= clock_timestamp()
          AND (
              j.last_status IS DISTINCT FROM 'running'
              OR j.last_run_at IS NULL
              OR j.last_run_at < clock_timestamp() - make_interval(secs => greatest(j.timeout_secs * 2, 120))
          )
        ORDER BY j.next_run_at ASC
        FOR UPDATE OF j SKIP LOCKED
        LIMIT least(greatest(coalesce(p_limit, 4), 1), 16)
    ),
    updated AS (
        UPDATE mcp_admin.scheduler_jobs j
        SET last_status = 'running',
            last_run_at = clock_timestamp(),
            updated_at = clock_timestamp()
        FROM picked p
        WHERE j.id = p.id
        RETURNING j.*
    )
    SELECT u.id::text, u.slug, u.name, u.action_kind, u.schedule_kind, u.interval_secs,
           u.cron_expr, u.tz_offset_mins, u.server_ids, u.params::text,
           u.cooldown_secs, u.timeout_secs, u.notify_telegram,
           u.telegram_chat_id, u.telegram_thread_id
    FROM updated u;
END $$;

CREATE FUNCTION mcp_admin.claim_scheduler_job_by_id(p_id text)
RETURNS TABLE(
    id text, slug text, name text, action_kind text, schedule_kind text, interval_secs integer,
    cron_expr text, tz_offset_mins integer, server_ids text[], params_json text,
    cooldown_secs integer, timeout_secs integer, notify_telegram boolean,
    telegram_chat_id text, telegram_thread_id bigint
) LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    uid uuid := mcp_admin.parse_uuid(p_id);
BEGIN
    RETURN QUERY
    UPDATE mcp_admin.scheduler_jobs j
    SET last_status = 'running',
        last_run_at = clock_timestamp(),
        updated_at = clock_timestamp()
    WHERE j.id = uid
      AND (
          j.last_status IS DISTINCT FROM 'running'
          OR j.last_run_at IS NULL
          OR j.last_run_at < clock_timestamp() - make_interval(secs => greatest(j.timeout_secs * 2, 120))
      )
    RETURNING j.id::text, j.slug, j.name, j.action_kind, j.schedule_kind, j.interval_secs,
              j.cron_expr, j.tz_offset_mins, j.server_ids, j.params::text,
              j.cooldown_secs, j.timeout_secs, j.notify_telegram,
              j.telegram_chat_id, j.telegram_thread_id;
END $$;

CREATE FUNCTION mcp_admin.start_scheduler_run(p_job_id text, p_trigger_kind text)
RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    uid uuid := mcp_admin.parse_uuid(p_job_id);
    v_kind text;
    v_run_id bigint;
BEGIN
    SELECT action_kind INTO v_kind FROM mcp_admin.scheduler_jobs WHERE id = uid;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Scheduler job not found' USING ERRCODE = 'P0002';
    END IF;
    INSERT INTO mcp_admin.scheduler_runs (job_id, action_kind, trigger_kind, status)
    VALUES (uid, v_kind, CASE WHEN p_trigger_kind = 'manual' THEN 'manual' ELSE 'schedule' END, 'running')
    RETURNING id INTO v_run_id;
    RETURN v_run_id;
END $$;

CREATE FUNCTION mcp_admin.finish_scheduler_run(
    p_run_id bigint, p_job_id text, p_status text, p_summary text,
    p_details_json text, p_duration_ms integer, p_next_run_epoch bigint
) RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    uid uuid := mcp_admin.parse_uuid(p_job_id);
    parsed_details jsonb;
    v_status text := CASE WHEN p_status IN ('ok','partial','error','skipped') THEN p_status ELSE 'error' END;
    v_next timestamptz := to_timestamp(p_next_run_epoch);
BEGIN
    BEGIN
        parsed_details := coalesce(nullif(btrim(p_details_json), ''), '{}')::jsonb;
    EXCEPTION WHEN others THEN
        parsed_details := '{}'::jsonb;
    END;
    UPDATE mcp_admin.scheduler_runs SET
        finished_at = clock_timestamp(),
        status = v_status,
        summary = left(coalesce(p_summary, ''), 1024),
        details = parsed_details,
        duration_ms = p_duration_ms
    WHERE id = p_run_id;

    UPDATE mcp_admin.scheduler_jobs SET
        next_run_at = v_next,
        last_status = v_status,
        last_summary = left(coalesce(p_summary, ''), 1024),
        last_error = CASE WHEN v_status = 'error' THEN left(coalesce(p_summary, ''), 1024) ELSE '' END,
        last_duration_ms = p_duration_ms,
        updated_at = clock_timestamp()
    WHERE id = uid;
END $$;

CREATE FUNCTION mcp_admin.list_scheduler_runs(p_job_id text, p_limit integer)
RETURNS TABLE(
    id bigint, job_id text, job_name text, action_kind text, trigger_kind text,
    started_at text, finished_at text, status text, summary text, details_json text, duration_ms integer
) LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT r.id, r.job_id::text, j.name, r.action_kind, r.trigger_kind,
           to_char(r.started_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
           to_char(r.finished_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
           r.status, r.summary, r.details::text, r.duration_ms
    FROM mcp_admin.scheduler_runs r
    JOIN mcp_admin.scheduler_jobs j ON j.id = r.job_id
    WHERE p_job_id IS NULL OR btrim(p_job_id) = '' OR r.job_id = mcp_admin.parse_uuid(p_job_id)
    ORDER BY r.id DESC
    LIMIT least(greatest(coalesce(p_limit, 50), 1), 300)
$$;

CREATE FUNCTION mcp_admin.get_scheduler_state(p_job_id text, p_key text)
RETURNS text LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT state_value::text
    FROM mcp_admin.scheduler_state
    WHERE job_id = mcp_admin.parse_uuid(p_job_id) AND state_key = p_key
$$;

CREATE FUNCTION mcp_admin.set_scheduler_state(p_job_id text, p_key text, p_value_json text)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    uid uuid := mcp_admin.parse_uuid(p_job_id);
    parsed jsonb := coalesce(nullif(btrim(p_value_json), ''), 'null')::jsonb;
BEGIN
    INSERT INTO mcp_admin.scheduler_state (job_id, state_key, state_value, updated_at)
    VALUES (uid, p_key, parsed, clock_timestamp())
    ON CONFLICT (job_id, state_key) DO UPDATE SET
        state_value = EXCLUDED.state_value,
        updated_at = clock_timestamp();
END $$;

CREATE FUNCTION mcp_admin.save_vms_config_snapshot(
    p_server_id text, p_sha256_hex text, p_diff_summary text, p_payload_json text, p_keep integer
) RETURNS TABLE(saved boolean, snapshot_id text, previous_sha256 text, previous_payload text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_prev_sha text;
    v_prev_payload text;
    v_new_id uuid;
    v_keep integer := least(greatest(coalesce(p_keep, 14), 1), 100);
BEGIN
    SELECT sha256_hex, payload::text INTO v_prev_sha, v_prev_payload
    FROM mcp_admin.vms_config_snapshots
    WHERE server_id = p_server_id
    ORDER BY created_at DESC
    LIMIT 1;

    IF v_prev_sha = p_sha256_hex THEN
        RETURN QUERY SELECT false, NULL::text, v_prev_sha, NULL::text;
        RETURN;
    END IF;

    INSERT INTO mcp_admin.vms_config_snapshots (server_id, sha256_hex, diff_summary, payload)
    VALUES (p_server_id, p_sha256_hex, left(coalesce(p_diff_summary, ''), 2048), p_payload_json::jsonb)
    RETURNING id INTO v_new_id;

    DELETE FROM mcp_admin.vms_config_snapshots
    WHERE id IN (
        SELECT id FROM mcp_admin.vms_config_snapshots
        WHERE server_id = p_server_id
        ORDER BY created_at DESC
        OFFSET v_keep
    );

    RETURN QUERY SELECT true, v_new_id::text, v_prev_sha, v_prev_payload;
END $$;

CREATE FUNCTION mcp_admin.list_vms_config_snapshots(p_server_id text, p_limit integer)
RETURNS TABLE(id text, server_id text, sha256_hex text, diff_summary text, created_at text, size_bytes integer)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT id::text, server_id, sha256_hex, diff_summary,
           to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
           octet_length(payload::text)
    FROM mcp_admin.vms_config_snapshots
    WHERE p_server_id IS NULL OR btrim(p_server_id) = '' OR server_id = p_server_id
    ORDER BY created_at DESC
    LIMIT least(greatest(coalesce(p_limit, 30), 1), 200)
$$;

CREATE FUNCTION mcp_admin.get_vms_config_snapshot(p_id text)
RETURNS text LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT payload::text FROM mcp_admin.vms_config_snapshots WHERE id = mcp_admin.parse_uuid(p_id)
$$;

CREATE FUNCTION mcp_admin.save_registry_snapshot(
    p_sha256_hex text, p_includes_secrets boolean, p_payload_json text, p_keep integer
) RETURNS TABLE(saved boolean, snapshot_id text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_prev_sha text;
    v_new_id uuid;
    v_keep integer := least(greatest(coalesce(p_keep, 14), 1), 100);
BEGIN
    SELECT sha256_hex INTO v_prev_sha
    FROM mcp_admin.registry_snapshots
    ORDER BY created_at DESC
    LIMIT 1;

    IF v_prev_sha = p_sha256_hex THEN
        RETURN QUERY SELECT false, NULL::text;
        RETURN;
    END IF;

    INSERT INTO mcp_admin.registry_snapshots (sha256_hex, includes_secrets, payload)
    VALUES (p_sha256_hex, coalesce(p_includes_secrets, false), p_payload_json::jsonb)
    RETURNING id INTO v_new_id;

    DELETE FROM mcp_admin.registry_snapshots
    WHERE id IN (
        SELECT id FROM mcp_admin.registry_snapshots
        ORDER BY created_at DESC
        OFFSET v_keep
    );

    RETURN QUERY SELECT true, v_new_id::text;
END $$;

CREATE FUNCTION mcp_admin.list_registry_snapshots(p_limit integer)
RETURNS TABLE(id text, sha256_hex text, includes_secrets boolean, created_at text, size_bytes integer)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT id::text, sha256_hex, includes_secrets,
           to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
           octet_length(payload::text)
    FROM mcp_admin.registry_snapshots
    ORDER BY created_at DESC
    LIMIT least(greatest(coalesce(p_limit, 20), 1), 100)
$$;

CREATE FUNCTION mcp_admin.get_registry_snapshot(p_id text)
RETURNS text LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT payload::text FROM mcp_admin.registry_snapshots WHERE id = mcp_admin.parse_uuid(p_id)
$$;

CREATE FUNCTION mcp_admin.run_registry_maintenance(
    p_audit_days integer, p_runs_days integer
) RETURNS TABLE(expired_sessions integer, pruned_audit integer, pruned_runs integer, expiring_tokens_json text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_sessions integer := 0;
    v_audit integer := 0;
    v_runs integer := 0;
    v_expiring jsonb;
    v_audit_days integer := least(greatest(coalesce(p_audit_days, 90), 1), 3650);
    v_runs_days integer := least(greatest(coalesce(p_runs_days, 30), 1), 3650);
BEGIN
    DELETE FROM mcp_admin.sessions WHERE expires_at <= clock_timestamp();
    GET DIAGNOSTICS v_sessions = ROW_COUNT;

    DELETE FROM mcp_admin.audit_log
    WHERE recorded_at < clock_timestamp() - make_interval(days => v_audit_days);
    GET DIAGNOSTICS v_audit = ROW_COUNT;

    DELETE FROM mcp_admin.scheduler_runs
    WHERE started_at < clock_timestamp() - make_interval(days => v_runs_days);
    GET DIAGNOSTICS v_runs = ROW_COUNT;

    SELECT COALESCE(jsonb_agg(jsonb_build_object(
        'id', id::text,
        'name', name,
        'token_prefix', token_prefix,
        'expires_at', to_char(expires_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
        'days_left', greatest(0, floor(extract(epoch FROM (expires_at - clock_timestamp())) / 86400)::integer)
    ) ORDER BY expires_at ASC), '[]'::jsonb)
    INTO v_expiring
    FROM mcp_registry.mcp_tokens
    WHERE enabled
      AND expires_at IS NOT NULL
      AND expires_at > clock_timestamp()
      AND expires_at <= clock_timestamp() + interval '14 days';

    RETURN QUERY SELECT v_sessions, v_audit, v_runs, v_expiring::text;
END $$;

-- 4. Privileges ---------------------------------------------------------------------------

REVOKE ALL ON ALL TABLES IN SCHEMA mcp_admin FROM PUBLIC, trassir_admin, trassir_mcp;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA mcp_admin FROM PUBLIC, trassir_admin, trassir_mcp;

REVOKE ALL ON FUNCTION
    mcp_admin.upsert_server_poll_health(text, boolean, text, text, integer),
    mcp_admin.upsert_server_poll_channels(text, text, integer, text),
    mcp_admin.upsert_server_poll_objects(text, text, integer, text),
    mcp_admin.list_server_poll_statuses(),
    mcp_admin.read_server_poll_channels(text),
    mcp_admin.list_scheduler_jobs(),
    mcp_admin.upsert_scheduler_job(text, text, text, text, boolean, text, integer, text, integer, text[], text, integer, integer, boolean, text, bigint, bigint),
    mcp_admin.delete_scheduler_job(text),
    mcp_admin.claim_due_scheduler_jobs(integer),
    mcp_admin.claim_scheduler_job_by_id(text),
    mcp_admin.start_scheduler_run(text, text),
    mcp_admin.finish_scheduler_run(bigint, text, text, text, text, integer, bigint),
    mcp_admin.list_scheduler_runs(text, integer),
    mcp_admin.get_scheduler_state(text, text),
    mcp_admin.set_scheduler_state(text, text, text),
    mcp_admin.save_vms_config_snapshot(text, text, text, text, integer),
    mcp_admin.list_vms_config_snapshots(text, integer),
    mcp_admin.get_vms_config_snapshot(text),
    mcp_admin.save_registry_snapshot(text, boolean, text, integer),
    mcp_admin.list_registry_snapshots(integer),
    mcp_admin.get_registry_snapshot(text),
    mcp_admin.run_registry_maintenance(integer, integer)
    FROM PUBLIC, trassir_admin, trassir_mcp;

GRANT EXECUTE ON FUNCTION
    mcp_admin.upsert_server_poll_health(text, boolean, text, text, integer),
    mcp_admin.upsert_server_poll_channels(text, text, integer, text),
    mcp_admin.upsert_server_poll_objects(text, text, integer, text),
    mcp_admin.list_server_poll_statuses(),
    mcp_admin.read_server_poll_channels(text),
    mcp_admin.list_scheduler_jobs(),
    mcp_admin.upsert_scheduler_job(text, text, text, text, boolean, text, integer, text, integer, text[], text, integer, integer, boolean, text, bigint, bigint),
    mcp_admin.delete_scheduler_job(text),
    mcp_admin.claim_due_scheduler_jobs(integer),
    mcp_admin.claim_scheduler_job_by_id(text),
    mcp_admin.start_scheduler_run(text, text),
    mcp_admin.finish_scheduler_run(bigint, text, text, text, text, integer, bigint),
    mcp_admin.list_scheduler_runs(text, integer),
    mcp_admin.get_scheduler_state(text, text),
    mcp_admin.set_scheduler_state(text, text, text),
    mcp_admin.save_vms_config_snapshot(text, text, text, text, integer),
    mcp_admin.list_vms_config_snapshots(text, integer),
    mcp_admin.get_vms_config_snapshot(text),
    mcp_admin.save_registry_snapshot(text, boolean, text, integer),
    mcp_admin.list_registry_snapshots(integer),
    mcp_admin.get_registry_snapshot(text),
    mcp_admin.run_registry_maintenance(integer, integer)
    TO trassir_admin;

COMMIT;
