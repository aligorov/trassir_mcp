-- Run as a fixture administrator in an empty tr-analytics-* cluster with 001 and 002 applied.
\set ON_ERROR_STOP on
DO $$ BEGIN
    IF current_database()<>'trassir_mcp' OR current_setting('listen_addresses')<>''
       OR current_setting('data_directory') NOT LIKE '%/tr-analytics-%/pg'
       OR EXISTS (SELECT 1 FROM mcp_registry.servers) THEN
        RAISE EXCEPTION 'Test requires an isolated tr-analytics-* fixture database';
    END IF;
END $$;
\ir ../migrations/004_analytics_profiles.sql
INSERT INTO mcp_registry.servers(id,name,url,username,password,vms_build) VALUES
    ('node','Node','https://node.invalid','vms','synthetic','vms-1'),
    ('other','Other','https://other.invalid','vms','synthetic','vms-2');
INSERT INTO mcp_registry.analytics_profiles(server_id,socket_dir,port,dbname,vms_build) VALUES
    ('node','/private/tmp/tr-analytics-data',55432,'events_fixture','vms-1');
INSERT INTO mcp_registry.grants(subject_role,server_id,operation)
    SELECT 'trassir_mcp','node',operation FROM mcp_registry.operations
    WHERE operation IN ('pg_list_tables','pg_describe_table','pg_query_readonly','pg_search_analytics');
INSERT INTO mcp_registry.server_capabilities(server_id,operation,enabled)
    VALUES ('node','pg_search_analytics',true);

SET ROLE trassir_mcp;
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM mcp_registry.analytics_sources) THEN
        RAISE EXCEPTION 'Disabled profile is visible';
    END IF;
    IF EXISTS (SELECT 1 FROM mcp_registry.operation_grants
               WHERE operation LIKE 'pg_%') THEN
        RAISE EXCEPTION 'Disabled profile exposes PG operations';
    END IF;
END $$;
RESET ROLE;
UPDATE mcp_registry.analytics_profiles SET enabled=true WHERE server_id='node';
SET ROLE trassir_mcp;
DO $$ BEGIN
    IF (SELECT count(*) FROM mcp_registry.analytics_sources) <> 1
       OR (SELECT dbname FROM mcp_registry.analytics_sources) <> 'events_fixture'
       OR (SELECT server_id FROM mcp_registry.analytics_sources) <> 'node'
       OR NOT EXISTS (SELECT 1 FROM mcp_registry.operation_grants WHERE operation='pg_search_analytics')
       OR EXISTS (SELECT 1 FROM mcp_registry.operation_grants WHERE operation='pg_query_readonly') THEN
        RAISE EXCEPTION 'Enabled source does not gate effective policy';
    END IF;
END $$;
RESET ROLE;

UPDATE mcp_registry.servers SET vms_build='vms-2' WHERE id='node';
SET ROLE trassir_mcp;
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM mcp_registry.analytics_sources)
       OR EXISTS (SELECT 1 FROM mcp_registry.operation_grants WHERE operation LIKE 'pg_%') THEN
        RAISE EXCEPTION 'VMS build mismatch did not disable analytics';
    END IF;
END $$;
RESET ROLE;
UPDATE mcp_registry.servers SET vms_build='vms-1' WHERE id='node';
DO $$ BEGIN
    BEGIN
        UPDATE mcp_registry.analytics_profiles SET dbname='trassir_mcp' WHERE server_id='node';
        RAISE EXCEPTION 'Control database accepted as analytics source';
    EXCEPTION WHEN check_violation THEN NULL; END;
    BEGIN
        UPDATE mcp_registry.analytics_profiles SET socket_dir='127.0.0.1' WHERE server_id='node';
        RAISE EXCEPTION 'Network address accepted as socket directory';
    EXCEPTION WHEN check_violation THEN NULL; END;
    BEGIN
        UPDATE mcp_registry.analytics_profiles SET module='lpr' WHERE server_id='node';
        RAISE EXCEPTION 'Unsupported adapter module accepted';
    EXCEPTION WHEN check_violation THEN NULL; END;
END $$;
CREATE TEMP TABLE analytics_rev AS SELECT revision FROM mcp_registry.policy_revision;
UPDATE mcp_registry.analytics_profiles SET enabled=false WHERE server_id='node';
DO $$ BEGIN
    IF (SELECT revision FROM mcp_registry.policy_revision) <= (SELECT revision FROM analytics_rev) THEN
        RAISE EXCEPTION 'Profile change did not advance policy revision';
    END IF;
END $$;
UPDATE mcp_registry.analytics_profiles SET enabled=true WHERE server_id='node';
DELETE FROM mcp_registry.grants WHERE operation='pg_search_analytics' AND server_id='node';
SET ROLE trassir_mcp;
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM mcp_registry.analytics_sources) OR EXISTS (SELECT 1 FROM mcp_registry.enabled_servers) THEN
        RAISE EXCEPTION 'Source exposed after revocation';
    END IF;
    BEGIN
        PERFORM * FROM mcp_registry.analytics_profiles;
        RAISE EXCEPTION 'Executor can read raw connection profiles';
    EXCEPTION WHEN insufficient_privilege THEN NULL; END;
END $$;
RESET ROLE;

-- Build an owner-managed adapter in a SEPARATE fixture database, not in VMS or its schema.
CREATE DATABASE events_fixture;
\connect events_fixture
REVOKE ALL ON DATABASE events_fixture FROM PUBLIC;
GRANT CONNECT ON DATABASE events_fixture TO trassir_mcp;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
CREATE SCHEMA event_source;
CREATE TABLE event_source.synthetic_events (
    server_id text NOT NULL, event_id text NOT NULL, event_time_us bigint NOT NULL,
    event_type text NOT NULL, channel_guid text, private_note text,
    UNIQUE (server_id,event_time_us,event_id)
);
INSERT INTO event_source.synthetic_events VALUES
    ('node','a',10,'motion','camera','private-a'),('other','a',10,'motion','camera','private-b'),
    ('node','b',10,'motion','camera','private-c'),('node','c',21,'system',NULL,'private-d');
CREATE SCHEMA trassir_analytics;
CREATE VIEW trassir_analytics.events_v1 WITH (security_barrier=true) AS
    SELECT server_id,event_id,event_time_us,event_type,channel_guid FROM event_source.synthetic_events;
GRANT USAGE ON SCHEMA trassir_analytics TO trassir_mcp;
GRANT SELECT ON trassir_analytics.events_v1 TO trassir_mcp;
SET ROLE trassir_mcp;
BEGIN READ ONLY;
DO $$ BEGIN
    IF (SELECT array_agg(event_id ORDER BY event_time_us,event_id) FROM trassir_analytics.events_v1
        WHERE server_id='node' AND channel_guid='camera') IS DISTINCT FROM ARRAY['a','b'] THEN
        RAISE EXCEPTION 'Node and channel predicates or stable ordering incorrect';
    END IF;
    IF (SELECT event_id FROM trassir_analytics.events_v1 WHERE server_id='node' AND channel_guid='camera'
        AND (event_time_us,event_id)>(10,'a') ORDER BY event_time_us,event_id LIMIT 1) IS DISTINCT FROM 'b' THEN
        RAISE EXCEPTION 'Cursor skips an event at the same microsecond';
    END IF;
    BEGIN
        PERFORM private_note FROM event_source.synthetic_events;
        RAISE EXCEPTION 'Reader can access private base table';
    EXCEPTION WHEN insufficient_privilege THEN NULL; END;
    IF has_table_privilege(current_user,'trassir_analytics.events_v1','UPDATE') THEN
        RAISE EXCEPTION 'Reader can modify adapter view';
    END IF;
END $$;
COMMIT;
RESET ROLE;
