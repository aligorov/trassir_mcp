-- psql -X -v ON_ERROR_STOP=1 -f tests/registry_policy.sql
-- Use a disposable dedicated cluster, with 001 applied by the fixture administrator.
-- The test commits 002 in this scratch database; the test harness removes the cluster.
\set ON_ERROR_STOP on
DO $$ BEGIN
    IF current_database() <> 'trassir_mcp'
       OR current_setting('listen_addresses') <> ''
       OR current_setting('data_directory') NOT LIKE '%/tr-policy-%/pg'
       OR EXISTS (SELECT 1 FROM mcp_registry.servers) THEN
        RAISE EXCEPTION 'Test requires an empty isolated tr-policy-* fixture database';
    END IF;
END $$;
INSERT INTO mcp_registry.servers (id,name,url,username,password,enabled) VALUES
    ('existing','A','https://a.invalid','test','synthetic',true),
    ('disabled','B','https://b.invalid','test','synthetic',false);
\ir ../migrations/002_profiles_policy.sql

SET ROLE trassir_mcp;
DO $$ BEGIN
    IF (SELECT revision FROM mcp_registry.policy_revision) <> 1
       OR (SELECT count(*) FROM mcp_registry.operation_grants) <> 7
       OR EXISTS (SELECT 1 FROM mcp_registry.operation_grants
                  WHERE server_id <> 'existing' OR source_server_guid IS NOT NULL OR resource_guid IS NOT NULL)
       OR (SELECT array_agg(id) FROM mcp_registry.public_servers) IS DISTINCT FROM ARRAY['existing']
       OR (SELECT array_agg(id) FROM mcp_registry.enabled_servers) IS DISTINCT FROM ARRAY['existing'] THEN
        RAISE EXCEPTION 'Existing 001 configuration was not preserved';
    END IF;
    BEGIN
        PERFORM * FROM mcp_registry.grants;
        RAISE EXCEPTION 'Service can read the raw grants table';
    EXCEPTION WHEN insufficient_privilege THEN NULL; END;
    BEGIN
        UPDATE mcp_registry.policy_state SET revision=9;
        RAISE EXCEPTION 'Service can change revision';
    EXCEPTION WHEN insufficient_privilege THEN NULL; END;
END $$;
RESET ROLE;

INSERT INTO mcp_registry.servers (id,name,url,username,password) VALUES
    ('new','C','https://c.invalid','test','synthetic');
INSERT INTO mcp_registry.subjects VALUES ('another',true);
INSERT INTO mcp_registry.grants VALUES ('another','new','list_servers',NULL,NULL);
SET ROLE trassir_mcp;
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM mcp_registry.enabled_servers WHERE id='new') THEN
        RAISE EXCEPTION 'Grant of another subject exposed an executor credential';
    END IF;
END $$;
RESET ROLE;

INSERT INTO mcp_registry.grants VALUES
    ('trassir_mcp','new','list_channels',NULL,'CAM'),
    ('trassir_mcp','new','list_channels','REMOTE','CAM');
DO $$ BEGIN
    BEGIN
        INSERT INTO mcp_registry.grants VALUES ('trassir_mcp','new','get_screenshot',NULL,'CAM');
        RAISE EXCEPTION 'Scoped screenshot grant was accepted';
    EXCEPTION WHEN check_violation THEN NULL; END;
END $$;
SET ROLE trassir_mcp;
DO $$ BEGIN
    IF (SELECT array_agg(coalesce(source_server_guid,'local') ORDER BY source_server_guid NULLS FIRST)
        FROM mcp_registry.operation_grants WHERE server_id='new' AND resource_guid='CAM')
        IS DISTINCT FROM ARRAY['local','REMOTE']
       OR EXISTS (SELECT 1 FROM mcp_registry.public_servers WHERE id='new')
       OR NOT EXISTS (SELECT 1 FROM mcp_registry.enabled_servers WHERE id='new') THEN
        RAISE EXCEPTION 'Resource scope or visibility of node metadata incorrect';
    END IF;
END $$;
RESET ROLE;

CREATE TEMP TABLE baseline_revision AS SELECT revision FROM mcp_registry.policy_revision;
BEGIN;
INSERT INTO mcp_registry.server_capabilities VALUES ('new','list_channels',false);
ROLLBACK;
DO $$ BEGIN
    IF (SELECT revision FROM mcp_registry.policy_revision) <> (SELECT revision FROM baseline_revision) THEN
        RAISE EXCEPTION 'Rollback changed revision';
    END IF;
END $$;
INSERT INTO mcp_registry.server_capabilities VALUES ('new','list_channels',false);
DO $$ BEGIN
    IF (SELECT revision FROM mcp_registry.policy_revision) <= (SELECT revision FROM baseline_revision) THEN
        RAISE EXCEPTION 'Committed change did not advance revision';
    END IF;
END $$;

SET ROLE trassir_mcp;
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM mcp_registry.enabled_servers WHERE id='new') THEN
        RAISE EXCEPTION 'Capability revocation did not hide the node';
    END IF;
END $$;
RESET ROLE;
UPDATE mcp_registry.subjects SET enabled=false WHERE subject_role='trassir_mcp';
SET ROLE trassir_mcp;
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM mcp_registry.operation_grants)
       OR EXISTS (SELECT 1 FROM mcp_registry.enabled_servers) THEN
        RAISE EXCEPTION 'Disabled subject still has access';
    END IF;
END $$;
RESET ROLE;
