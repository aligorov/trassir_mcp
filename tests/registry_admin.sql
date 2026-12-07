-- Isolated peer fixture, after 001/002 and CREATE ROLE trassir_admin LOGIN NOINHERIT.
\set ON_ERROR_STOP on
DO $$ BEGIN
    IF current_database()<>'trassir_mcp' OR current_setting('listen_addresses')<>''
       OR current_setting('data_directory') NOT LIKE '%/tr-admin-%/pg'
       OR EXISTS (SELECT 1 FROM mcp_registry.servers) THEN
        RAISE EXCEPTION 'Test requires an empty isolated tr-admin-* fixture database';
    END IF;
END $$;
\ir ../migrations/005_admin.sql

SET ROLE trassir_mcp;
DO $$ BEGIN
    BEGIN PERFORM * FROM mcp_admin.list_servers(); RAISE EXCEPTION 'MCP role accessed panel';
    EXCEPTION WHEN insufficient_privilege THEN NULL; END;
END $$;
RESET ROLE;
SET ROLE trassir_admin;
DO $$ DECLARE token_a bytea := decode(repeat('cd',32),'hex'); token_b bytea:=decode(repeat('ef',32),'hex');
BEGIN
    IF mcp_admin.token_matches(token_a) THEN RAISE EXCEPTION 'Unbootstrapped token matched'; END IF;
    PERFORM mcp_admin.set_token_digest(token_a);
    IF NOT mcp_admin.token_matches(token_a) OR mcp_admin.token_matches(token_b) OR mcp_admin.token_matches(NULL) THEN
        RAISE EXCEPTION 'Token verification failed';
    END IF;
    PERFORM mcp_admin.set_token_digest(token_b);
    IF mcp_admin.token_matches(token_a) OR NOT mcp_admin.token_matches(token_b) THEN RAISE EXCEPTION 'Rotation failed'; END IF;
    BEGIN PERFORM * FROM mcp_registry.servers; RAISE EXCEPTION 'Panel can read raw servers';
    EXCEPTION WHEN insufficient_privilege THEN NULL; END;
    BEGIN PERFORM * FROM mcp_admin.panel_state; RAISE EXCEPTION 'Panel can read stored digest';
    EXCEPTION WHEN insufficient_privilege THEN NULL; END;
    BEGIN UPDATE mcp_registry.grants SET operation='list_servers'; RAISE EXCEPTION 'Panel can write raw grant table';
    EXCEPTION WHEN insufficient_privilege THEN NULL; END;
END $$;
SELECT mcp_admin.upsert_server(true,'demo','Demo','https://test.invalid:8443','fixture','sample-1','sample-sdk',
                              'sample-ca',false,true,'dssl_query','build-A',NULL,ARRAY['list_servers','get_events']);
DO $$ DECLARE node jsonb; BEGIN
    SELECT to_jsonb(s) INTO STRICT node FROM mcp_admin.list_servers() s;
    IF node->'operations'<> '["get_events","list_servers"]'::jsonb OR node->>'has_ca'<>'true'
       OR node->>'has_sdk_password'<>'true' OR node->>'has_password'<>'true'
       OR node->>'enabled'<>'false' OR node->>'read_only'<>'true' OR node ?| ARRAY['ca_pem','sdk_password','password'] THEN
        RAISE EXCEPTION 'Incorrect public server projection';
    END IF;
    BEGIN
        PERFORM mcp_admin.upsert_server(false,'demo','Demo','https://different.invalid','fixture',NULL,NULL,NULL,
                                      true,true,'dssl_query',NULL,NULL,NULL);
        RAISE EXCEPTION 'Reused credentials at a new origin';
    EXCEPTION WHEN invalid_parameter_value THEN NULL; END;
    BEGIN
        PERFORM mcp_admin.upsert_server(false,'demo','Changed','https://test.invalid:8443','fixture',NULL,NULL,NULL,
                                      true,true,'dssl_query',NULL,NULL,ARRAY['settings_get']);
        RAISE EXCEPTION 'Extended grant accepted';
    EXCEPTION WHEN invalid_parameter_value THEN NULL; END;
    IF NOT EXISTS(SELECT FROM mcp_admin.list_servers() WHERE id='demo' AND NOT enabled AND name='Demo') THEN
        RAISE EXCEPTION 'Rejected operation changed server';
    END IF;
END $$;
RESET ROLE;
INSERT INTO mcp_registry.grants VALUES ('trassir_mcp','demo','list_channels',NULL,'CAM'),('trassir_mcp','demo','settings_get',NULL,NULL);
INSERT INTO mcp_registry.server_capabilities VALUES ('demo','get_objects',false);
INSERT INTO mcp_registry.subjects VALUES ('fixture_subject',true);
INSERT INTO mcp_registry.grants VALUES ('fixture_subject','demo','list_servers',NULL,NULL);
SET ROLE trassir_admin;
SELECT mcp_admin.upsert_server(false,'demo','Updated','https://test.invalid:8443','fixture',NULL,NULL,NULL,
                              true,false,'v2_bearer','build-A','fixture-os',ARRAY['get_objects']);
DO $$ BEGIN
    IF NOT EXISTS (SELECT FROM mcp_admin.connection('demo') WHERE password='sample-1' AND sdk_password='sample-sdk'
                   AND ca_pem='sample-ca' AND enabled AND NOT read_only AND screenshot_profile='v2_bearer') THEN
        RAISE EXCEPTION 'Credential preservation or update failed';
    END IF;
END $$;
SELECT mcp_admin.upsert_server(false,'demo','Updated','https://new.invalid','fixture','sample-2','','',false,true,'dssl_query',NULL,NULL,NULL);
DO $$ BEGIN
    IF NOT EXISTS (SELECT FROM mcp_admin.connection('demo') WHERE password='sample-2' AND sdk_password IS NULL AND ca_pem IS NULL)
       OR NOT EXISTS (SELECT FROM mcp_admin.list_servers() WHERE operations=ARRAY['get_objects']) THEN
        RAISE EXCEPTION 'Explicit clear, credential rotation or NULL-grants preservation failed';
    END IF;
END $$;
RESET ROLE;
DO $$ BEGIN
    IF (SELECT count(*) FROM mcp_registry.grants WHERE server_id='demo')<>4
       OR NOT EXISTS (SELECT FROM mcp_registry.grants WHERE resource_guid='CAM')
       OR NOT EXISTS (SELECT FROM mcp_registry.grants WHERE operation='settings_get')
       OR NOT EXISTS (SELECT FROM mcp_registry.grants WHERE subject_role='fixture_subject')
       OR NOT EXISTS (SELECT FROM mcp_registry.server_capabilities WHERE server_id='demo' AND operation='get_objects' AND NOT enabled) THEN
        RAISE EXCEPTION 'Home-grown grant, per-camera scope or capability override was overwritten';
    END IF;
END $$;
