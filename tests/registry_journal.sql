-- Run via psql as the fixture administrator, in a fresh temp cluster with 001 applied.
\set ON_ERROR_STOP on
DO $$ BEGIN
    IF current_database()<>'trassir_mcp' OR current_setting('listen_addresses')<>''
       OR current_setting('data_directory') NOT LIKE '%/tr-journal-%/pg'
       OR EXISTS (SELECT 1 FROM mcp_registry.servers) THEN
        RAISE EXCEPTION 'Test requires an isolated tr-journal-* fixture database';
    END IF;
END $$;
\ir ../migrations/002_profiles_policy.sql
CREATE ROLE trassir_mcp_journal LOGIN NOINHERIT;
\ir ../migrations/003_operations.sql
INSERT INTO mcp_registry.operations(operation) VALUES ('fixture_update');
INSERT INTO mcp_registry.servers(id,name,url,username,password) VALUES
    ('demo','fixture','https://example.invalid','login','synthetic');
INSERT INTO mcp_registry.grants(subject_role,server_id,operation) VALUES ('trassir_mcp','demo','fixture_update');

SET ROLE trassir_mcp;
DO $$ BEGIN
    BEGIN
        PERFORM mcp_journal.get_items(gen_random_uuid());
        RAISE EXCEPTION 'Reader can invoke journal';
    EXCEPTION WHEN insufficient_privilege THEN NULL; END;
END $$;
RESET ROLE;
SET ROLE trassir_mcp_journal;
DO $$ BEGIN
    BEGIN
        PERFORM * FROM mcp_journal.operations;
        RAISE EXCEPTION 'Writer can read raw table';
    EXCEPTION WHEN insufficient_privilege THEN NULL; END;
    BEGIN
        UPDATE mcp_registry.settings SET log_level='debug';
        RAISE EXCEPTION 'Writer can modify registry';
    EXCEPTION WHEN insufficient_privilege THEN NULL; END;
    BEGIN
        PERFORM mcp_journal.transition_item(gen_random_uuid(),'demo',gen_random_uuid(),'succeeded',NULL,false);
        RAISE EXCEPTION 'Writer can invoke private helper';
    EXCEPTION WHEN insufficient_privilege THEN NULL; END;
END $$;

DO $$ DECLARE
    op_id uuid;
    key uuid := '10000000-0000-0000-0000-000000000001';
    item_a uuid := '20000000-0000-0000-0000-000000000001';
    item_b uuid := '20000000-0000-0000-0000-000000000002';
    fp bytea := decode(repeat('01',32),'hex');
BEGIN
    op_id := mcp_journal.start_operation(key,'fixture_update',fp,ARRAY['demo','demo'],ARRAY[item_a,item_b]);
    IF op_id <> mcp_journal.start_operation(key,'fixture_update',fp,ARRAY['demo','demo'],ARRAY[item_b,item_a]) THEN
        RAISE EXCEPTION 'Replay did not return original operation';
    END IF;
    BEGIN
        PERFORM mcp_journal.start_operation(key,'fixture_update',decode(repeat('02',32),'hex'),ARRAY['demo','demo'],ARRAY[item_a,item_b]);
        RAISE EXCEPTION 'Changed fingerprint accepted';
    EXCEPTION WHEN invalid_parameter_value THEN NULL; END;
    BEGIN
        PERFORM mcp_journal.start_operation(key,'fixture_update',fp,ARRAY['demo'],ARRAY[item_a]);
        RAISE EXCEPTION 'Changed target set accepted';
    EXCEPTION WHEN invalid_parameter_value THEN NULL; END;
    BEGIN
        PERFORM mcp_journal.claim_item(op_id,'demo',item_a);
        RAISE EXCEPTION 'Read-only server accepted a mutation';
    EXCEPTION WHEN insufficient_privilege THEN NULL; END;
END $$;
RESET ROLE;
UPDATE mcp_registry.servers SET read_only=false WHERE id='demo';
INSERT INTO mcp_registry.server_capabilities VALUES ('demo','fixture_update',true);
SET ROLE trassir_mcp_journal;
SELECT mcp_journal.start_operation('10000000-0000-0000-0000-000000000001','fixture_update',decode(repeat('01',32),'hex'),
    ARRAY['demo','demo'],ARRAY['20000000-0000-0000-0000-000000000001','20000000-0000-0000-0000-000000000002']::uuid[]) AS op_id \gset
-- Prepared failure prior to any send; claim or terminal overwrite must not be possible.
SELECT mcp_journal.record_item(:'op_id','demo','20000000-0000-0000-0000-000000000002','failed_before_send');
SELECT mcp_journal.claim_item(:'op_id','demo','20000000-0000-0000-0000-000000000001') AS first_claim \gset
\if :first_claim
\else
    DO $$ BEGIN RAISE EXCEPTION 'Initial claim rejected'; END $$;
\endif
SELECT mcp_journal.claim_item(:'op_id','demo','20000000-0000-0000-0000-000000000001') AS repeated_claim \gset
\if :repeated_claim
    DO $$ BEGIN RAISE EXCEPTION 'Replay returned a new permission to send'; END $$;
\endif
SELECT mcp_journal.record_item(:'op_id','demo','20000000-0000-0000-0000-000000000001','unknown_outcome');
RESET ROLE;
DELETE FROM mcp_registry.grants WHERE operation='fixture_update';
SET ROLE trassir_mcp_journal;
-- A trusted executor can still record what actually happened after the grant is revoked.
SELECT mcp_journal.reconcile_item(:'op_id','demo','20000000-0000-0000-0000-000000000001','verified_applied','30000000-0000-0000-0000-000000000001');
SELECT mcp_journal.reconcile_item(:'op_id','demo','20000000-0000-0000-0000-000000000001','verified_applied','30000000-0000-0000-0000-000000000001');
SELECT array_agg(state ORDER BY item_key)=ARRAY['verified_applied','failed_before_send'] AS partial_ok
    FROM mcp_journal.get_items(:'op_id') \gset
\if :partial_ok
\else
    DO $$ BEGIN RAISE EXCEPTION 'Partial outcomes are incorrect'; END $$;
\endif
RESET ROLE;
DO $$ BEGIN
    IF (SELECT count(*) FROM mcp_journal.transitions) <> 4 THEN RAISE EXCEPTION 'Repeated recording corrupted history'; END IF;
END $$;
