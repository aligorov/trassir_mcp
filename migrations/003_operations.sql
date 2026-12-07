-- Optional journal for a future trusted executor. Apply after 002 as the registry administrator.
-- Provision a dedicated unprivileged LOGIN trassir_mcp_journal and a restrictive local peer rule first.
-- The existing MCP service role does not receive journal privileges.
BEGIN;
SET LOCAL search_path = pg_catalog;
DO $$ BEGIN
    IF current_database() <> 'trassir_mcp' OR NOT EXISTS (
        SELECT 1 FROM pg_roles WHERE rolname='trassir_mcp_journal' AND rolcanlogin
          AND NOT (rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls)
    ) OR EXISTS (SELECT 1 FROM pg_auth_members WHERE member='trassir_mcp_journal'::regrole)
      OR EXISTS (SELECT 1 FROM pg_database WHERE datname=current_database() AND datdba='trassir_mcp_journal'::regrole)
      OR EXISTS (SELECT 1 FROM pg_namespace WHERE nspname='mcp_registry' AND nspowner='trassir_mcp_journal'::regrole)
      OR has_table_privilege('trassir_mcp_journal','mcp_registry.enabled_servers','SELECT') THEN
        RAISE EXCEPTION 'Provide a fresh isolated journal login without registry privileges, role memberships or ownership';
    END IF;
END $$;

CREATE SCHEMA mcp_journal;
REVOKE ALL ON SCHEMA mcp_journal FROM PUBLIC;
CREATE TABLE mcp_journal.operations (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    subject_role name NOT NULL,
    operation text NOT NULL CHECK (operation ~ '^[a-z][a-z0-9_]{0,95}$'),
    request_key uuid NOT NULL,
    public_fingerprint bytea NOT NULL CHECK (octet_length(public_fingerprint)=32),
    registered_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    registered_revision bigint NOT NULL,
    UNIQUE (subject_role,operation,request_key)
);
CREATE TABLE mcp_journal.items (
    operation_id uuid NOT NULL REFERENCES mcp_journal.operations,
    server_id text NOT NULL CHECK (server_id ~ '^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$'),
    item_key uuid NOT NULL,
    state text NOT NULL DEFAULT 'prepared' CHECK (state IN
        ('prepared','in_flight','failed_before_send','unknown_outcome','succeeded','verified_applied','verified_not_applied')),
    PRIMARY KEY (operation_id,server_id,item_key)
);
-- Keep transition history even when a later observation resolves an ambiguous result.
CREATE TABLE mcp_journal.transitions (
    operation_id uuid NOT NULL,
    server_id text NOT NULL,
    item_key uuid NOT NULL,
    event_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    state text NOT NULL,
    policy_revision bigint NOT NULL,
    reference_id uuid,
    FOREIGN KEY (operation_id,server_id,item_key) REFERENCES mcp_journal.items
);
CREATE INDEX transitions_item ON mcp_journal.transitions(operation_id,server_id,item_key,event_id DESC);

-- Inputs use IDs only. Fingerprint the canonical PUBLIC arguments and immutable credential-version IDs.
-- Never hash passwords, SID or user-entered secrets. Bind credentials from the registry outside this journal.
CREATE FUNCTION mcp_journal.start_operation(
    p_request uuid, p_operation text, p_public_fingerprint bytea, p_servers text[], p_items uuid[]
) RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE
    found_id uuid;
    previous_hash bytea;
    input_count integer := cardinality(p_items);
    current_revision bigint;
BEGIN
    IF p_request IS NULL OR p_operation IS NULL OR p_public_fingerprint IS NULL OR octet_length(p_public_fingerprint) <> 32
       OR input_count IS NULL OR input_count NOT BETWEEN 1 AND 256
       OR cardinality(p_servers) IS DISTINCT FROM input_count
       OR array_ndims(p_servers) <> 1 OR array_ndims(p_items) <> 1
       OR EXISTS (SELECT 1 FROM unnest(p_servers,p_items) AS x(s,k)
                  WHERE s IS NULL OR s !~ '^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$' OR k IS NULL)
       OR (SELECT count(DISTINCT (s,k)) FROM unnest(p_servers,p_items) AS x(s,k)) <> input_count THEN
        RAISE EXCEPTION 'Invalid request signature or target set' USING ERRCODE='22023';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM mcp_registry.operations WHERE operation=p_operation) AND
       NOT EXISTS (SELECT 1 FROM mcp_journal.operations WHERE subject_role='trassir_mcp'
                   AND operation=p_operation AND request_key=p_request) THEN
        RAISE EXCEPTION 'Unregistered operation' USING ERRCODE='22023';
    END IF;
    SELECT revision INTO STRICT current_revision FROM mcp_registry.policy_state WHERE singleton;
    INSERT INTO mcp_journal.operations(subject_role,operation,request_key,public_fingerprint,registered_revision)
        VALUES ('trassir_mcp',p_operation,p_request,p_public_fingerprint,current_revision)
        ON CONFLICT (subject_role,operation,request_key) DO NOTHING RETURNING id INTO found_id;
    IF found_id IS NOT NULL THEN
        INSERT INTO mcp_journal.items(operation_id,server_id,item_key)
            SELECT found_id,s,k FROM unnest(p_servers,p_items) AS x(s,k);
        RETURN found_id;
    END IF;
    SELECT id,public_fingerprint INTO STRICT found_id,previous_hash FROM mcp_journal.operations
        WHERE subject_role='trassir_mcp' AND operation=p_operation AND request_key=p_request;
    IF previous_hash <> p_public_fingerprint OR
        (SELECT count(*) FROM mcp_journal.items WHERE operation_id=found_id) <> input_count OR
        EXISTS (SELECT s,k FROM unnest(p_servers,p_items) AS x(s,k) EXCEPT
                SELECT server_id,item_key FROM mcp_journal.items WHERE operation_id=found_id) THEN
        RAISE EXCEPTION 'Request key already registered with different parameters or targets' USING ERRCODE='22023';
    END IF;
    RETURN found_id;
END $$;

-- Commit a true return before any VMS send. After a lost claim response, inspect/reconcile; never resend on replay.
CREATE FUNCTION mcp_journal.claim_item(p_id uuid,p_server text,p_item uuid) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE
    previous_state text;
    requested_operation text;
    current_revision bigint;
BEGIN
    SELECT i.state,o.operation INTO STRICT previous_state,requested_operation
        FROM mcp_journal.items i JOIN mcp_journal.operations o ON o.id=i.operation_id
        WHERE i.operation_id=p_id AND i.server_id=p_server AND i.item_key=p_item AND o.subject_role='trassir_mcp'
        FOR UPDATE OF i;
    IF previous_state <> 'prepared' THEN RETURN false; END IF;
    SELECT revision INTO STRICT current_revision FROM mcp_registry.policy_state WHERE singleton FOR SHARE;
    IF NOT EXISTS (
        SELECT 1 FROM mcp_registry.grants g JOIN mcp_registry.subjects u USING (subject_role)
        JOIN mcp_registry.servers s ON s.id=g.server_id JOIN mcp_registry.operations o USING (operation)
        LEFT JOIN mcp_registry.server_capabilities c ON c.server_id=g.server_id AND c.operation=g.operation
        WHERE g.subject_role='trassir_mcp' AND u.enabled AND s.enabled AND NOT s.read_only
          AND g.server_id=p_server AND g.operation=requested_operation AND g.resource_guid IS NULL
          AND COALESCE(c.enabled,o.default_enabled)
    ) THEN
        RAISE EXCEPTION 'Mutation admission denied for this item' USING ERRCODE='42501';
    END IF;
    UPDATE mcp_journal.items SET state='in_flight' WHERE operation_id=p_id AND server_id=p_server AND item_key=p_item;
    INSERT INTO mcp_journal.transitions(operation_id,server_id,item_key,state,policy_revision)
        VALUES (p_id,p_server,p_item,'in_flight',current_revision);
    RETURN true;
END $$;

-- Private helper. Recorder accepts a confirmed response, a proven pre-send failure, or ambiguity.
-- Reconciler accepts only a separately observed outcome with a nonsecret evidence reference.
CREATE FUNCTION mcp_journal.transition_item(p_id uuid,p_server text,p_item uuid,p_next text,p_ref uuid,p_reconcile boolean)
RETURNS text LANGUAGE plpgsql SET search_path=pg_catalog AS $$
DECLARE
    previous_state text;
    previous_ref uuid;
    current_revision bigint;
BEGIN
    IF p_next IS NULL OR (p_reconcile AND (p_next NOT IN ('verified_applied','verified_not_applied') OR p_ref IS NULL))
       OR (NOT p_reconcile AND p_next NOT IN ('failed_before_send','unknown_outcome','succeeded')) THEN
        RAISE EXCEPTION 'Invalid outcome or missing reconciliation evidence' USING ERRCODE='22023';
    END IF;
    SELECT i.state INTO STRICT previous_state FROM mcp_journal.items i JOIN mcp_journal.operations o ON o.id=i.operation_id
        WHERE i.operation_id=p_id AND i.server_id=p_server AND i.item_key=p_item AND o.subject_role='trassir_mcp'
        FOR UPDATE OF i;
    IF previous_state=p_next THEN
        SELECT reference_id INTO STRICT previous_ref FROM mcp_journal.transitions
            WHERE operation_id=p_id AND server_id=p_server AND item_key=p_item ORDER BY event_id DESC LIMIT 1;
        IF previous_ref IS DISTINCT FROM p_ref THEN RAISE EXCEPTION 'Outcome reference conflicts' USING ERRCODE='22023'; END IF;
        RETURN previous_state;
    END IF;
    IF (p_reconcile AND previous_state NOT IN ('unknown_outcome','in_flight'))
       OR (NOT p_reconcile AND previous_state <> 'in_flight'
           AND NOT (previous_state='prepared' AND p_next='failed_before_send')) THEN
        RAISE EXCEPTION 'Invalid journal state transition' USING ERRCODE='55000';
    END IF;
    SELECT revision INTO STRICT current_revision FROM mcp_registry.policy_state WHERE singleton;
    UPDATE mcp_journal.items SET state=p_next WHERE operation_id=p_id AND server_id=p_server AND item_key=p_item;
    INSERT INTO mcp_journal.transitions(operation_id,server_id,item_key,state,policy_revision,reference_id)
        VALUES (p_id,p_server,p_item,p_next,current_revision,p_ref);
    RETURN p_next;
END $$;

CREATE FUNCTION mcp_journal.record_item(p_id uuid,p_server text,p_item uuid,p_outcome text,p_reference uuid DEFAULT NULL)
RETURNS text LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $$
    SELECT mcp_journal.transition_item(p_id,p_server,p_item,p_outcome,p_reference,false)
$$;
CREATE FUNCTION mcp_journal.reconcile_item(p_id uuid,p_server text,p_item uuid,p_outcome text,p_evidence uuid)
RETURNS text LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $$
    SELECT mcp_journal.transition_item(p_id,p_server,p_item,p_outcome,p_evidence,true)
$$;
CREATE FUNCTION mcp_journal.get_items(p_id uuid)
RETURNS TABLE(server_id text,item_key uuid,state text,reference_id uuid,policy_revision bigint,changed_at timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
    SELECT i.server_id,i.item_key,i.state,t.reference_id,COALESCE(t.policy_revision,o.registered_revision),
           COALESCE(t.recorded_at,o.registered_at)
    FROM mcp_journal.items i JOIN mcp_journal.operations o ON o.id=i.operation_id
    LEFT JOIN LATERAL (
        SELECT e.reference_id,e.policy_revision,e.recorded_at FROM mcp_journal.transitions e
        WHERE e.operation_id=i.operation_id AND e.server_id=i.server_id AND e.item_key=i.item_key
        ORDER BY e.event_id DESC LIMIT 1
    ) t ON true WHERE o.id=p_id AND o.subject_role='trassir_mcp' ORDER BY i.server_id,i.item_key
$$;

REVOKE ALL ON ALL TABLES IN SCHEMA mcp_journal FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA mcp_journal FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA mcp_journal FROM PUBLIC;
GRANT CONNECT ON DATABASE trassir_mcp TO trassir_mcp_journal;
GRANT USAGE ON SCHEMA mcp_journal TO trassir_mcp_journal;
GRANT EXECUTE ON FUNCTION mcp_journal.start_operation(uuid,text,bytea,text[],uuid[]),
    mcp_journal.claim_item(uuid,text,uuid),mcp_journal.record_item(uuid,text,uuid,text,uuid),
    mcp_journal.reconcile_item(uuid,text,uuid,text,uuid),mcp_journal.get_items(uuid) TO trassir_mcp_journal;
COMMIT;
