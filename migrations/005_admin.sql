-- Install after 002 as the owner of mcp_registry in the dedicated control database.
-- Provision a fresh unprivileged LOGIN trassir_admin and local peer rule separately.
BEGIN;
SET LOCAL search_path = pg_catalog;
DO $$ DECLARE
    backend oid := to_regrole('trassir_admin');
BEGIN
    IF current_database()<>'trassir_mcp' OR to_regclass('mcp_registry.grants') IS NULL
       OR NOT EXISTS (SELECT 1 FROM pg_namespace WHERE nspname='mcp_registry' AND nspowner=current_user::regrole)
       OR backend IS NULL OR backend=current_user::regrole OR NOT EXISTS (
           SELECT 1 FROM pg_roles WHERE oid=backend AND rolcanlogin AND NOT
             (rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls))
       OR EXISTS (SELECT 1 FROM pg_auth_members WHERE member=backend OR roleid=backend)
       OR EXISTS (SELECT 1 FROM pg_database WHERE datname=current_database() AND datdba=backend)
       OR EXISTS (SELECT 1 FROM pg_namespace n WHERE has_schema_privilege(backend,n.oid,'CREATE'))
       OR has_database_privilege(backend,current_database(),'CREATE,TEMPORARY')
       OR EXISTS (SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
                  WHERE n.nspname IN ('mcp_registry','mcp_journal') AND c.relkind IN ('r','v','m','p','f')
                    AND (has_table_privilege(backend,c.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
                         OR has_any_column_privilege(backend,c.oid,'SELECT,INSERT,UPDATE,REFERENCES'))) THEN
        RAISE EXCEPTION 'Install as registry owner with a fresh isolated trassir_admin login and migrations 001/002';
    END IF;
END $$;

CREATE SCHEMA mcp_admin;
REVOKE ALL ON SCHEMA mcp_admin FROM PUBLIC;
CREATE TABLE mcp_admin.panel_state (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    token_digest bytea CHECK (octet_length(token_digest)=32)
);
INSERT INTO mcp_admin.panel_state DEFAULT VALUES;

CREATE FUNCTION mcp_admin.set_token_digest(p_digest bytea) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF p_digest IS NULL OR octet_length(p_digest)<>32 THEN
        RAISE EXCEPTION 'Expected a 32-byte token digest' USING ERRCODE='22023';
    END IF;
    UPDATE mcp_admin.panel_state SET token_digest=p_digest WHERE singleton;
    IF NOT FOUND THEN RAISE EXCEPTION 'Missing panel state'; END IF;
END $$;

CREATE FUNCTION mcp_admin.token_matches(p_digest bytea) RETURNS boolean
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    stored bytea;
    mismatch integer := 0;
BEGIN
    SELECT token_digest INTO stored FROM mcp_admin.panel_state WHERE singleton;
    IF stored IS NULL OR p_digest IS NULL OR octet_length(p_digest)<>32 THEN RETURN false; END IF;
    FOR i IN 0..31 LOOP
        mismatch := mismatch | (get_byte(stored,i) # get_byte(p_digest,i));
    END LOOP;
    RETURN mismatch=0;
END $$;

-- Panel checkboxes change node-wide grants for these original tools only.
CREATE FUNCTION mcp_admin.baseline_operations() RETURNS text[] LANGUAGE sql IMMUTABLE
SET search_path=pg_catalog,pg_temp AS $$
    SELECT ARRAY['list_servers','check_server_health','get_objects','list_channels',
                 'get_channel_info','get_screenshot','get_events']::text[]
$$;

CREATE FUNCTION mcp_admin.list_servers()
RETURNS TABLE(id text,name text,url text,username text,enabled boolean,read_only boolean,screenshot_profile text,
              vms_build text,vms_platform text,has_password boolean,has_sdk_password boolean,has_ca boolean,operations text[])
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    SELECT s.id,s.name,s.url,s.username,s.enabled,s.read_only,s.screenshot_profile,s.vms_build,s.vms_platform,
           s.password IS NOT NULL,s.sdk_password IS NOT NULL,s.ca_pem IS NOT NULL,
           ARRAY(SELECT g.operation FROM mcp_registry.grants g WHERE g.subject_role='trassir_mcp'
                 AND g.server_id=s.id AND g.operation=ANY(mcp_admin.baseline_operations())
                 AND g.resource_guid IS NULL AND g.source_server_guid IS NULL ORDER BY g.operation)
    FROM mcp_registry.servers s ORDER BY s.id
$$;

CREATE FUNCTION mcp_admin.upsert_server(
    p_create boolean,p_id text,p_name text,p_url text,p_username text,p_password text,p_sdk_password text,
    p_ca_pem text,p_enabled boolean,p_read_only boolean,p_screenshot_profile text,p_vms_build text,
    p_vms_platform text,p_operations text[]
) RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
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
    -- The backend canonicalizes the HTTPS origin with its URL parser; no userinfo, paths or query strings here.
    url_parts := regexp_match(p_url COLLATE "C",'^https://([A-Za-z0-9.-]+|\[[A-Fa-f0-9:.]+\])(:([0-9]{1,5}))?/?$');
    IF url_parts IS NULL OR (url_parts[3] IS NOT NULL AND url_parts[3]::integer NOT BETWEEN 1 AND 65535) THEN
        RAISE EXCEPTION 'Expected an HTTPS origin with an optional port' USING ERRCODE='22023';
    END IF;
    IF p_operations IS NOT NULL AND (cardinality(p_operations)>7
       OR (cardinality(p_operations)>0 AND array_ndims(p_operations)<>1)
       OR EXISTS (SELECT 1 FROM unnest(p_operations) op WHERE op IS NULL OR op<>ALL(mcp_admin.baseline_operations()))
       OR (SELECT count(DISTINCT op) FROM unnest(p_operations) op)<>cardinality(p_operations)) THEN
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
            AND resource_guid IS NULL AND source_server_guid IS NULL AND operation=ANY(mcp_admin.baseline_operations())
            AND operation<>ALL(p_operations);
        INSERT INTO mcp_registry.grants(subject_role,server_id,operation)
            SELECT 'trassir_mcp',p_id,op FROM unnest(p_operations) op ON CONFLICT DO NOTHING;
    END IF;
END $$;

-- The backend alone may use this projection to probe a previously registered node.
CREATE FUNCTION mcp_admin.connection(p_id text)
RETURNS TABLE(id text,name text,url text,username text,password text,sdk_password text,ca_pem text,
              enabled boolean,read_only boolean,screenshot_profile text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    SELECT s.id,s.name,s.url,s.username,s.password,s.sdk_password,s.ca_pem,s.enabled,s.read_only,s.screenshot_profile
    FROM mcp_registry.servers s WHERE s.id=p_id
$$;

REVOKE ALL ON ALL TABLES IN SCHEMA mcp_admin FROM PUBLIC,trassir_admin,trassir_mcp;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA mcp_admin FROM PUBLIC,trassir_admin,trassir_mcp;
GRANT CONNECT ON DATABASE trassir_mcp TO trassir_admin;
GRANT USAGE ON SCHEMA mcp_admin TO trassir_admin;
GRANT EXECUTE ON FUNCTION mcp_admin.set_token_digest(bytea),mcp_admin.token_matches(bytea),mcp_admin.list_servers(),
    mcp_admin.upsert_server(boolean,text,text,text,text,text,text,text,boolean,boolean,text,text,text,text[]),
    mcp_admin.connection(text) TO trassir_admin;
COMMIT;
