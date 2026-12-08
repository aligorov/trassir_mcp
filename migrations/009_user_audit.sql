-- Register user_audit_report and script_delete and enable them on existing writable nodes.
BEGIN;
SET LOCAL search_path = pg_catalog;

INSERT INTO mcp_registry.operations (operation, default_enabled) VALUES
    ('user_audit_report', false),
    ('script_delete', false)
ON CONFLICT (operation) DO NOTHING;

INSERT INTO mcp_registry.server_capabilities (server_id, operation, enabled)
SELECT s.id, o.operation, true
FROM mcp_registry.servers AS s
CROSS JOIN mcp_registry.operations AS o
WHERE NOT s.read_only
  AND o.operation IN ('user_audit_report', 'script_delete')
ON CONFLICT (server_id, operation) DO UPDATE SET enabled = true;

INSERT INTO mcp_registry.grants (subject_role, server_id, operation)
SELECT 'trassir_mcp', s.id, o.operation
FROM mcp_registry.servers AS s
CROSS JOIN mcp_registry.operations AS o
WHERE NOT s.read_only
  AND o.operation IN ('user_audit_report', 'script_delete')
ON CONFLICT DO NOTHING;

COMMIT;
