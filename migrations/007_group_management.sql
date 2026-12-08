-- Register VMS group management operations and enable them on existing writable nodes.
BEGIN;
SET LOCAL search_path = pg_catalog;

INSERT INTO mcp_registry.operations (operation, default_enabled) VALUES
    ('group_list', false),
    ('group_create', false),
    ('group_assign_cameras', false),
    ('group_delete', false),
    ('user_set_group', false)
ON CONFLICT (operation) DO NOTHING;

INSERT INTO mcp_registry.server_capabilities (server_id, operation, enabled)
SELECT s.id, o.operation, true
FROM mcp_registry.servers AS s
CROSS JOIN mcp_registry.operations AS o
WHERE NOT s.read_only
  AND o.operation IN ('group_list', 'group_create', 'group_assign_cameras', 'group_delete', 'user_set_group')
ON CONFLICT (server_id, operation) DO UPDATE SET enabled = true;

INSERT INTO mcp_registry.grants (subject_role, server_id, operation)
SELECT 'trassir_mcp', s.id, o.operation
FROM mcp_registry.servers AS s
CROSS JOIN mcp_registry.operations AS o
WHERE NOT s.read_only
  AND o.operation IN ('group_list', 'group_create', 'group_assign_cameras', 'group_delete', 'user_set_group')
ON CONFLICT DO NOTHING;

COMMIT;
