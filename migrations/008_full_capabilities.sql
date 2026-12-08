-- Register full TRASSIR MCP operations (users, settings, IP devices, migration, archive, PTZ, scripts, objects, hardware)
-- and enable them on existing writable nodes without changing default_enabled for baseline tests.
BEGIN;
SET LOCAL search_path = pg_catalog;

INSERT INTO mcp_registry.operations (operation, default_enabled) VALUES
    ('user_update', false),
    ('user_clone_permissions', false),
    ('settings_read', false),
    ('settings_set', false),
    ('settings_batch_set', false),
    ('channel_set_settings', false),
    ('ip_device_get_settings', false),
    ('ip_device_add', false),
    ('ip_device_update', false),
    ('ip_device_delete', false),
    ('camera_move', false),
    ('ip_device_migrate', false),
    ('channel_stream_url', false),
    ('archive_status', false),
    ('archive_playback_control', false),
    ('archive_export_local', false),
    ('archive_export_tasks', false),
    ('archive_jit_export', false),
    ('ptz_control', false),
    ('ptz_preset', false),
    ('script_list', false),
    ('script_inspect', false),
    ('script_toggle_or_run', false),
    ('script_deploy', false),
    ('object_call_method', false),
    ('hardware_trigger', false)
ON CONFLICT (operation) DO NOTHING;

INSERT INTO mcp_registry.server_capabilities (server_id, operation, enabled)
SELECT s.id, o.operation, true
FROM mcp_registry.servers AS s
CROSS JOIN mcp_registry.operations AS o
WHERE NOT s.read_only
  AND o.operation IN (
    'user_update', 'user_clone_permissions',
    'settings_read', 'settings_set', 'settings_batch_set', 'channel_set_settings',
    'ip_device_get_settings', 'ip_device_add', 'ip_device_update', 'ip_device_delete', 'camera_move', 'ip_device_migrate',
    'channel_stream_url', 'archive_status', 'archive_playback_control', 'archive_export_local', 'archive_export_tasks', 'archive_jit_export',
    'ptz_control', 'ptz_preset',
    'script_list', 'script_inspect', 'script_toggle_or_run', 'script_deploy',
    'object_call_method', 'hardware_trigger'
  )
ON CONFLICT (server_id, operation) DO UPDATE SET enabled = true;

INSERT INTO mcp_registry.grants (subject_role, server_id, operation)
SELECT 'trassir_mcp', s.id, o.operation
FROM mcp_registry.servers AS s
CROSS JOIN mcp_registry.operations AS o
WHERE NOT s.read_only
  AND o.operation IN (
    'user_update', 'user_clone_permissions',
    'settings_read', 'settings_set', 'settings_batch_set', 'channel_set_settings',
    'ip_device_get_settings', 'ip_device_add', 'ip_device_update', 'ip_device_delete', 'camera_move', 'ip_device_migrate',
    'channel_stream_url', 'archive_status', 'archive_playback_control', 'archive_export_local', 'archive_export_tasks', 'archive_jit_export',
    'ptz_control', 'ptz_preset',
    'script_list', 'script_inspect', 'script_toggle_or_run', 'script_deploy',
    'object_call_method', 'hardware_trigger'
  )
ON CONFLICT DO NOTHING;

COMMIT;
