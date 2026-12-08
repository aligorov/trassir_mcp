use super::{
    scripts_objects::{self, DeployScriptParams},
    settings::{
        self, dir_subdirs, encode_scalar_value, is_protected_write_key, is_secret_key,
        validate_segment, write_leaf_segments, ChannelSettingsPatch,
    },
    users, wire, Node, Read,
};
use anyhow::{ensure, Result};
use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::task::JoinSet;

const EXPORT_CONCURRENCY: usize = 4;
const MAX_SECTION_KEY_READS: usize = 128;

const DEFAULT_EXPORT_SECTIONS: &[&str] = &[
    "system_wide_options",
    "archive",
    "arhive_export",
    "webserver",
    "time_setup",
    "network",
    "network_interfaces",
    "analytics",
    "auto_vms",
    "cloud",
    "p2p",
    "Alarms",
    "screenshots",
    "watermark",
    "reports",
    "boards",
    "map",
    "cogs",
    "pvr",
    "iscsi_setup",
    "sip_phone",
];

const CHANNEL_PORTABLE_KEYS: &[&str] = &[
    "name",
    "folder",
    "detectors_source_stream",
    "record_mode_local",
    "record_manual",
    "record_on_sound",
    "archive_storage_days_main",
    "archive_storage_days_sub",
    "flip",
    "rotate",
    "aspect_ratio",
    "software_md_enable",
    "generate_motion_events",
    "generate_sound_events",
    "health_ignore",
];

const SCRIPT_PORTABLE_KEYS: &[&str] =
    &["name", "enable", "language", "script", "parameters", "tags"];

const BLOCKED_EXPORT_SECTIONS: &[&str] = &["users", "eskuel", "audit", "users_history"];

const BLOCKED_IMPORT_SECTIONS: &[&str] = &[
    "health",
    "license",
    "users",
    "users_history",
    "audit",
    "update",
    "update_gentoo_to_debian_options",
    "eskuel",
    "ip_cameras",
    "scripts",
    "channels",
];

const NON_PORTABLE_KEYS: &[&str] = &[
    "ssl_cert",
    "ssl_pkey",
    "ssl_fingerprint",
    "license_key",
    "licensed_plugins",
    "loaded_plugins",
    "supported_i18n_languages",
    "cloud_id_protected",
    "cluster_node_guid",
    "software_update_in_progress",
    "software_update_result",
    "software_update_status",
    "update_available",
    "update_started",
    "download_update_started",
    "audio_capture_devices",
    "audio_playback_devices",
    "icon",
    "config",
    "local_rpchttp_sid",
    "startup_ts",
    "crash_count",
    "version",
    "core-current",
];

const MAX_EXPORT_CHANNELS: usize = 500;
const MAX_EXPORT_SECTIONS: usize = 48;
const MAX_IMPORT_WRITES: usize = 400;

pub(crate) struct ExportVmsConfigParams {
    pub sections: Option<Vec<String>>,
    pub include_channels: bool,
    pub include_ip_devices: bool,
    pub include_scripts: bool,
    pub include_users_and_groups: bool,
    pub max_channels: usize,
}

pub(crate) struct ImportVmsConfigParams {
    pub config: Value,
    pub dry_run: bool,
    pub sections: Option<Vec<String>>,
    pub apply_settings: bool,
    pub apply_channels: bool,
    pub match_channels_by_name: bool,
    pub apply_scripts: bool,
}

pub(crate) fn utc_now_rfc3339() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    format_unix_utc(secs)
}

fn format_unix_utc(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let sod = secs % 86_400;
    let hh = sod / 3600;
    let mm = (sod % 3600) / 60;
    let ss = sod % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = y + if m <= 2 { 1 } else { 0 };
    format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}Z")
}

async fn read_keys_concurrent(
    node: &Arc<Node>,
    dir_segments: &[String],
    keys: Vec<String>,
) -> Map<String, Value> {
    let mut out = Map::new();
    for chunk in keys.chunks(EXPORT_CONCURRENCY) {
        let mut set = JoinSet::new();
        for key in chunk {
            let n = Arc::clone(node);
            let mut segs = Vec::with_capacity(dir_segments.len() + 2);
            segs.push("settings".to_owned());
            segs.extend(dir_segments.iter().cloned());
            segs.push(key.clone());
            let k = key.clone();
            set.spawn(async move {
                let ref_segs: Vec<&str> = segs.iter().map(String::as_str).collect();
                let val = match n.read_path_segments(&ref_segs).await {
                    Ok(body) => body.get("value").cloned().unwrap_or(Value::Null),
                    Err(_) => Value::Null,
                };
                (k, val)
            });
        }
        while let Some(Ok((k, v))) = set.join_next().await {
            out.insert(k, v);
        }
    }
    out
}

async fn list_dir_keys_and_subdirs(
    node: &Node,
    dir_segments: &[String],
) -> Result<(Vec<String>, Vec<String>, Vec<String>, String)> {
    let mut req_segs: Vec<&str> = Vec::with_capacity(dir_segments.len() + 2);
    req_segs.push("settings");
    for seg in dir_segments {
        req_segs.push(seg.as_str());
    }
    req_segs.push("");
    let body = node.read_path_segments(&req_segs).await?;
    let item_type = body
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or("Unknown")
        .to_owned();
    let subdirs = dir_subdirs(&body)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    let raw_keys: Vec<String> = body
        .get("values")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    let mut readable = Vec::new();
    let mut redacted = Vec::new();
    for k in raw_keys {
        if is_secret_key(&k) {
            redacted.push(k);
        } else {
            readable.push(k);
        }
    }
    Ok((subdirs, readable, redacted, item_type))
}

fn is_portable_ip_device_key(key: &str) -> bool {
    matches!(
        key,
        "name"
            | "folder"
            | "model"
            | "family"
            | "grabber_enabled"
            | "economy_mode"
            | "connection_ip"
            | "connection_port"
            | "connection_username"
            | "sdk_port"
            | "mac"
    ) || key.starts_with("channel00_")
}

fn scalar_string_eq(current: Option<&Value>, encoded: &str) -> bool {
    match current {
        Some(Value::String(s)) => s == encoded,
        Some(Value::Number(n)) => n.to_string() == encoded,
        Some(Value::Bool(b)) => {
            let b_str = if *b { "1" } else { "0" };
            b_str == encoded || (encoded == "true" && *b) || (encoded == "false" && !*b)
        }
        _ => false,
    }
}

fn value_as_opt_string(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(if *b { "1" } else { "0" }.to_owned()),
        _ => None,
    }
}

fn value_as_opt_bool(v: &Value) -> Option<bool> {
    match v {
        Value::Bool(b) => Some(*b),
        Value::Number(n) => match n.as_i64() {
            Some(0) => Some(false),
            Some(1) => Some(true),
            _ => None,
        },
        Value::String(s) => match s.trim() {
            "0" | "false" | "False" => Some(false),
            "1" | "true" | "True" => Some(true),
            _ => None,
        },
        _ => None,
    }
}

fn value_as_opt_u32(v: &Value) -> Option<u32> {
    match v {
        Value::Number(n) => n.as_u64().and_then(|x| u32::try_from(x).ok()),
        Value::String(s) => s.trim().parse::<u32>().ok(),
        _ => None,
    }
}

fn build_channel_patch(
    exported_vals: &Map<String, Value>,
    current_vals: &Map<String, Value>,
) -> Option<ChannelSettingsPatch> {
    let mut patch = ChannelSettingsPatch::default();
    let mut changed = false;

    let mut diff_str = |key: &str| -> Option<String> {
        let target = value_as_opt_string(exported_vals.get(key)?)?;
        if scalar_string_eq(current_vals.get(key), &target) {
            return None;
        }
        changed = true;
        Some(target)
    };
    patch.name = diff_str("name");
    patch.folder = diff_str("folder");
    patch.detectors_source_stream = diff_str("detectors_source_stream");
    patch.record_mode_local = diff_str("record_mode_local");
    patch.flip = diff_str("flip");
    patch.aspect_ratio = diff_str("aspect_ratio");

    let mut diff_bool = |key: &str| -> Option<bool> {
        let b = value_as_opt_bool(exported_vals.get(key)?)?;
        let enc = if b { "1" } else { "0" };
        if scalar_string_eq(current_vals.get(key), enc) {
            return None;
        }
        changed = true;
        Some(b)
    };
    patch.record_manual = diff_bool("record_manual");
    patch.record_on_sound = diff_bool("record_on_sound");
    patch.software_md_enable = diff_bool("software_md_enable");
    patch.generate_motion_events = diff_bool("generate_motion_events");
    patch.generate_sound_events = diff_bool("generate_sound_events");
    patch.health_ignore = diff_bool("health_ignore");

    if let Some(d) = exported_vals
        .get("archive_storage_days_main")
        .and_then(value_as_opt_u32)
    {
        if !scalar_string_eq(
            current_vals.get("archive_storage_days_main"),
            &d.to_string(),
        ) {
            patch.archive_storage_days_main = Some(d);
            changed = true;
        }
    }
    if let Some(d) = exported_vals
        .get("archive_storage_days_sub")
        .and_then(value_as_opt_u32)
    {
        if !scalar_string_eq(current_vals.get("archive_storage_days_sub"), &d.to_string()) {
            patch.archive_storage_days_sub = Some(d);
            changed = true;
        }
    }
    if let Some(rot) = exported_vals
        .get("rotate")
        .and_then(value_as_opt_u32)
        .and_then(|v| u16::try_from(v).ok())
        .filter(|v| matches!(v, 0 | 90 | 180 | 270))
    {
        if !scalar_string_eq(current_vals.get("rotate"), &rot.to_string()) {
            patch.rotate = Some(rot);
            changed = true;
        }
    }

    if changed {
        Some(patch)
    } else {
        None
    }
}

async fn read_license_summary(node: &Arc<Node>) -> Map<String, Value> {
    let targets: &[(&str, &str)] = &[
        ("ip_cameras", "licenses_available"),
        ("ip_cameras", "more_channels_licensed"),
        ("health", "license_id"),
        ("health", "license_type"),
        ("health", "license_expires_soon"),
        ("health", "license_info"),
        ("health", "lm_connected"),
        ("health", "lm_licenses_lacked"),
        ("health", "ip_devices_total"),
        ("health", "ip_devices_connected"),
        ("health", "channels_network_total"),
        ("health", "product_version"),
        ("health", "nvr_type"),
    ];
    let mut map = Map::new();
    for chunk in targets.chunks(EXPORT_CONCURRENCY) {
        let mut set = JoinSet::new();
        for &(dir, key) in chunk {
            let n = Arc::clone(node);
            set.spawn(async move {
                let val = n
                    .read_path_segments(&["settings", dir, key])
                    .await
                    .ok()
                    .and_then(|b| b.get("value").cloned());
                (key, val)
            });
        }
        while let Some(Ok((key, maybe_val))) = set.join_next().await {
            if let Some(val) = maybe_val {
                map.insert(key.to_owned(), val);
            }
        }
    }
    map
}

pub(super) async fn export_vms_config(
    node: Arc<Node>,
    params: ExportVmsConfigParams,
) -> Result<Value> {
    let max_channels = params.max_channels.clamp(1, MAX_EXPORT_CHANNELS);

    // Warm up user session + TLS preference once before running parallel readers.
    let health_summary = match node.fetch(Read::Health).await {
        Ok(resp) => wire::health(resp.json()?).ok().unwrap_or(Value::Null),
        Err(_) => Value::Null,
    };

    let license_summary = read_license_summary(&node).await;

    let root_dirs: HashSet<String> = list_dir_keys_and_subdirs(&node, &[])
        .await
        .map(|(subdirs, _, _, _)| subdirs.into_iter().collect())
        .unwrap_or_default();

    let target_sections: Vec<String> = match params.sections {
        Some(list) => {
            ensure!(
                list.len() <= MAX_EXPORT_SECTIONS,
                "specify at most {MAX_EXPORT_SECTIONS} settings sections"
            );
            let mut out = Vec::with_capacity(list.len());
            for sec in list {
                let s = validate_segment(sec.trim())?.to_owned();
                ensure!(
                    !is_secret_key(&s)
                        && !BLOCKED_EXPORT_SECTIONS
                            .iter()
                            .any(|b| b.eq_ignore_ascii_case(&s)),
                    "exporting section '{s}' is not permitted"
                );
                if !out.contains(&s) {
                    out.push(s);
                }
            }
            out
        }
        None => DEFAULT_EXPORT_SECTIONS
            .iter()
            .filter(|s| root_dirs.is_empty() || root_dirs.contains(**s))
            .map(|s| (*s).to_owned())
            .collect(),
    };

    let mut settings_map = Map::new();
    let mut redacted_by_section = Map::new();
    let mut section_errors = Vec::new();
    for sec in target_sections {
        let segs = vec![sec.clone()];
        match list_dir_keys_and_subdirs(&node, &segs).await {
            Ok((_, readable, redacted, _)) => {
                let keys: Vec<String> = readable.into_iter().take(MAX_SECTION_KEY_READS).collect();
                let values = read_keys_concurrent(&node, &segs, keys).await;
                settings_map.insert(sec.clone(), Value::Object(values));
                if !redacted.is_empty() {
                    redacted_by_section.insert(
                        sec,
                        Value::Array(redacted.into_iter().map(Value::String).collect()),
                    );
                }
            }
            Err(err) => {
                section_errors.push(json!({"section": sec, "error": err.to_string()}));
            }
        }
    }

    let mut channels_out = Vec::new();
    let mut channels_truncated = false;
    if params.include_channels {
        match node.fetch(Read::Channels).await {
            Ok(resp) => match wire::channels(resp.json()?) {
                Ok(all_channels) => {
                    let local: Vec<Value> = all_channels
                        .into_iter()
                        .filter(|c| c.get("server_guid").is_none())
                        .collect();
                    channels_truncated = local.len() > max_channels;
                    for ch in local.into_iter().take(max_channels) {
                        let Some(guid) = ch.get("guid").and_then(Value::as_str) else {
                            continue;
                        };
                        if validate_segment(guid).is_err() {
                            continue;
                        }
                        let segs = vec!["channels".to_owned(), guid.to_owned()];
                        let values = match list_dir_keys_and_subdirs(&node, &segs).await {
                            Ok((_, readable, _, _)) => {
                                let readable_set: HashSet<String> = readable.into_iter().collect();
                                let keys: Vec<String> = CHANNEL_PORTABLE_KEYS
                                    .iter()
                                    .filter(|k| readable_set.contains(**k))
                                    .map(|k| (*k).to_owned())
                                    .collect();
                                Value::Object(read_keys_concurrent(&node, &segs, keys).await)
                            }
                            Err(err) => {
                                section_errors.push(json!({
                                    "section": format!("channels/{guid}"),
                                    "error": err.to_string(),
                                }));
                                json!({})
                            }
                        };
                        channels_out.push(json!({
                            "guid": guid,
                            "name": ch.get("name").cloned().unwrap_or(Value::Null),
                            "codec": ch.get("codec").cloned().unwrap_or(Value::Null),
                            "values": values,
                        }));
                    }
                }
                Err(err) => {
                    section_errors.push(json!({"section": "channels", "error": err.to_string()}));
                }
            },
            Err(err) => {
                section_errors.push(json!({"section": "channels", "error": err.to_string()}));
            }
        }
    }

    let mut ip_devices_out = Vec::new();
    let mut ip_devices_truncated = false;
    if params.include_ip_devices {
        match list_dir_keys_and_subdirs(&node, &["ip_cameras".into()]).await {
            Ok((subdirs, _, _, _)) => {
                let devs: Vec<String> = subdirs
                    .into_iter()
                    .filter(|d| d != "ip_camera_add" && validate_segment(d).is_ok())
                    .collect();
                ip_devices_truncated = devs.len() > max_channels;
                for dev_guid in devs.into_iter().take(max_channels) {
                    let segs = vec!["ip_cameras".to_owned(), dev_guid.clone()];
                    match list_dir_keys_and_subdirs(&node, &segs).await {
                        Ok((_, readable, redacted, _)) => {
                            let keys: Vec<String> = readable
                                .into_iter()
                                .filter(|k| is_portable_ip_device_key(k))
                                .take(MAX_SECTION_KEY_READS)
                                .collect();
                            let values = read_keys_concurrent(&node, &segs, keys).await;
                            ip_devices_out.push(json!({
                                "device_guid": dev_guid,
                                "values": values,
                                "redacted_keys": redacted,
                            }));
                        }
                        Err(err) => {
                            section_errors.push(json!({
                                "section": format!("ip_cameras/{dev_guid}"),
                                "error": err.to_string(),
                            }));
                        }
                    }
                }
            }
            Err(err) => {
                section_errors.push(json!({"section": "ip_cameras", "error": err.to_string()}));
            }
        }
    }

    let mut scripts_out = Vec::new();
    let mut scripts_truncated = false;
    if params.include_scripts {
        match list_dir_keys_and_subdirs(&node, &["scripts".into()]).await {
            Ok((subdirs, _, _, _)) => {
                scripts_truncated = subdirs.len() > 64;
                for guid in subdirs.into_iter().take(64) {
                    if validate_segment(&guid).is_err() {
                        continue;
                    }
                    let segs = vec!["scripts".to_owned(), guid.clone()];
                    match list_dir_keys_and_subdirs(&node, &segs).await {
                        Ok((_, readable, redacted, item_type)) => {
                            let readable_set: HashSet<String> = readable.into_iter().collect();
                            let keys: Vec<String> = SCRIPT_PORTABLE_KEYS
                                .iter()
                                .filter(|k| readable_set.contains(**k))
                                .map(|k| (*k).to_owned())
                                .collect();
                            let mut values = read_keys_concurrent(&node, &segs, keys).await;
                            if let Some(Value::String(raw_p)) = values.get("parameters").cloned() {
                                values.insert(
                                    "parameters".into(),
                                    Value::String(scripts_objects::redact_parameter_blob(&raw_p)),
                                );
                            }
                            scripts_out.push(json!({
                                "script_guid": guid,
                                "type": item_type,
                                "values": values,
                                "redacted_keys": redacted,
                            }));
                        }
                        Err(err) => {
                            section_errors.push(json!({
                                "section": format!("scripts/{guid}"),
                                "error": err.to_string(),
                            }));
                        }
                    }
                }
            }
            Err(err) => {
                section_errors.push(json!({"section": "scripts", "error": err.to_string()}));
            }
        }
    }

    let users_and_groups = if params.include_users_and_groups {
        let groups = users::list_groups(&node, None, 200)
            .await
            .unwrap_or_else(|_| json!({}));
        let users_val = users::list(&node, None, 200)
            .await
            .unwrap_or_else(|_| json!({}));
        Some(json!({
            "groups": groups,
            "users": users_val,
        }))
    } else {
        None
    };

    let mut doc = json!({
        "format": "trassir_vms.config.v1",
        "exported_at": utc_now_rfc3339(),
        "server_id": node.config.id,
        "server_name": node.config.name,
        "health_summary": health_summary,
        "license_summary": license_summary,
        "settings": settings_map,
        "redacted_keys_by_section": redacted_by_section,
        "channels": channels_out,
        "channels_truncated": channels_truncated,
        "ip_devices": ip_devices_out,
        "ip_devices_truncated": ip_devices_truncated,
        "scripts": scripts_out,
        "scripts_truncated": scripts_truncated,
        "section_errors": section_errors,
    });
    if let Some(ug) = users_and_groups {
        doc.as_object_mut()
            .expect("json object")
            .insert("users_and_groups".into(), ug);
    }
    Ok(doc)
}

pub(super) async fn import_vms_config(
    node: Arc<Node>,
    params: ImportVmsConfigParams,
) -> Result<Value> {
    let root = params
        .config
        .as_object()
        .ok_or_else(|| anyhow::anyhow!("config must be a JSON object"))?;
    if let Some(fmt) = root.get("format").and_then(Value::as_str) {
        ensure!(
            fmt == "trassir_vms.config.v1",
            "unsupported VMS config format '{fmt}'; expected 'trassir_vms.config.v1'"
        );
    }

    // Warm up session/TLS before batch operations.
    let _ = node.fetch(Read::Health).await;

    let filter_sections: Option<HashSet<String>> = params
        .sections
        .map(|list| list.into_iter().map(|s| s.trim().to_owned()).collect());

    let mut updated_keys = Vec::new();
    let mut unchanged_keys = Vec::new();
    let mut skipped_keys = Vec::new();
    let mut errors = Vec::new();
    let mut writes_count = 0usize;

    if params.apply_settings {
        if let Some(settings_obj) = root.get("settings").and_then(Value::as_object) {
            for (section, keys_val) in settings_obj {
                let sec = section.trim();
                if let Some(ref allowed) = filter_sections {
                    if !allowed.contains(sec) {
                        continue;
                    }
                }
                if validate_segment(sec).is_err()
                    || BLOCKED_IMPORT_SECTIONS
                        .iter()
                        .any(|b| b.eq_ignore_ascii_case(sec))
                    || is_protected_write_key(sec)
                {
                    skipped_keys.push(json!({"path": sec, "reason": "protected_section"}));
                    continue;
                }
                let Some(keys_map) = keys_val.as_object() else {
                    errors.push(json!({"path": sec, "error": "section must be a JSON object"}));
                    continue;
                };

                let segs = vec![sec.to_owned()];
                let available_keys: HashSet<String> =
                    match list_dir_keys_and_subdirs(&node, &segs).await {
                        Ok((_, readable, _, _)) => readable.into_iter().collect(),
                        Err(err) => {
                            errors.push(json!({"path": sec, "error": err.to_string()}));
                            continue;
                        }
                    };

                let mut candidate_keys = Vec::new();
                let mut candidate_encoded = Vec::new();
                for (key, desired_val) in keys_map {
                    if validate_segment(key).is_err()
                        || is_protected_write_key(key)
                        || NON_PORTABLE_KEYS
                            .iter()
                            .any(|np| np.eq_ignore_ascii_case(key))
                    {
                        skipped_keys.push(
                            json!({"path": format!("{sec}/{key}"), "reason": "protected_or_non_portable"}),
                        );
                        continue;
                    }
                    if desired_val.is_null()
                        || desired_val
                            .as_str()
                            .is_some_and(|s| s.contains("<REDACTED>"))
                    {
                        skipped_keys.push(
                            json!({"path": format!("{sec}/{key}"), "reason": "null_or_redacted"}),
                        );
                        continue;
                    }
                    let encoded = match encode_scalar_value(desired_val) {
                        Ok(v) => v,
                        Err(_) => {
                            skipped_keys.push(
                                json!({"path": format!("{sec}/{key}"), "reason": "non_scalar"}),
                            );
                            continue;
                        }
                    };
                    if !available_keys.contains(key) {
                        skipped_keys.push(json!({
                            "path": format!("{sec}/{key}"),
                            "reason": "missing_on_target_server"
                        }));
                        continue;
                    }
                    candidate_keys.push(key.clone());
                    candidate_encoded.push((key.clone(), encoded));
                }

                let current_vals = read_keys_concurrent(&node, &segs, candidate_keys).await;
                for (key, encoded) in candidate_encoded {
                    if scalar_string_eq(current_vals.get(&key), &encoded) {
                        unchanged_keys.push(format!("{sec}/{key}"));
                        continue;
                    }
                    if writes_count >= MAX_IMPORT_WRITES {
                        errors.push(json!({
                            "path": format!("{sec}/{key}"),
                            "error": format!("write limit ({MAX_IMPORT_WRITES}) reached")
                        }));
                        break;
                    }
                    writes_count += 1;
                    if params.dry_run {
                        updated_keys.push(json!({
                            "path": format!("{sec}/{key}"),
                            "current": current_vals.get(&key).cloned().unwrap_or(Value::Null),
                            "target": encoded,
                            "dry_run": true,
                        }));
                    } else {
                        match write_leaf_segments(&node, &segs, &key, &encoded).await {
                            Ok(res) => updated_keys.push(res),
                            Err(err) => errors.push(json!({
                                "path": format!("{sec}/{key}"),
                                "error": err.to_string(),
                            })),
                        }
                    }
                }
            }
        }
    }

    let mut channels_plan = Vec::new();
    if params.apply_channels {
        if let Some(ch_arr) = root.get("channels").and_then(Value::as_array) {
            if !ch_arr.is_empty() {
                let local_channels = match node.fetch(Read::Channels).await {
                    Ok(resp) => wire::channels(resp.json()?)
                        .unwrap_or_default()
                        .into_iter()
                        .filter(|c| c.get("server_guid").is_none())
                        .collect::<Vec<_>>(),
                    Err(err) => {
                        errors.push(json!({"path": "channels", "error": err.to_string()}));
                        Vec::new()
                    }
                };
                let by_guid: HashSet<String> = local_channels
                    .iter()
                    .filter_map(|c| c.get("guid").and_then(Value::as_str).map(str::to_owned))
                    .collect();
                let mut by_name: HashMap<String, Vec<String>> = HashMap::new();
                for c in &local_channels {
                    if let (Some(g), Some(n)) = (
                        c.get("guid").and_then(Value::as_str),
                        c.get("name").and_then(Value::as_str),
                    ) {
                        by_name.entry(n.to_owned()).or_default().push(g.to_owned());
                    }
                }

                for ch in ch_arr {
                    let src_guid = ch.get("guid").and_then(Value::as_str).unwrap_or("");
                    let src_name = ch.get("name").and_then(Value::as_str).unwrap_or("");
                    let Some(exported_vals) = ch.get("values").and_then(Value::as_object) else {
                        continue;
                    };
                    let target_guid = if !src_guid.is_empty() && by_guid.contains(src_guid) {
                        Some(src_guid.to_owned())
                    } else if params.match_channels_by_name && !src_name.is_empty() {
                        by_name
                            .get(src_name)
                            .filter(|list| list.len() == 1)
                            .map(|list| list[0].clone())
                    } else {
                        None
                    };
                    let Some(tguid) = target_guid else {
                        channels_plan.push(json!({
                            "source_guid": src_guid,
                            "name": src_name,
                            "status": "skipped",
                            "reason": "no_matching_local_channel",
                        }));
                        continue;
                    };
                    let ch_segs = vec!["channels".to_owned(), tguid.clone()];
                    let keys_needed: Vec<String> = CHANNEL_PORTABLE_KEYS
                        .iter()
                        .filter(|k| exported_vals.contains_key(**k))
                        .map(|k| (*k).to_owned())
                        .collect();
                    let current_vals = if keys_needed.is_empty() {
                        Map::new()
                    } else {
                        read_keys_concurrent(&node, &ch_segs, keys_needed).await
                    };
                    let Some(patch) = build_channel_patch(exported_vals, &current_vals) else {
                        channels_plan.push(json!({
                            "channel_guid": tguid,
                            "name": src_name,
                            "status": "unchanged",
                        }));
                        continue;
                    };
                    if params.dry_run {
                        channels_plan.push(json!({
                            "channel_guid": tguid,
                            "name": src_name,
                            "status": "would_update",
                        }));
                    } else {
                        match settings::set_channel_settings(&node, &tguid, patch).await {
                            Ok(res) => channels_plan.push(json!({
                                "channel_guid": tguid,
                                "name": src_name,
                                "status": "updated",
                                "result": res,
                            })),
                            Err(err) => errors.push(json!({
                                "path": format!("channels/{tguid}"),
                                "error": err.to_string(),
                            })),
                        }
                    }
                }
            }
        }
    }

    let mut scripts_plan = Vec::new();
    if params.apply_scripts {
        if let Some(scripts_arr) = root.get("scripts").and_then(Value::as_array) {
            if !scripts_arr.is_empty() {
                let existing = scripts_objects::script_list(&node, None)
                    .await
                    .unwrap_or_else(|_| json!({}));
                let existing_items = existing
                    .get("items")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                let existing_guids: HashSet<String> = existing_items
                    .iter()
                    .filter_map(|i| {
                        i.get("script_guid")
                            .and_then(Value::as_str)
                            .map(str::to_owned)
                    })
                    .collect();
                let mut existing_by_name: HashMap<String, String> = HashMap::new();
                for item in &existing_items {
                    if let (Some(g), Some(n)) = (
                        item.get("script_guid").and_then(Value::as_str),
                        item.get("name").and_then(Value::as_str),
                    ) {
                        existing_by_name.insert(n.to_owned(), g.to_owned());
                    }
                }

                for sc in scripts_arr {
                    let vals = sc.get("values").and_then(Value::as_object);
                    let Some(vals) = vals else { continue };
                    let src_guid = sc.get("script_guid").and_then(Value::as_str);
                    let name = vals.get("name").and_then(Value::as_str).map(str::to_owned);
                    let script = vals
                        .get("script")
                        .and_then(Value::as_str)
                        .map(str::to_owned);
                    let language = vals
                        .get("language")
                        .and_then(Value::as_str)
                        .map(str::to_owned);
                    let enable = vals.get("enable").and_then(value_as_opt_bool);
                    let parameters = vals
                        .get("parameters")
                        .and_then(Value::as_str)
                        .filter(|p| !p.contains("<REDACTED>"))
                        .map(str::to_owned);

                    let resolved_guid = src_guid
                        .filter(|g| existing_guids.contains(*g))
                        .map(str::to_owned)
                        .or_else(|| name.as_ref().and_then(|n| existing_by_name.get(n).cloned()));

                    if name.is_none() && script.is_none() {
                        scripts_plan.push(json!({
                            "source_guid": src_guid,
                            "status": "skipped",
                            "reason": "no_name_or_script_source",
                        }));
                        continue;
                    }
                    if params.dry_run {
                        scripts_plan.push(json!({
                            "target_guid": resolved_guid,
                            "name": name,
                            "status": if resolved_guid.is_some() { "would_update" } else { "would_create" },
                        }));
                    } else {
                        let deploy_res = scripts_objects::script_deploy(
                            &node,
                            DeployScriptParams {
                                script_guid: resolved_guid,
                                name: name.clone(),
                                script,
                                language,
                                parameters,
                                enable,
                            },
                        )
                        .await;
                        match deploy_res {
                            Ok(res) => scripts_plan.push(json!({
                                "name": name,
                                "status": "deployed",
                                "result": res,
                            })),
                            Err(err) => errors.push(json!({
                                "path": format!("scripts/{}", name.as_deref().unwrap_or("?")),
                                "error": err.to_string(),
                            })),
                        }
                    }
                }
            }
        }
    }

    Ok(json!({
        "dry_run": params.dry_run,
        "updated_count": updated_keys.len(),
        "unchanged_count": unchanged_keys.len(),
        "skipped_count": skipped_keys.len(),
        "error_count": errors.len(),
        "updated": updated_keys,
        "unchanged": unchanged_keys,
        "skipped": skipped_keys,
        "channels": channels_plan,
        "scripts": scripts_plan,
        "errors": errors,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utc_format_produces_expected_rfc3339() {
        assert_eq!(format_unix_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_unix_utc(1_765_152_000), "2025-12-08T00:00:00Z");
    }

    #[test]
    fn scalar_comparison_matches_trassir_representations() {
        assert!(scalar_string_eq(Some(&json!(1)), "1"));
        assert!(scalar_string_eq(Some(&json!("180")), "180"));
        assert!(scalar_string_eq(Some(&json!(false)), "0"));
        assert!(!scalar_string_eq(Some(&json!(0)), "1"));
    }

    #[test]
    fn channel_patch_detects_only_changed_fields() {
        let exported: Map<String, Value> = serde_json::from_value(json!({
            "name": "Cam 1",
            "folder": "Gate",
            "archive_storage_days_main": 30,
            "software_md_enable": 1,
            "rotate": 90
        }))
        .unwrap();
        let current_same: Map<String, Value> = serde_json::from_value(json!({
            "name": "Cam 1",
            "folder": "Gate",
            "archive_storage_days_main": "30",
            "software_md_enable": "1",
            "rotate": "90"
        }))
        .unwrap();
        assert!(build_channel_patch(&exported, &current_same).is_none());

        let current_diff: Map<String, Value> = serde_json::from_value(json!({
            "name": "Cam 1",
            "folder": "Old",
            "archive_storage_days_main": "14",
            "software_md_enable": "1",
            "rotate": "0"
        }))
        .unwrap();
        let patch = build_channel_patch(&exported, &current_diff).unwrap();
        assert_eq!(patch.folder.as_deref(), Some("Gate"));
        assert_eq!(patch.archive_storage_days_main, Some(30));
        assert_eq!(patch.rotate, Some(90));
        assert!(patch.name.is_none());
    }
}
