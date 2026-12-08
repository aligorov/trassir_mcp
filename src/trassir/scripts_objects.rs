use super::{settings, wire, Identity, Node};
use anyhow::{anyhow, bail, ensure, Result};
use hyper::http::Method;
use serde_json::{json, Map, Value};
use std::collections::HashSet;

const MAX_SCRIPT_LIST: usize = 64;
const MAX_SCRIPT_VALUES: usize = 32;
const MAX_SCRIPT_SOURCE_BYTES: usize = 64 * 1024;

pub struct DeployScriptParams {
    pub script_guid: Option<String>,
    pub name: Option<String>,
    pub script: Option<String>,
    pub language: Option<String>,
    pub parameters: Option<String>,
    pub enable: Option<bool>,
}

fn validate_id<'a>(raw: &'a str, label: &str) -> Result<&'a str> {
    let s = raw.trim();
    ensure!(
        !s.is_empty()
            && s.len() <= 128
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')),
        "invalid TRASSIR {label}"
    );
    Ok(s)
}

fn validate_short_text(raw: &str, max_len: usize, label: &str) -> Result<()> {
    ensure!(
        raw.len() <= max_len && !raw.chars().any(|c| c.is_control()),
        "invalid {label}"
    );
    Ok(())
}

pub(super) fn redact_parameter_blob(raw: &str) -> String {
    if let Ok(mut val) = serde_json::from_str::<Value>(raw) {
        redact_json_secrets(&mut val);
        return val.to_string();
    }
    raw.lines()
        .map(|line| {
            if let Some((k, _)) = line.split_once('=') {
                if settings::is_secret_key(k.trim()) {
                    return format!("{k}=<REDACTED>");
                }
            }
            line.to_owned()
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn redact_json_secrets(val: &mut Value) {
    match val {
        Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                if settings::is_secret_key(k) {
                    *v = Value::String("<REDACTED>".to_owned());
                } else {
                    redact_json_secrets(v);
                }
            }
        }
        Value::Array(arr) => {
            for item in arr {
                redact_json_secrets(item);
            }
        }
        _ => {}
    }
}

async fn read_script_scalar(node: &Node, guid: &str, key: &str) -> Option<Value> {
    node.read_path_segments(&["settings", "scripts", guid, key])
        .await
        .ok()
        .and_then(|v| v.get("value").cloned())
}

async fn script_dir_ids(node: &Node) -> Result<Vec<String>> {
    let body = node
        .read_path_segments(&["settings", "scripts", ""])
        .await?;
    let dirs = settings::dir_subdirs(&body)
        .ok_or_else(|| anyhow!("unexpected TRASSIR scripts directory response"))?;
    Ok(dirs
        .iter()
        .filter_map(Value::as_str)
        .map(str::to_owned)
        .collect())
}

pub(super) async fn script_list(node: &Node, filter_type: Option<&str>) -> Result<Value> {
    if let Some(t) = filter_type {
        validate_short_text(t, 64, "item_type")?;
    }
    let ids = script_dir_ids(node).await?;
    let truncated = ids.len() > MAX_SCRIPT_LIST;
    let mut items = Vec::new();
    for guid in ids.into_iter().take(MAX_SCRIPT_LIST) {
        let Ok(dir) = node
            .read_path_segments(&["settings", "scripts", &guid, ""])
            .await
        else {
            continue;
        };
        let item_type = dir
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or("Unknown")
            .to_owned();
        if let Some(expected) = filter_type {
            if !item_type.eq_ignore_ascii_case(expected) {
                continue;
            }
        }
        let values_list: HashSet<&str> = dir
            .get("values")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        let name = if values_list.contains("name") {
            read_script_scalar(node, &guid, "name").await
        } else {
            None
        };
        let enable = if values_list.contains("enable") {
            read_script_scalar(node, &guid, "enable").await
        } else {
            None
        };
        let language = if values_list.contains("language") {
            read_script_scalar(node, &guid, "language").await
        } else {
            None
        };
        let actual_ts = if values_list.contains("actual_ts") {
            read_script_scalar(node, &guid, "actual_ts").await
        } else {
            None
        };
        items.push(json!({
            "script_guid": guid,
            "type": item_type,
            "name": name,
            "enable": enable,
            "language": language,
            "actual_ts": actual_ts,
        }));
    }
    Ok(json!({
        "items": items,
        "truncated": truncated,
    }))
}

pub(super) async fn script_inspect(node: &Node, raw_guid: &str) -> Result<Value> {
    let guid = validate_id(raw_guid, "script_guid")?;
    let dir = node
        .read_path_segments(&["settings", "scripts", guid, ""])
        .await?;
    let item_type = dir
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or("Unknown")
        .to_owned();
    let keys: Vec<String> = dir
        .get("values")
        .and_then(Value::as_array)
        .ok_or_else(|| anyhow!("TRASSIR script directory not found"))?
        .iter()
        .filter_map(Value::as_str)
        .map(str::to_owned)
        .collect();

    let mut values = Map::new();
    let mut redacted_keys = Vec::new();
    let mut read_count = 0usize;
    for key in keys {
        if settings::is_secret_key(&key) {
            redacted_keys.push(key);
            continue;
        }
        if read_count >= MAX_SCRIPT_VALUES {
            continue;
        }
        read_count += 1;
        let mut val = read_script_scalar(node, guid, &key)
            .await
            .unwrap_or(Value::Null);
        if key == "parameters" {
            if let Value::String(ref raw_params) = val {
                val = Value::String(redact_parameter_blob(raw_params));
            } else {
                redact_json_secrets(&mut val);
            }
        }
        values.insert(key, val);
    }

    Ok(json!({
        "script_guid": guid,
        "type": item_type,
        "values": values,
        "redacted_keys": redacted_keys,
    }))
}

pub(super) async fn script_toggle_or_run(
    node: &Node,
    raw_guid: &str,
    enable: Option<bool>,
    force_run: bool,
) -> Result<Value> {
    let guid = validate_id(raw_guid, "script_guid")?;
    ensure!(
        enable.is_some() || force_run,
        "specify enable and/or force_run=true"
    );
    let dir = node
        .read_path_segments(&["settings", "scripts", guid, ""])
        .await?;
    let available: HashSet<&str> = dir
        .get("values")
        .and_then(Value::as_array)
        .ok_or_else(|| anyhow!("TRASSIR script directory not found"))?
        .iter()
        .filter_map(Value::as_str)
        .collect();

    let mut actions = Vec::new();
    if let Some(flag) = enable {
        ensure!(
            available.contains("enable"),
            "item '{guid}' does not expose 'enable'"
        );
        let arg = format!("enable={}", i32::from(flag));
        node.user_write_segments(&["settings", "scripts", guid, &arg])
            .await?;
        actions.push(if flag { "enabled" } else { "disabled" });
    }
    if force_run {
        ensure!(
            available.contains("force_run"),
            "item '{guid}' does not expose 'force_run'"
        );
        node.user_write_segments(&["settings", "scripts", guid, "force_run=1"])
            .await?;
        actions.push("force_run");
    }

    let confirmed_enable = if available.contains("enable") {
        read_script_scalar(node, guid, "enable").await
    } else {
        None
    };

    Ok(json!({
        "script_guid": guid,
        "actions": actions,
        "enable": confirmed_enable,
    }))
}

pub(super) async fn script_deploy(node: &Node, params: DeployScriptParams) -> Result<Value> {
    if let Some(ref name) = params.name {
        validate_short_text(name.trim(), 128, "name")?;
        ensure!(!name.trim().is_empty(), "script name cannot be empty");
    }
    if let Some(ref lang) = params.language {
        validate_short_text(lang.trim(), 64, "language")?;
    }
    if let Some(ref source) = params.script {
        ensure!(
            source.len() <= MAX_SCRIPT_SOURCE_BYTES && !source.contains('\0'),
            "script source exceeds {MAX_SCRIPT_SOURCE_BYTES} bytes or contains NUL bytes"
        );
    }
    if let Some(ref p) = params.parameters {
        ensure!(
            p.len() <= 16384 && !p.contains('\0'),
            "parameters exceed 16 KiB or contain NUL bytes"
        );
    }

    let (guid, created) = if let Some(ref existing) = params.script_guid {
        let g = validate_id(existing, "script_guid")?.to_owned();
        let _ = node
            .read_path_segments(&["settings", "scripts", &g, ""])
            .await?;
        (g, false)
    } else {
        ensure!(
            params.name.is_some() || params.script.is_some(),
            "specify name or script source when creating a new script"
        );
        let before_ids = script_dir_ids(node).await?;
        let candidate = node
            .read_path_segments(&["settings", "scripts", "script_new_guid"])
            .await
            .ok()
            .and_then(|v| v.get("value").and_then(Value::as_str).map(str::to_owned))
            .filter(|s| validate_id(s, "script_guid").is_ok());

        node.user_write_segments(&["settings", "scripts", "script_create_now=1"])
            .await?;

        let after_ids = script_dir_ids(node).await?;
        let before_set: HashSet<&str> = before_ids.iter().map(String::as_str).collect();
        let new_ids: Vec<&String> = after_ids
            .iter()
            .filter(|id| !before_set.contains(id.as_str()))
            .collect();
        let created_id = match candidate {
            Some(ref c) if new_ids.contains(&c) => c.clone(),
            _ if new_ids.len() == 1 => new_ids[0].clone(),
            _ => bail!("could not determine newly created script GUID"),
        };
        (created_id, true)
    };

    let mut updated_fields = Vec::new();
    if let Some(ref name) = params.name {
        let form = super::encode_form_kv("name", name.trim());
        node.user_post_segments(&["settings", "scripts", &guid, ""], &form)
            .await?;
        updated_fields.push("name");
    }
    if let Some(ref lang) = params.language {
        let form = super::encode_form_kv("language", lang.trim());
        node.user_post_segments(&["settings", "scripts", &guid, ""], &form)
            .await?;
        updated_fields.push("language");
    }
    if let Some(ref source) = params.script {
        let form = super::encode_form_kv("script", source);
        node.user_post_segments(&["settings", "scripts", &guid, ""], &form)
            .await?;
        updated_fields.push("script");
    }
    if let Some(ref p) = params.parameters {
        let form = super::encode_form_kv("parameters", p);
        node.user_post_segments(&["settings", "scripts", &guid, ""], &form)
            .await?;
        updated_fields.push("parameters");
    }
    if let Some(flag) = params.enable {
        let arg = format!("enable={}", i32::from(flag));
        node.user_write_segments(&["settings", "scripts", &guid, &arg])
            .await?;
        updated_fields.push("enable");
    }
    ensure!(
        !updated_fields.is_empty(),
        "specify at least one field to deploy"
    );

    Ok(json!({
        "script_guid": guid,
        "created": created,
        "updated_fields": updated_fields,
    }))
}

pub(super) async fn script_delete(node: &Node, raw_guid: &str) -> Result<Value> {
    let guid = validate_id(raw_guid, "script_guid")?;
    let before = script_dir_ids(node).await?;
    ensure!(
        before.iter().any(|id| id == guid),
        "TRASSIR script '{guid}' does not exist"
    );
    let arg = format!("script_erase={guid}");
    node.user_write_segments(&["settings", "scripts", &arg])
        .await?;
    let after = script_dir_ids(node).await?;
    ensure!(
        !after.iter().any(|id| id == guid),
        "TRASSIR did not confirm script deletion"
    );
    Ok(json!({
        "deleted_script_guid": guid,
        "deleted": true,
    }))
}

pub(super) async fn read_collector_log(node: &Node, target_name: &str) -> Option<Value> {
    let ids = script_dir_ids(node).await.ok()?;
    for guid in ids.into_iter().take(MAX_SCRIPT_LIST) {
        let Ok(name_val) = node
            .read_path_segments(&["settings", "scripts", &guid, "name"])
            .await
        else {
            continue;
        };
        if name_val.get("value").and_then(Value::as_str) != Some(target_name) {
            continue;
        }
        let tags_raw = read_script_scalar(node, &guid, "tags")
            .await
            .and_then(|v| v.as_str().map(str::to_owned))
            .unwrap_or_default();
        let entries: Value = if tags_raw.trim().is_empty() {
            Value::Array(Vec::new())
        } else if let Ok(parsed) = serde_json::from_str::<Value>(&tags_raw) {
            parsed
        } else {
            let lines: Vec<Value> = tags_raw
                .lines()
                .filter(|l| !l.trim().is_empty())
                .map(|l| Value::String(l.to_owned()))
                .collect();
            Value::Array(lines)
        };
        let enable = read_script_scalar(node, &guid, "enable").await;
        return Some(json!({
            "script_guid": guid,
            "name": target_name,
            "enable": enable,
            "entries": entries,
        }));
    }
    None
}

pub(super) async fn object_call_method(
    node: &Node,
    raw_object_guid: &str,
    raw_method: &str,
    params: &Map<String, Value>,
) -> Result<Value> {
    let object_guid = validate_id(raw_object_guid, "object_guid")?;
    let method = validate_id(raw_method, "method")?;
    ensure!(
        method
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_'),
        "method name must be ASCII snake_case"
    );
    ensure!(
        !settings::is_secret_key(method) && method != "export_archive",
        "method '{method}' is restricted; use dedicated archive tools for export"
    );

    let objects = wire::objects(node.fetch(super::Read::Objects).await?.json()?)?;
    let target_obj = objects
        .iter()
        .find(|o| o.get("guid").and_then(Value::as_str) == Some(object_guid))
        .ok_or_else(|| anyhow!("TRASSIR SDK object '{object_guid}' not found"))?;
    let class_name = target_obj
        .get("class")
        .and_then(Value::as_str)
        .unwrap_or("Unknown")
        .to_owned();

    let mut owned_pairs: Vec<(String, String)> = Vec::with_capacity(params.len());
    for (k, v) in params {
        ensure!(
            !k.is_empty()
                && k.len() <= 64
                && k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'),
            "invalid method parameter key '{k}'"
        );
        ensure!(
            !settings::is_secret_key(k),
            "passing secret keys via generic object_call_method is prohibited"
        );
        let encoded = match v {
            Value::String(s) => {
                ensure!(
                    s.len() <= 4096 && !s.chars().any(|c| c.is_control()),
                    "invalid string parameter value for '{k}'"
                );
                s.clone()
            }
            Value::Number(n) => n.to_string(),
            Value::Bool(b) => i32::from(*b).to_string(),
            _ => bail!("parameter '{k}' must be string, number, or boolean"),
        };
        owned_pairs.push((k.clone(), encoded));
    }
    let query: Vec<(&str, &str)> = owned_pairs
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();

    let response = node
        .call_json(
            Identity::Sdk,
            Method::GET,
            &["objects", object_guid, method],
            &query,
            None,
        )
        .await?;

    Ok(json!({
        "object_guid": object_guid,
        "class": class_name,
        "method": method,
        "response": response,
    }))
}

pub(super) async fn hardware_trigger(
    node: &Node,
    raw_device_guid: &str,
    raw_output_key: &str,
    value: &Value,
) -> Result<Value> {
    let device_guid = validate_id(raw_device_guid, "device_guid")?;
    let output_key = raw_output_key.trim();
    let is_allowed_key = (output_key.starts_with("output") || output_key.starts_with("relay"))
        && (output_key.ends_with("_startup") || output_key.ends_with("_enable"))
        && output_key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_');
    ensure!(
        is_allowed_key,
        "output_key must target a grabber outputNN_startup/outputNN_enable or relayNN_startup/relayNN_enable leaf"
    );

    let encoded = match value {
        Value::Bool(b) => i32::from(*b).to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => {
            validate_short_text(s, 64, "output value")?;
            s.clone()
        }
        _ => bail!("hardware output value must be boolean, number, or short string"),
    };

    let dir = node
        .read_path_segments(&["settings", "ip_cameras", device_guid, ""])
        .await?;
    let has_key = dir
        .get("values")
        .and_then(Value::as_array)
        .is_some_and(|arr| arr.iter().any(|v| v.as_str() == Some(output_key)));
    ensure!(
        has_key,
        "IP device '{device_guid}' does not expose '{output_key}'"
    );

    let kv = format!("{output_key}={encoded}");
    node.user_write_segments(&["settings", "ip_cameras", device_guid, &kv])
        .await?;
    let confirmed = node
        .read_path_segments(&["settings", "ip_cameras", device_guid, output_key])
        .await
        .ok()
        .and_then(|v| v.get("value").cloned())
        .unwrap_or(Value::Null);

    Ok(json!({
        "device_guid": device_guid,
        "output_key": output_key,
        "written": encoded,
        "confirmed_value": confirmed,
    }))
}
