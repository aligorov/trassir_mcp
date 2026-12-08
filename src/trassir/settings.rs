//! Read-only integer leaves under the v1 settings tree. A directory listing contains names only.
//! Field definitions: <https://www.dssl.ru/files/trassir/manual/ru/sdk-settings-health.html>
//! Scalar envelope: <https://www.dssl.ru/files/trassir/manual/ru/sdk-examples-settings.html>

use super::Node;
use anyhow::{anyhow, bail, ensure, Result};
use rmcp::schemars;
use serde::Deserialize;
use serde_json::{json, Map, Value};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Field {
    DbConnected,
    ServerOk,
    ChannelsNetworkOnline,
    ChannelsNetworkTotal,
}

impl Field {
    pub(super) fn path(self) -> &'static str {
        match self {
            Self::DbConnected => "settings/health/db_connected",
            Self::ServerOk => "settings/health/server_ok",
            Self::ChannelsNetworkOnline => "settings/health/channels_network_online",
            Self::ChannelsNetworkTotal => "settings/health/channels_network_total",
        }
    }

    pub(super) fn decode(self, body: Value) -> Result<Value> {
        let name = self.path().trim_start_matches("settings/health/");
        ensure!(
            body.get("directory").and_then(Value::as_str) == Some("health/")
                && body.get("name").and_then(Value::as_str) == Some(name)
                && body.get("type").and_then(Value::as_str) == Some("integer"),
            "unexpected TRASSIR health setting response"
        );
        // A JSON error envelope is rejected by the transport before reaching this parser.
        let value = match body.get("value") {
            Some(Value::String(s)) if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) => {
                s.parse::<u64>().ok()
            }
            _ => None,
        }
        .ok_or_else(|| anyhow!("invalid TRASSIR health setting value"))?;
        if matches!(self, Self::DbConnected | Self::ServerOk) {
            ensure!(value <= 1, "invalid TRASSIR health status flag");
        }
        Ok(json!({"directory":"health/","name":name,"type":"integer","value":value}))
    }
}

const MAX_DIR_VALUE_READS: usize = 128;
const MAX_BATCH_WRITES: usize = 50;

#[derive(Clone, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SettingEntry {
    /// Путь настройки внутри /settings/, например channels/Fqaug4t7/name или webserver/http_port.
    pub path: String,
    /// Новое скалярное значение (строка, число или boolean).
    pub value: Value,
}

#[derive(Default)]
pub struct ChannelSettingsPatch {
    pub name: Option<String>,
    pub folder: Option<String>,
    pub detectors_source_stream: Option<String>,
    pub record_mode_local: Option<String>,
    pub record_manual: Option<bool>,
    pub record_on_sound: Option<bool>,
    pub archive_storage_days_main: Option<u32>,
    pub archive_storage_days_sub: Option<u32>,
    pub flip: Option<String>,
    pub rotate: Option<u16>,
    pub aspect_ratio: Option<String>,
    pub software_md_enable: Option<bool>,
    pub generate_motion_events: Option<bool>,
    pub generate_sound_events: Option<bool>,
    pub health_ignore: Option<bool>,
}

pub(super) fn validate_segment(seg: &str) -> Result<&str> {
    ensure!(
        !seg.is_empty()
            && seg.len() <= 128
            && seg != "."
            && seg != ".."
            && seg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b' ')),
        "invalid TRASSIR settings path segment"
    );
    Ok(seg)
}

pub(super) fn is_secret_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    lower.contains("password")
        || lower.contains("hash")
        || lower.contains("salt")
        || lower.contains("secret")
        || lower.contains("token")
        || matches!(lower.as_str(), "sid" | "cloud_login_sid" | "private_key")
}

pub(super) fn is_protected_write_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    is_secret_key(key)
        || matches!(
            lower.as_str(),
            "acl"
                | "base_rights"
                | "create_now"
                | "create_group_now"
                | "delete_user_id"
                | "grabber_delete"
                | "script_create_now"
                | "script_erase"
                | "new_user_name"
        )
}

fn parse_settings_path(raw: &str) -> Result<(Vec<String>, bool)> {
    let trimmed = raw.trim();
    ensure!(
        !trimmed
            .chars()
            .any(|c| c.is_control() || matches!(c, '\\' | '?' | '#' | '&' | '=')),
        "invalid TRASSIR settings path"
    );
    let ends_with_slash = trimmed.is_empty() || trimmed.ends_with('/');
    let mut cleaned = trimmed.trim_start_matches('/');
    if cleaned == "settings" {
        cleaned = "";
    } else if let Some(rest) = cleaned.strip_prefix("settings/") {
        cleaned = rest;
    }
    cleaned = cleaned.trim_end_matches('/');
    if cleaned.is_empty() {
        return Ok((Vec::new(), true));
    }
    let mut segments = Vec::new();
    for part in cleaned.split('/') {
        validate_segment(part)?;
        segments.push(part.to_owned());
    }
    Ok((segments, ends_with_slash))
}

pub(super) fn encode_scalar_value(value: &Value) -> Result<String> {
    match value {
        Value::String(s) => {
            ensure!(
                s.len() <= 4096 && !s.chars().any(|c| c.is_control()),
                "setting string must not contain control characters"
            );
            Ok(s.clone())
        }
        Value::Number(n) => Ok(n.to_string()),
        Value::Bool(b) => Ok(if *b { "1" } else { "0" }.to_owned()),
        _ => bail!("setting value must be a string, number, or boolean"),
    }
}

fn canonical_path(segments: &[String], trailing_slash: bool) -> String {
    if segments.is_empty() {
        return "/".to_owned();
    }
    let joined = segments.join("/");
    if trailing_slash {
        format!("{joined}/")
    } else {
        joined
    }
}

pub(super) fn dir_subdirs(body: &Value) -> Option<&Vec<Value>> {
    body.get("subdirs")
        .or_else(|| body.get("directories"))
        .and_then(Value::as_array)
}

pub(super) async fn fetch_directory(
    node: &Node,
    segments: &[String],
    include_values: bool,
) -> Result<Value> {
    let mut req_segs: Vec<&str> = Vec::with_capacity(segments.len() + 2);
    req_segs.push("settings");
    for seg in segments {
        req_segs.push(seg.as_str());
    }
    req_segs.push("");

    let body = node.read_path_segments(&req_segs).await?;
    let directories = dir_subdirs(&body)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(|s| Value::String(s.to_owned()))
                .collect::<Vec<_>>()
        })
        .ok_or_else(|| anyhow!("TRASSIR settings path is not a directory"))?;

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

    let mut value_keys = Vec::new();
    let mut redacted_keys = Vec::new();
    for key in raw_keys {
        if is_secret_key(&key) {
            redacted_keys.push(key);
        } else {
            value_keys.push(key);
        }
    }

    if !include_values {
        return Ok(json!({
            "path": canonical_path(segments, true),
            "type": "dir",
            "directories": directories,
            "value_keys": value_keys,
            "redacted_keys": redacted_keys,
        }));
    }

    let truncated_values = value_keys.len() > MAX_DIR_VALUE_READS;
    let mut values = Map::new();
    for key in value_keys.iter().take(MAX_DIR_VALUE_READS) {
        let mut leaf_segs = Vec::with_capacity(segments.len() + 2);
        leaf_segs.push("settings");
        for seg in segments {
            leaf_segs.push(seg.as_str());
        }
        leaf_segs.push(key.as_str());
        match node.read_path_segments(&leaf_segs).await {
            Ok(leaf) => {
                let val = leaf.get("value").cloned().unwrap_or(Value::Null);
                values.insert(key.clone(), val);
            }
            Err(_) => {
                values.insert(key.clone(), Value::Null);
            }
        }
    }

    Ok(json!({
        "path": canonical_path(segments, true),
        "type": "dir",
        "directories": directories,
        "values": values,
        "redacted_keys": redacted_keys,
        "truncated_values": truncated_values,
    }))
}

pub(super) async fn read_settings(
    node: &Node,
    raw_path: &str,
    include_values: Option<bool>,
) -> Result<Value> {
    let (segments, ends_with_slash) = parse_settings_path(raw_path)?;
    ensure!(
        !segments.iter().any(|s| is_secret_key(s)),
        "reading secret or credential fields is prohibited"
    );

    if segments.is_empty() || ends_with_slash || include_values.is_some() {
        return fetch_directory(node, &segments, include_values.unwrap_or(true)).await;
    }

    let mut leaf_segs: Vec<&str> = Vec::with_capacity(segments.len() + 1);
    leaf_segs.push("settings");
    for seg in &segments {
        leaf_segs.push(seg.as_str());
    }
    if let Ok(leaf) = node.read_path_segments(&leaf_segs).await {
        if leaf.get("value").is_some() && leaf.get("error_code").is_none() {
            return Ok(json!({
                "path": canonical_path(&segments, false),
                "name": leaf.get("name").cloned().unwrap_or(Value::Null),
                "type": leaf.get("type").cloned().unwrap_or(Value::Null),
                "value": leaf.get("value").cloned().unwrap_or(Value::Null),
            }));
        }
    }

    fetch_directory(node, &segments, true).await
}

fn split_writable_leaf(raw_path: &str) -> Result<(Vec<String>, String)> {
    let (mut segments, ends_with_slash) = parse_settings_path(raw_path)?;
    ensure!(
        !ends_with_slash && !segments.is_empty(),
        "settings write path must target a leaf key, not a directory"
    );
    let key = segments.pop().expect("non-empty segments checked");
    ensure!(
        !is_protected_write_key(&key) && !segments.iter().any(|s| is_protected_write_key(s)),
        "writing secret, token, password, or protected account lifecycle keys via generic settings is prohibited"
    );
    Ok((segments, key))
}

pub(super) async fn write_leaf_segments(
    node: &Node,
    dir_segments: &[String],
    key: &str,
    encoded_value: &str,
) -> Result<Value> {
    let kv = format!("{key}={encoded_value}");
    let mut write_segs: Vec<&str> = Vec::with_capacity(dir_segments.len() + 2);
    write_segs.push("settings");
    for seg in dir_segments {
        write_segs.push(seg.as_str());
    }
    write_segs.push(kv.as_str());
    node.user_write_segments(&write_segs).await?;

    let mut read_segs: Vec<&str> = Vec::with_capacity(dir_segments.len() + 2);
    read_segs.push("settings");
    for seg in dir_segments {
        read_segs.push(seg.as_str());
    }
    read_segs.push(key);
    let confirmed_value = match node.read_path_segments(&read_segs).await {
        Ok(body) => body.get("value").cloned().unwrap_or(Value::Null),
        Err(_) => Value::Null,
    };

    let mut full = dir_segments.to_vec();
    full.push(key.to_owned());
    Ok(json!({
        "path": canonical_path(&full, false),
        "written": encoded_value,
        "confirmed_value": confirmed_value,
    }))
}

pub(super) async fn write_setting(node: &Node, path: &str, value: &Value) -> Result<Value> {
    let (dir_segments, key) = split_writable_leaf(path)?;
    let encoded = encode_scalar_value(value)?;
    write_leaf_segments(node, &dir_segments, &key, &encoded).await
}

pub(super) async fn batch_write_settings(node: &Node, entries: &[SettingEntry]) -> Result<Value> {
    ensure!(
        (1..=MAX_BATCH_WRITES).contains(&entries.len()),
        "specify between 1 and {MAX_BATCH_WRITES} settings entries"
    );
    let mut validated = Vec::with_capacity(entries.len());
    for entry in entries {
        let (dir_segments, key) = split_writable_leaf(&entry.path)?;
        let encoded = encode_scalar_value(&entry.value)?;
        validated.push((dir_segments, key, encoded));
    }
    let mut results = Vec::with_capacity(validated.len());
    for (dir_segments, key, encoded) in validated {
        results.push(write_leaf_segments(node, &dir_segments, &key, &encoded).await?);
    }
    Ok(json!({
        "updated": results.len(),
        "results": results,
    }))
}

pub(super) async fn set_channel_settings(
    node: &Node,
    channel_guid: &str,
    patch: ChannelSettingsPatch,
) -> Result<Value> {
    validate_segment(channel_guid)?;
    let dir_body = node
        .read_path_segments(&["settings", "channels", channel_guid, ""])
        .await?;
    ensure!(
        dir_body.get("values").is_some() || dir_subdirs(&dir_body).is_some(),
        "TRASSIR channel settings directory not found"
    );

    let mut pairs: Vec<(&'static str, String)> = Vec::new();
    let mut push_str = |key: &'static str, val: Option<String>| -> Result<()> {
        if let Some(s) = val {
            ensure!(
                s.len() <= 256 && !s.chars().any(|c| c.is_control()),
                "invalid value for channel setting {key}"
            );
            pairs.push((key, s));
        }
        Ok(())
    };
    push_str("name", patch.name)?;
    push_str("folder", patch.folder)?;
    push_str("detectors_source_stream", patch.detectors_source_stream)?;
    push_str("record_mode_local", patch.record_mode_local)?;
    push_str("flip", patch.flip)?;
    push_str("aspect_ratio", patch.aspect_ratio)?;

    for (key, flag) in [
        ("record_manual", patch.record_manual),
        ("record_on_sound", patch.record_on_sound),
        ("software_md_enable", patch.software_md_enable),
        ("generate_motion_events", patch.generate_motion_events),
        ("generate_sound_events", patch.generate_sound_events),
        ("health_ignore", patch.health_ignore),
    ] {
        if let Some(v) = flag {
            pairs.push((key, if v { "1" } else { "0" }.to_owned()));
        }
    }
    if let Some(days) = patch.archive_storage_days_main {
        pairs.push(("archive_storage_days_main", days.to_string()));
    }
    if let Some(days) = patch.archive_storage_days_sub {
        pairs.push(("archive_storage_days_sub", days.to_string()));
    }
    if let Some(rot) = patch.rotate {
        ensure!(
            matches!(rot, 0 | 90 | 180 | 270),
            "rotate must be 0, 90, 180, or 270"
        );
        pairs.push(("rotate", rot.to_string()));
    }
    ensure!(
        !pairs.is_empty(),
        "specify at least one channel setting to update"
    );

    let dir_segs = vec!["channels".to_owned(), channel_guid.to_owned()];
    let mut updated = Map::new();
    for (key, encoded) in pairs {
        let res = write_leaf_segments(node, &dir_segs, key, &encoded).await?;
        updated.insert(
            key.to_owned(),
            res.get("confirmed_value").cloned().unwrap_or(Value::Null),
        );
    }

    Ok(json!({
        "channel_guid": channel_guid,
        "updated": updated,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_documented_read_only_fields_generate_paths() {
        for name in [
            "db_connected",
            "server_ok",
            "channels_network_online",
            "channels_network_total",
        ] {
            let url = reqwest::Url::parse("https://example.invalid/")
                .unwrap()
                .join(serde_json::from_value::<Field>(json!(name)).unwrap().path())
                .unwrap();
            assert_eq!(url.path(), format!("/settings/health/{name}"));
            assert!(url.query().is_none());
        }
        for input in [
            "",
            "health/",
            "cloud_login_sid",
            "../eskuel/dbpassword",
            "server_ok=1",
            "server_ok?sid=x",
            "server_ok%2F",
        ] {
            assert!(serde_json::from_value::<Field>(json!(input)).is_err());
        }
    }

    #[test]
    fn scalar_is_typed_and_unrelated_fields_are_discarded() {
        let field = Field::ChannelsNetworkOnline;
        let value = "12";
        let envelope = json!({"directory":"health/","name":"channels_network_online","type":"integer","value":value,"extra":"private fixture field"});
        assert_eq!(
            field.decode(envelope).unwrap(),
            json!({"directory":"health/","name":"channels_network_online","type":"integer","value":12})
        );
        for value in [0, 1] {
            let body = json!({"directory":"health/","name":"server_ok","type":"integer","value":value.to_string()});
            assert_eq!(Field::ServerOk.decode(body).unwrap()["value"], value);
        }
    }

    #[test]
    fn directory_wrong_field_or_noncanonical_scalar_is_an_error() {
        let field = Field::DbConnected;
        let good =
            json!({"directory":"health/","name":"db_connected","type":"integer","value":"1"});
        let directory = json!({"name":"health","type":"Health","subdirs":[],"values":["db_connected","cloud_login_sid"]});
        assert!(field.decode(directory).is_err());
        for (key, value) in [
            ("directory", json!("eskuel/")),
            ("name", json!("dbpassword")),
            ("type", json!("string")),
            ("value", json!("private fixture text")),
            ("value", json!("2")),
            ("value", json!(1)),
            ("value", json!(1.2)),
            ("value", json!(-1)),
            ("value", json!(true)),
            ("value", json!({"detail":"private fixture text"})),
            ("value", json!(null)),
        ] {
            let mut body = good.clone();
            body[key] = value;
            let error = field.decode(body).unwrap_err().to_string();
            assert!(!error.contains("private fixture") && !error.contains("dbpassword"));
        }
    }
}
