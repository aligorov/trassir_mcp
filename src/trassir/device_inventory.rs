//! Fixed projections from DSSL SDK tables 189, 233 and 245.
//! <https://www.dssl.ru/files/trassir/manual/ru/sdk-examples-tree.html>
//! <https://www.dssl.ru/files/trassir/manual/ru/sdk-settings-ip_cameras.html>
//! <https://www.dssl.ru/files/trassir/manual/ru/sdk-settings-channels.html>

use anyhow::{anyhow, ensure, Result};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

pub(super) const FAMILIES_PATH: &str = "settings/ip_cameras/ip_camera_add/";
const FIELD: &str = "detectors_source_stream";

pub(super) fn detector_path(guid: &str) -> Result<String> {
    ensure!(
        !guid.is_empty()
            && guid.len() <= 128
            && guid
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')),
        "invalid TRASSIR channel identifier"
    );
    Ok(format!("settings/channels/{guid}/{FIELD}"))
}

pub(super) fn detector_source(guid: &str, body: Value) -> Result<Value> {
    let directory = format!("channels/{guid}/");
    ensure!(
        body.get("directory").and_then(Value::as_str) == Some(&directory)
            && body.get("name").and_then(Value::as_str) == Some(FIELD)
            && body.get("type").and_then(Value::as_str) == Some("integer"),
        "unexpected channel setting response"
    );
    // TRASSIR documents the integer leaf as a decimal string inside its SDK envelope.
    let (value, stream) = match body.get("value").and_then(Value::as_str) {
        Some("0") => (0, "auto"),
        Some("1") => (1, "main"),
        Some("2") => (2, "sub"),
        _ => return Err(anyhow!("invalid detector source stream setting")),
    };
    Ok(
        json!({"channel_guid": guid, "field": FIELD, "type": "integer", "value": value, "stream": stream}),
    )
}

pub(super) fn driver_families(body: Value) -> Result<Value> {
    ensure!(
        body.get("name").and_then(Value::as_str) == Some("ip_camera_add")
            && body.get("type").and_then(Value::as_str) == Some("GrabberAddStep1"),
        "unexpected driver family directory"
    );
    let dirs = body
        .get("subdirs")
        .and_then(Value::as_array)
        .ok_or_else(|| anyhow!("missing driver families"))?;
    ensure!(dirs.len() <= 2_048, "too many driver families");
    let mut families = BTreeSet::new();
    for row in dirs {
        let family = row
            .as_str()
            .filter(|s| !s.trim().is_empty() && s.len() <= 128 && !s.chars().any(char::is_control))
            .ok_or_else(|| anyhow!("invalid driver family"))?;
        ensure!(families.insert(family), "duplicate driver family");
    }
    Ok(json!({"families": families, "count": families.len()}))
}

pub(super) fn ip_devices(objects: Vec<Value>) -> Result<Value> {
    ensure!(
        objects.len() <= 32_768,
        "too many TRASSIR objects for device inventory"
    );
    let mut devices = BTreeMap::new();
    let mut links: BTreeMap<&str, Vec<Value>> = BTreeMap::new();
    let mut guids = BTreeSet::new();
    for object in &objects {
        let class = object
            .get("class")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("missing object class"))?;
        let guid = object
            .get("guid")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow!("missing object GUID"))?;
        ensure!(
            guids.insert(guid),
            "ambiguous object GUID in device inventory"
        );
        let public_name = object.get("name").and_then(Value::as_str);
        match class {
            "IP Device" => {
                devices.insert(guid, public_name);
            }
            "Channel" => {
                if let Some(parent) = object.get("parent").and_then(Value::as_str) {
                    links
                        .entry(parent)
                        .or_default()
                        .push(json!({"guid":guid,"name":public_name}));
                }
            }
            _ => {}
        }
    }
    let devices: Vec<_> = devices
        .into_iter()
        .map(|(guid, name)| {
            let mut channels = links.remove(guid).unwrap_or_default();
            channels.sort_unstable_by(|a, b| a["guid"].as_str().cmp(&b["guid"].as_str()));
            json!({"guid":guid, "name":name, "channels":channels})
        })
        .collect();
    Ok(json!({"devices": devices, "count": devices.len()}))
}

mod manage {
    use super::super::{settings, users, Node};
    use super::ip_devices;
    use anyhow::{anyhow, bail, ensure, Result};
    use serde_json::{json, Map, Value};
    use std::collections::HashSet;

    const MAX_DEVICE_VALUE_READS: usize = 64;

    pub struct AddIpDeviceParams {
        pub family: String,
        pub ip: String,
        pub port: Option<u16>,
        pub username: Option<String>,
        pub password: Option<String>,
        pub model: Option<String>,
        pub enabled: bool,
        pub economy_mode: Option<bool>,
        pub name: Option<String>,
        pub folder: Option<String>,
    }

    pub struct UpdateIpDeviceParams {
        pub device_guid: String,
        pub name: Option<String>,
        pub channel00_guid: Option<String>,
        pub folder: Option<String>,
        pub connection_ip: Option<String>,
        pub connection_port: Option<u16>,
        pub connection_username: Option<String>,
        pub connection_password: Option<String>,
        pub grabber_enabled: Option<bool>,
        pub economy_mode: Option<bool>,
        pub channel00_name: Option<String>,
        pub channel00_folder: Option<String>,
        pub channel00_resolution: Option<String>,
        pub channel00_fps: Option<u32>,
        pub channel00_video_bitrate: Option<u32>,
        pub channel00_codec: Option<String>,
        pub channel00_ext_enabled: Option<bool>,
        pub channel00_ext_fps: Option<u32>,
        pub channel00_ext_video_bitrate: Option<u32>,
        pub channel00_ext_resolution: Option<String>,
        pub reboot: Option<bool>,
        pub synchronize_time: Option<bool>,
    }

    pub struct MoveCameraParams {
        pub channel_guid: String,
        pub new_folder: Option<String>,
        pub new_name: Option<String>,
        pub new_connection_ip: Option<String>,
        pub new_connection_port: Option<u16>,
        pub new_connection_username: Option<String>,
        pub new_connection_password: Option<String>,
    }

    pub struct MigrateIpDeviceParams {
        pub device_guid: String,
        pub override_ip: Option<String>,
        pub override_port: Option<u16>,
        pub override_username: Option<String>,
        pub override_password: Option<String>,
        pub new_name: Option<String>,
        pub new_folder: Option<String>,
        pub copy_permissions: bool,
        pub disable_source: bool,
        pub remove_source: bool,
    }

    fn validate_id(raw: &str, label: &str) -> Result<String> {
        let s = raw.trim();
        ensure!(
            !s.is_empty()
                && s.len() <= 128
                && s != "."
                && s != ".."
                && s != "ip_camera_add"
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b' ' | b'.')),
            "invalid TRASSIR {label}"
        );
        Ok(s.to_owned())
    }

    fn validate_value_text(raw: &str, max_len: usize, label: &str) -> Result<String> {
        ensure!(
            raw.len() <= max_len && !raw.chars().any(|c| c.is_control()),
            "invalid {label}"
        );
        Ok(raw.to_owned())
    }

    async fn ip_camera_dirs(node: &Node) -> Result<Vec<String>> {
        let root = node
            .read_path_segments(&["settings", "ip_cameras", ""])
            .await?;
        let dirs = settings::dir_subdirs(&root)
            .ok_or_else(|| anyhow!("unexpected TRASSIR ip_cameras directory response"))?;
        Ok(dirs
            .iter()
            .filter_map(Value::as_str)
            .filter(|d| *d != "ip_camera_add")
            .map(str::to_owned)
            .collect())
    }

    fn key_priority(key: &str) -> (u8, &str) {
        if matches!(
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
        ) {
            (0, key)
        } else if key.starts_with("channel00_") {
            (1, key)
        } else if key.starts_with("channel01_") {
            (2, key)
        } else if key.starts_with("output00_")
            || key.starts_with("relay00_")
            || key.starts_with("input00_")
        {
            (3, key)
        } else if key.starts_with("channel")
            || key.starts_with("input")
            || key.starts_with("output")
            || key.starts_with("relay")
        {
            (5, key)
        } else {
            (4, key)
        }
    }

    async fn read_grabber_dir_keys(node: &Node, guid: &str) -> Result<(Vec<String>, Vec<String>)> {
        let body = node
            .read_path_segments(&["settings", "ip_cameras", guid, ""])
            .await?;
        let values = body
            .get("values")
            .and_then(Value::as_array)
            .ok_or_else(|| anyhow!("TRASSIR IP device directory not found"))?;
        let mut readable = Vec::new();
        let mut redacted = Vec::new();
        for key in values.iter().filter_map(Value::as_str) {
            if settings::is_secret_key(key) {
                redacted.push(key.to_owned());
            } else {
                readable.push(key.to_owned());
            }
        }
        readable.sort_by(|a, b| key_priority(a).cmp(&key_priority(b)));
        Ok((readable, redacted))
    }

    async fn write_grabber_kv(node: &Node, guid: &str, key: &str, val: &str) -> Result<()> {
        let kv = format!("{key}={val}");
        node.user_write_segments(&["settings", "ip_cameras", guid, &kv])
            .await?;
        Ok(())
    }

    async fn read_grabber_scalar(node: &Node, guid: &str, key: &str) -> Option<Value> {
        node.read_path_segments(&["settings", "ip_cameras", guid, key])
            .await
            .ok()
            .and_then(|v| v.get("value").cloned())
    }

    pub(in crate::trassir) async fn get_ip_device_settings(
        node: &Node,
        raw_guid: &str,
    ) -> Result<Value> {
        let guid = validate_id(raw_guid, "device_guid")?;
        let (readable, redacted_keys) = read_grabber_dir_keys(node, &guid).await?;
        let selected: Vec<String> = readable
            .iter()
            .filter(|k| key_priority(k).0 <= 4)
            .cloned()
            .collect();
        let truncated_values =
            selected.len() > MAX_DEVICE_VALUE_READS || selected.len() < readable.len();
        let mut values = Map::new();
        for key in selected.into_iter().take(MAX_DEVICE_VALUE_READS) {
            let val = read_grabber_scalar(node, &guid, &key)
                .await
                .unwrap_or(Value::Null);
            values.insert(key, val);
        }
        Ok(json!({
            "device_guid": guid,
            "values": values,
            "redacted_keys": redacted_keys,
            "truncated_values": truncated_values,
        }))
    }

    pub(in crate::trassir) async fn add_ip_device(
        node: &Node,
        params: AddIpDeviceParams,
    ) -> Result<Value> {
        let family = validate_id(&params.family, "driver family")?;
        let ip = validate_value_text(params.ip.trim(), 255, "connection IP")?;
        ensure!(!ip.is_empty(), "IP address or host is required");

        let families_body = node
            .read_path_segments(&["settings", "ip_cameras", "ip_camera_add", ""])
            .await?;
        let available_families: HashSet<&str> = settings::dir_subdirs(&families_body)
            .map(|a| a.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        ensure!(
            available_families.contains(family.as_str()),
            "unsupported or unavailable TRASSIR driver family '{family}'"
        );

        let before_ids = ip_camera_dirs(node).await?;
        let prefix = ["settings", "ip_cameras", "ip_camera_add", family.as_str()];
        let _ = node
            .user_write_segments(&[prefix[0], prefix[1], prefix[2], prefix[3], "load_dll=1"])
            .await;

        let allocated_guid = node
            .read_path_segments(&[prefix[0], prefix[1], prefix[2], prefix[3], "allocated_guid"])
            .await
            .ok()
            .and_then(|v| v.get("value").and_then(Value::as_str).map(str::to_owned))
            .filter(|s| !s.is_empty());

        let addr_arg = format!("create_address={ip}");
        node.user_write_segments(&[prefix[0], prefix[1], prefix[2], prefix[3], &addr_arg])
            .await?;
        if let Some(port) = params.port {
            let arg = format!("create_port={port}");
            node.user_write_segments(&[prefix[0], prefix[1], prefix[2], prefix[3], &arg])
                .await?;
        }
        if let Some(ref user) = params.username {
            let safe = validate_value_text(user, 128, "username")?;
            let arg = format!("create_username={safe}");
            node.user_write_segments(&[prefix[0], prefix[1], prefix[2], prefix[3], &arg])
                .await?;
        }
        if let Some(ref pass) = params.password {
            let safe = validate_value_text(pass, 128, "password")?;
            let arg = format!("create_password={safe}");
            node.user_write_segments(&[prefix[0], prefix[1], prefix[2], prefix[3], &arg])
                .await?;
        }
        if let Some(ref model) = params.model {
            let safe = validate_value_text(model, 128, "model")?;
            let arg = format!("create_model={safe}");
            node.user_write_segments(&[prefix[0], prefix[1], prefix[2], prefix[3], &arg])
                .await?;
        }
        let disabled_arg = format!("create_disabled={}", if params.enabled { 0 } else { 1 });
        node.user_write_segments(&[prefix[0], prefix[1], prefix[2], prefix[3], &disabled_arg])
            .await?;
        if let Some(econ) = params.economy_mode {
            let arg = format!("create_economy_mode={}", i32::from(econ));
            node.user_write_segments(&[prefix[0], prefix[1], prefix[2], prefix[3], &arg])
                .await?;
        }

        node.user_write_segments(&[prefix[0], prefix[1], prefix[2], prefix[3], "create_now=1"])
            .await?;

        let after_ids = ip_camera_dirs(node).await?;
        let before_set: HashSet<&str> = before_ids.iter().map(String::as_str).collect();
        let new_ids: Vec<&String> = after_ids
            .iter()
            .filter(|id| !before_set.contains(id.as_str()))
            .collect();
        let created_guid = match allocated_guid {
            Some(ref cand) if new_ids.contains(&cand) => cand.clone(),
            _ if new_ids.len() == 1 => new_ids[0].clone(),
            _ => bail!("could not determine GUID of newly added IP device"),
        };

        if let Some(ref folder) = params.folder {
            let safe = validate_value_text(folder, 128, "folder")?;
            let _ = write_grabber_kv(node, &created_guid, "folder", &safe).await;
            let _ = write_grabber_kv(node, &created_guid, "channel00_folder", &safe).await;
        }
        if let Some(ref name) = params.name {
            let safe = validate_value_text(name, 128, "name")?;
            let _ = write_grabber_kv(node, &created_guid, "channel00_name", &safe).await;
        }

        let details = get_ip_device_settings(node, &created_guid).await?;
        Ok(json!({
            "device_guid": created_guid,
            "family": family,
            "device": details,
        }))
    }

    pub(in crate::trassir) async fn update_ip_device(
        node: &Node,
        params: UpdateIpDeviceParams,
    ) -> Result<Value> {
        let guid = validate_id(&params.device_guid, "device_guid")?;
        let (readable_keys, _) = read_grabber_dir_keys(node, &guid).await?;
        let mut updates: Vec<(&'static str, String, bool)> = Vec::new();

        if let Some(ref val) = params.name {
            let s = validate_value_text(val.trim(), 128, "name")?;
            ensure!(!s.is_empty(), "device name cannot be empty");
            updates.push(("name", s, false));
        }
        if let Some(ref val) = params.channel00_guid {
            updates.push(("channel00_guid", validate_id(val, "channel00_guid")?, false));
        }
        if let Some(ref val) = params.folder {
            updates.push(("folder", validate_value_text(val, 128, "folder")?, false));
        }
        if let Some(ref val) = params.connection_ip {
            let s = validate_value_text(val.trim(), 255, "connection_ip")?;
            ensure!(!s.is_empty(), "connection_ip cannot be empty");
            updates.push(("connection_ip", s, false));
        }
        if let Some(port) = params.connection_port {
            updates.push(("connection_port", port.to_string(), false));
        }
        if let Some(ref val) = params.connection_username {
            updates.push((
                "connection_username",
                validate_value_text(val, 128, "connection_username")?,
                false,
            ));
        }
        if let Some(ref val) = params.connection_password {
            updates.push((
                "connection_password",
                validate_value_text(val, 128, "connection_password")?,
                true,
            ));
        }
        for (key, flag) in [
            ("grabber_enabled", params.grabber_enabled),
            ("economy_mode", params.economy_mode),
            ("channel00_ext_enabled", params.channel00_ext_enabled),
        ] {
            if let Some(v) = flag {
                updates.push((key, i32::from(v).to_string(), false));
            }
        }
        for (key, opt) in [
            ("channel00_name", params.channel00_name),
            ("channel00_folder", params.channel00_folder),
            ("channel00_resolution", params.channel00_resolution),
            ("channel00_codec", params.channel00_codec),
            ("channel00_ext_resolution", params.channel00_ext_resolution),
        ] {
            if let Some(val) = opt {
                updates.push((key, validate_value_text(&val, 128, key)?, false));
            }
        }
        for (key, opt) in [
            ("channel00_fps", params.channel00_fps),
            ("channel00_video_bitrate", params.channel00_video_bitrate),
            ("channel00_ext_fps", params.channel00_ext_fps),
            (
                "channel00_ext_video_bitrate",
                params.channel00_ext_video_bitrate,
            ),
        ] {
            if let Some(num) = opt {
                updates.push((key, num.to_string(), false));
            }
        }
        if params.synchronize_time == Some(true) {
            updates.push(("synchronize_time", "1".to_owned(), true));
        }
        if params.reboot == Some(true) {
            updates.push(("reboot", "1".to_owned(), true));
        }
        ensure!(
            !updates.is_empty(),
            "specify at least one IP device setting to update"
        );

        let key_set: HashSet<&str> = readable_keys.iter().map(String::as_str).collect();
        let mut updated_fields = Vec::with_capacity(updates.len());
        let mut confirmed = Map::new();
        for (key, val, skip_readback) in updates {
            ensure!(
                skip_readback || key_set.contains(key),
                "IP device '{guid}' does not expose setting '{key}'"
            );
            write_grabber_kv(node, &guid, key, &val).await?;
            updated_fields.push(key);
            if !skip_readback {
                let confirmed_val = read_grabber_scalar(node, &guid, key)
                    .await
                    .unwrap_or(Value::Null);
                confirmed.insert(key.to_owned(), confirmed_val);
            }
        }

        Ok(json!({
            "device_guid": guid,
            "updated_fields": updated_fields,
            "confirmed": confirmed,
        }))
    }

    pub(in crate::trassir) async fn delete_ip_device(node: &Node, raw_guid: &str) -> Result<Value> {
        let guid = validate_id(raw_guid, "device_guid")?;
        let dirs = ip_camera_dirs(node).await?;
        ensure!(
            dirs.iter().any(|d| d == &guid),
            "IP device '{guid}' does not exist"
        );
        let arg = format!("grabber_delete={guid}");
        node.user_write_segments(&["settings", "ip_cameras", &arg])
            .await?;

        let after_dirs = ip_camera_dirs(node).await?;
        ensure!(
            !after_dirs.iter().any(|d| d == &guid),
            "TRASSIR did not confirm IP device deletion"
        );
        Ok(json!({
            "deleted_device_guid": guid,
            "status": "deleted",
        }))
    }

    async fn find_grabber_for_channel(
        node: &Node,
        channel_guid: &str,
    ) -> Result<Option<(String, String)>> {
        if let Ok(objs) = node.fetch(super::super::Read::Objects).await {
            if let Ok(list) = super::super::wire::objects(objs.json()?) {
                if let Ok(inv) = ip_devices(list) {
                    if let Some(devs) = inv.get("devices").and_then(Value::as_array) {
                        for dev in devs {
                            let Some(dev_guid) = dev.get("guid").and_then(Value::as_str) else {
                                continue;
                            };
                            let has_ch =
                                dev.get("channels")
                                    .and_then(Value::as_array)
                                    .is_some_and(|chs| {
                                        chs.iter().any(|c| {
                                            c.get("guid").and_then(Value::as_str)
                                                == Some(channel_guid)
                                                || c.as_str() == Some(channel_guid)
                                        })
                                    });
                            if has_ch {
                                if let Ok((keys, _)) = read_grabber_dir_keys(node, dev_guid).await {
                                    for key in &keys {
                                        if let Some(prefix) = key.strip_suffix("_guid") {
                                            if read_grabber_scalar(node, dev_guid, key)
                                                .await
                                                .and_then(|v| v.as_str().map(str::to_owned))
                                                .as_deref()
                                                == Some(channel_guid)
                                            {
                                                return Ok(Some((
                                                    dev_guid.to_owned(),
                                                    prefix.to_owned(),
                                                )));
                                            }
                                        }
                                    }
                                    return Ok(Some((dev_guid.to_owned(), "channel00".to_owned())));
                                }
                            }
                        }
                    }
                }
            }
        }
        for dev_guid in ip_camera_dirs(node).await? {
            if let Ok((keys, _)) = read_grabber_dir_keys(node, &dev_guid).await {
                for key in keys {
                    if let Some(prefix) = key.strip_suffix("_guid") {
                        if read_grabber_scalar(node, &dev_guid, &key)
                            .await
                            .and_then(|v| v.as_str().map(str::to_owned))
                            .as_deref()
                            == Some(channel_guid)
                        {
                            return Ok(Some((dev_guid, prefix.to_owned())));
                        }
                    }
                }
            }
        }
        Ok(None)
    }

    pub(in crate::trassir) async fn move_camera(
        node: &Node,
        params: MoveCameraParams,
    ) -> Result<Value> {
        let channel_guid = validate_id(&params.channel_guid, "channel_guid")?;
        ensure!(
            params.new_folder.is_some()
                || params.new_name.is_some()
                || params.new_connection_ip.is_some()
                || params.new_connection_port.is_some()
                || params.new_connection_username.is_some()
                || params.new_connection_password.is_some(),
            "specify folder, name, or connection parameters for camera_move"
        );

        let mut channel_updated = Vec::new();
        if let Some(ref folder) = params.new_folder {
            let safe = validate_value_text(folder, 128, "new_folder")?;
            let kv = format!("folder={safe}");
            node.user_write_segments(&["settings", "channels", &channel_guid, &kv])
                .await?;
            channel_updated.push("folder");
        }
        if let Some(ref name) = params.new_name {
            let safe = validate_value_text(name, 128, "new_name")?;
            let kv = format!("name={safe}");
            node.user_write_segments(&["settings", "channels", &channel_guid, &kv])
                .await?;
            channel_updated.push("name");
        }

        let grabber = find_grabber_for_channel(node, &channel_guid).await?;
        let mut device_updated = Vec::new();
        let grabber_guid = if let Some((dev_guid, ch_prefix)) = grabber {
            if let Some(ref folder) = params.new_folder {
                let safe = validate_value_text(folder, 128, "new_folder")?;
                let _ = write_grabber_kv(node, &dev_guid, "folder", &safe).await;
                let ch_key = format!("{ch_prefix}_folder");
                if write_grabber_kv(node, &dev_guid, &ch_key, &safe)
                    .await
                    .is_ok()
                {
                    device_updated.push(ch_key);
                }
            }
            if let Some(ref name) = params.new_name {
                let safe = validate_value_text(name, 128, "new_name")?;
                let ch_key = format!("{ch_prefix}_name");
                if write_grabber_kv(node, &dev_guid, &ch_key, &safe)
                    .await
                    .is_ok()
                {
                    device_updated.push(ch_key);
                }
            }
            if let Some(ref ip) = params.new_connection_ip {
                let safe = validate_value_text(ip.trim(), 255, "new_connection_ip")?;
                ensure!(!safe.is_empty(), "new_connection_ip cannot be empty");
                write_grabber_kv(node, &dev_guid, "connection_ip", &safe).await?;
                device_updated.push("connection_ip".to_owned());
            }
            if let Some(port) = params.new_connection_port {
                write_grabber_kv(node, &dev_guid, "connection_port", &port.to_string()).await?;
                device_updated.push("connection_port".to_owned());
            }
            if let Some(ref user) = params.new_connection_username {
                let safe = validate_value_text(user, 128, "new_connection_username")?;
                write_grabber_kv(node, &dev_guid, "connection_username", &safe).await?;
                device_updated.push("connection_username".to_owned());
            }
            if let Some(ref pass) = params.new_connection_password {
                let safe = validate_value_text(pass, 128, "new_connection_password")?;
                write_grabber_kv(node, &dev_guid, "connection_password", &safe).await?;
                device_updated.push("connection_password".to_owned());
            }
            Some(dev_guid)
        } else {
            ensure!(
                params.new_connection_ip.is_none()
                    && params.new_connection_port.is_none()
                    && params.new_connection_username.is_none()
                    && params.new_connection_password.is_none(),
                "no IP device grabber associated with channel '{channel_guid}' for connection update"
            );
            None
        };

        Ok(json!({
            "channel_guid": channel_guid,
            "device_guid": grabber_guid,
            "channel_updated": channel_updated,
            "device_updated": device_updated,
        }))
    }

    pub(in crate::trassir) async fn migrate_ip_device(
        source_node: &Node,
        target_node: &Node,
        params: MigrateIpDeviceParams,
    ) -> Result<Value> {
        let src_dev = validate_id(&params.device_guid, "device_guid")?;
        let (src_keys, _) = read_grabber_dir_keys(source_node, &src_dev).await?;
        let mut src_vals = Map::new();
        for k in &src_keys {
            if let Some(v) = read_grabber_scalar(source_node, &src_dev, k).await {
                src_vals.insert(k.clone(), v);
            }
        }
        let val_str = |k: &str| -> Option<String> {
            src_vals.get(k).and_then(|v| match v {
                Value::String(s) if !s.is_empty() => Some(s.clone()),
                Value::Number(n) => Some(n.to_string()),
                _ => None,
            })
        };

        let family = val_str("family")
            .ok_or_else(|| anyhow!("source IP device '{src_dev}' has no driver family"))?;
        let ip = params
            .override_ip
            .or_else(|| val_str("connection_ip"))
            .ok_or_else(|| anyhow!("source IP device '{src_dev}' has no connection_ip"))?;
        let port = params
            .override_port
            .or_else(|| val_str("connection_port").and_then(|s| s.parse().ok()));
        let username = params
            .override_username
            .or_else(|| val_str("connection_username"));
        let model = val_str("model");
        let economy_mode =
            val_str("economy_mode").map(|s| s == "1" || s.eq_ignore_ascii_case("true"));
        let enabled = val_str("grabber_enabled")
            .map(|s| s == "1" || s.eq_ignore_ascii_case("true"))
            .unwrap_or(true);
        let src_ch = val_str("channel00_guid");
        let src_ch_name = match src_ch {
            Some(ref sc) => source_node
                .read_path_segments(&["settings", "channels", sc, "name"])
                .await
                .ok()
                .and_then(|v| v.get("value").and_then(Value::as_str).map(str::to_owned))
                .filter(|s| !s.is_empty()),
            None => None,
        };
        let target_channel_name = params
            .new_name
            .clone()
            .or(src_ch_name)
            .or_else(|| val_str("channel00_name"))
            .or_else(|| val_str("name"));
        let target_device_name = params
            .new_name
            .clone()
            .or_else(|| val_str("name"))
            .or_else(|| target_channel_name.clone());
        let folder = params
            .new_folder
            .or_else(|| val_str("folder"))
            .or_else(|| val_str("channel00_folder"));

        let created = add_ip_device(
            target_node,
            AddIpDeviceParams {
                family: family.clone(),
                ip,
                port,
                username,
                password: params.override_password,
                model,
                enabled,
                economy_mode,
                name: target_channel_name.clone(),
                folder: folder.clone(),
            },
        )
        .await?;
        let target_dev = created["device_guid"]
            .as_str()
            .ok_or_else(|| anyhow!("created target device missing GUID"))?
            .to_owned();

        let (dst_keys, _) = read_grabber_dir_keys(target_node, &target_dev).await?;
        let dst_key_set: HashSet<&str> = dst_keys.iter().map(String::as_str).collect();
        let copy_dev_keys = [
            "channel00_resolution",
            "channel00_fps",
            "channel00_video_bitrate",
            "channel00_codec",
            "channel00_ext_enabled",
            "channel00_ext_fps",
            "channel00_ext_video_bitrate",
            "channel00_ext_resolution",
        ];
        let mut copied_device_keys = Vec::new();
        if let Some(ref dev_name) = target_device_name {
            if dst_key_set.contains("name")
                && write_grabber_kv(target_node, &target_dev, "name", dev_name)
                    .await
                    .is_ok()
            {
                copied_device_keys.push("name");
            }
        }
        for key in copy_dev_keys {
            if dst_key_set.contains(key) {
                if let Some(val) = val_str(key) {
                    if write_grabber_kv(target_node, &target_dev, key, &val)
                        .await
                        .is_ok()
                    {
                        copied_device_keys.push(key);
                    }
                }
            }
        }

        let dst_ch = read_grabber_scalar(target_node, &target_dev, "channel00_guid")
            .await
            .and_then(|v| v.as_str().map(str::to_owned));
        let mut copied_channel_keys = Vec::new();
        if let Some(ref dc) = dst_ch {
            if let Some(ref ch_name) = target_channel_name {
                let kv = format!("name={ch_name}");
                if target_node
                    .user_write_segments(&["settings", "channels", dc, &kv])
                    .await
                    .is_ok()
                {
                    copied_channel_keys.push("name");
                }
            }
            if let Some(ref fl) = folder.as_deref().filter(|s| !s.is_empty()) {
                let kv = format!("folder={fl}");
                if target_node
                    .user_write_segments(&["settings", "channels", dc, &kv])
                    .await
                    .is_ok()
                {
                    copied_channel_keys.push("folder");
                }
            }
            if let Some(ref sc) = src_ch {
                let copy_ch_keys = [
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
                for key in copy_ch_keys {
                    if let Ok(leaf) = source_node
                        .read_path_segments(&["settings", "channels", sc, key])
                        .await
                    {
                        if let Some(val) = leaf.get("value").and_then(|v| match v {
                            Value::String(s) => Some(s.clone()),
                            Value::Number(n) => Some(n.to_string()),
                            Value::Bool(b) => Some(i32::from(*b).to_string()),
                            _ => None,
                        }) {
                            let kv = format!("{key}={val}");
                            if target_node
                                .user_write_segments(&["settings", "channels", dc, &kv])
                                .await
                                .is_ok()
                            {
                                copied_channel_keys.push(key);
                            }
                        }
                    }
                }
            }
        }

        let permissions = if params.copy_permissions {
            match (&src_ch, &dst_ch) {
                (Some(sc), Some(dc)) => Some(
                    users::migrate_channel_permissions(source_node, sc, target_node, dc).await?,
                ),
                _ => None,
            }
        } else {
            None
        };

        let source_action = if params.remove_source {
            delete_ip_device(source_node, &src_dev).await?;
            "deleted"
        } else if params.disable_source {
            write_grabber_kv(source_node, &src_dev, "grabber_enabled", "0").await?;
            "disabled"
        } else {
            "unchanged"
        };

        let mut out = json!({
            "source_device_guid": src_dev,
            "source_channel_guid": src_ch,
            "target_device_guid": target_dev,
            "target_channel_guid": dst_ch,
            "device_name": target_device_name,
            "channel_name": target_channel_name,
            "family": family,
            "copied_device_keys": copied_device_keys,
            "copied_channel_keys": copied_channel_keys,
            "source_action": source_action,
        });
        if let Some(perm) = permissions {
            out["permissions"] = perm;
        }
        Ok(out)
    }
}

pub(super) use manage::{
    add_ip_device, delete_ip_device, get_ip_device_settings, migrate_ip_device, move_camera,
    update_ip_device,
};
pub use manage::{
    AddIpDeviceParams, MigrateIpDeviceParams, MoveCameraParams, UpdateIpDeviceParams,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn channel_setting_only_accepts_the_requested_leaf_and_enum_value() {
        let path = detector_path("cam_01").unwrap();
        assert_eq!(path, "settings/channels/cam_01/detectors_source_stream");
        for invalid in ["../users", "cam/value=1", "cam%2Fother", "?sid=x", "", "."] {
            assert!(detector_path(invalid).is_err());
        }
        let valid = json!({"directory":"channels/cam_01/","name":FIELD,"type":"integer","value":"2","private":"hidden"});
        assert_eq!(
            detector_source("cam_01", valid.clone()).unwrap(),
            json!({"channel_guid":"cam_01","field":FIELD,"type":"integer","value":2,"stream":"sub"})
        );
        assert!(detector_source("other", valid.clone()).is_err());
        let mut bad = valid;
        bad["value"] = json!("3");
        assert!(detector_source("cam_01", bad).is_err());
    }

    #[test]
    fn only_driver_family_names_are_projected() {
        let valid = json!({"name":"ip_camera_add","type":"GrabberAddStep1","subdirs":["RTSP","Axis","File"],"values":["families"],"create_password":"private"});
        assert_eq!(
            driver_families(valid.clone()).unwrap(),
            json!({"families":["Axis","File","RTSP"],"count":3})
        );
        let mut wrong = valid;
        wrong["type"] = json!("GrabberAddStep2");
        assert!(driver_families(wrong).is_err());
    }

    #[test]
    fn only_direct_channel_children_and_public_fields_are_reported() {
        let objects = vec![
            json!({"guid":"camera","class":"Channel","parent":"dev","name":"Entrance","password":"hidden"}),
            json!({"guid":"other","class":"Channel","parent":"orphan","name":"Another"}),
            json!({"guid":"dev","class":"IP Device","parent":"srv","name":"Recorder","create_password":"private"}),
            json!({"guid":"srv","class":"Server","parent":"srv"}),
        ];
        assert_eq!(
            ip_devices(objects.clone()).unwrap(),
            json!({"devices":[{"guid":"dev","name":"Recorder","channels":[{"guid":"camera","name":"Entrance"}]}],"count":1})
        );
        let mut ambiguous = objects;
        ambiguous.push(json!({"guid":"dev","class":"Server"}));
        assert!(ip_devices(ambiguous).is_err());
    }
}
