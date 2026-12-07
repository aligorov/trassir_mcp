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
