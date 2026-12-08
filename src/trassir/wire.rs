use anyhow::{anyhow, bail, ensure, Result};
use http_body_util::BodyExt;
use hyper::body::Incoming;
use reqwest::{header, RequestBuilder};
use serde_json::Value;
use std::fmt;

pub(super) const LOGIN_LIMIT: usize = 32 * 1024;
pub(super) const JSON_LIMIT: usize = 4 * 1024 * 1024;
pub(super) const JPEG_LIMIT: usize = 8 * 1024 * 1024;
pub(super) const EXPORT_LIMIT: usize = 64 * 1024 * 1024;

#[derive(Debug)]
pub(super) struct ExpiredSession;

impl fmt::Display for ExpiredSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TRASSIR session expired")
    }
}
impl std::error::Error for ExpiredSession {}

pub(super) fn success(value: &Value) -> Option<bool> {
    let v = value.get("success")?;
    match (v.as_i64(), v.as_str(), v.as_bool()) {
        (Some(1), _, _) | (_, Some("1"), _) | (_, _, Some(true)) => Some(true),
        (Some(0), _, _) | (_, Some("0"), _) | (_, _, Some(false)) => Some(false),
        _ => None,
    }
}

fn check_envelope(value: &Value) -> Result<()> {
    if value.get("error_code").is_some()
        || value.get("error").is_some()
        || success(value) == Some(false)
    {
        if value
            .get("error_code")
            .and_then(Value::as_str)
            .is_some_and(|code| code.eq_ignore_ascii_case("no session"))
        {
            return Err(ExpiredSession.into());
        }
        bail!("TRASSIR rejected the request");
    }
    ensure!(
        value.get("success").is_none() || success(value) == Some(true),
        "invalid TRASSIR result indicator"
    );
    Ok(())
}

pub(super) enum RequestError {
    Connect,
    Other(anyhow::Error),
}

pub(super) enum Response {
    Json(Value),
    Jpeg(Vec<u8>),
    Binary(Vec<u8>),
}

impl Response {
    pub(super) async fn from_reqwest(
        request: RequestBuilder,
        limit: usize,
        raw_binary: bool,
    ) -> std::result::Result<Self, RequestError> {
        // A reqwest error can include a credential-bearing URL. Do not attach it as a source.
        let mut res = request.send().await.map_err(|e| {
            if e.is_timeout() {
                RequestError::Other(anyhow!("TRASSIR HTTPS request timed out"))
            } else if e.is_connect() {
                RequestError::Connect
            } else {
                RequestError::Other(anyhow!("TRASSIR HTTPS request failed"))
            }
        })?;
        let is_jpeg = Self::validate_head(
            res.status().as_u16(),
            res.content_length(),
            res.headers()
                .get(header::CONTENT_TYPE)
                .and_then(|x| x.to_str().ok()),
            limit,
        )
        .map_err(RequestError::Other)?;
        let mut bytes = Vec::new();
        while let Some(chunk) = res
            .chunk()
            .await
            .map_err(|_| RequestError::Other(anyhow!("could not read TRASSIR response")))?
        {
            if chunk.len() > limit - bytes.len() {
                return Err(RequestError::Other(anyhow!(
                    "TRASSIR response exceeds size limit"
                )));
            }
            bytes.extend_from_slice(&chunk);
        }
        Self::decode(is_jpeg, raw_binary, bytes).map_err(RequestError::Other)
    }

    pub(super) async fn from_hyper(
        res: hyper::Response<Incoming>,
        limit: usize,
        raw_binary: bool,
    ) -> Result<Self> {
        let content_length = res
            .headers()
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok());
        let content_type = res
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|x| x.to_str().ok());
        let is_jpeg =
            Self::validate_head(res.status().as_u16(), content_length, content_type, limit)?;
        let mut body = res.into_body();
        let mut bytes = Vec::new();
        while let Some(frame) = body.frame().await {
            let frame = frame.map_err(|_| anyhow!("could not read TRASSIR response"))?;
            if let Ok(chunk) = frame.into_data() {
                ensure!(
                    chunk.len() <= limit - bytes.len(),
                    "TRASSIR response exceeds size limit"
                );
                bytes.extend_from_slice(&chunk);
            }
        }
        Self::decode(is_jpeg, raw_binary, bytes)
    }

    fn validate_head(
        status: u16,
        content_length: Option<u64>,
        content_type: Option<&str>,
        limit: usize,
    ) -> Result<bool> {
        if !(200..300).contains(&status) {
            bail!("TRASSIR returned HTTP {status}");
        }
        ensure!(
            content_length.is_none_or(|n| n <= limit as u64),
            "TRASSIR response exceeds size limit"
        );
        Ok(content_type
            .and_then(|x| x.split(';').next())
            .is_some_and(|x| x.trim().eq_ignore_ascii_case("image/jpeg")))
    }

    fn decode(is_jpeg: bool, raw_binary: bool, bytes: Vec<u8>) -> Result<Self> {
        if raw_binary {
            if bytes.starts_with(b"{") {
                if let Ok(value) = serde_json::from_slice::<Value>(&bytes) {
                    check_envelope(&value)?;
                }
            }
            return Ok(Self::Binary(bytes));
        }
        if is_jpeg && bytes.starts_with(&[0xff, 0xd8, 0xff]) && bytes.ends_with(&[0xff, 0xd9]) {
            return Ok(Self::Jpeg(bytes));
        }
        let value: Value = serde_json::from_slice(&bytes)
            .map_err(|_| anyhow!("invalid TRASSIR response format"))?;
        check_envelope(&value)?;
        Ok(Self::Json(value))
    }

    pub(super) fn json(self) -> Result<Value> {
        match self {
            Self::Json(value) => Ok(value),
            _ => bail!("expected a TRASSIR JSON response"),
        }
    }

    pub(super) fn jpeg(self) -> Result<Vec<u8>> {
        match self {
            Self::Jpeg(bytes) => Ok(bytes),
            _ => bail!("expected a TRASSIR JPEG frame"),
        }
    }

    pub(super) fn binary(self) -> Result<Vec<u8>> {
        match self {
            Self::Binary(bytes) => Ok(bytes),
            _ => bail!("expected a TRASSIR binary export"),
        }
    }
}

pub(super) fn health(value: Value) -> Result<Value> {
    let known = [
        "disks",
        "database",
        "channels_total",
        "channels_online",
        "uptime",
        "cpu_load",
        "network",
        "automation",
        "disks_stat_main_days",
        "disks_stat_priv_days",
        "disks_stat_subs_days",
    ];
    let mut map = serde_json::Map::new();
    for key in known {
        if let Some(v) = value.get(key) {
            ensure!(
                v.is_number()
                    || v.as_str()
                        .is_some_and(|s| s.parse::<f64>().is_ok_and(f64::is_finite)),
                "invalid TRASSIR health indicator"
            );
            map.insert(key.to_owned(), v.clone());
        }
    }
    ensure!(!map.is_empty(), "missing TRASSIR health indicators");
    Ok(Value::Object(map))
}

fn rows(value: Value, id_fields: &[&str], fields: &[&str]) -> Result<Vec<Value>> {
    let Value::Array(items) = value else {
        bail!("expected a TRASSIR record list")
    };
    let mut result = Vec::with_capacity(items.len());
    for item in items {
        let Value::Object(mut record) = item else {
            bail!("invalid TRASSIR record")
        };
        ensure!(
            id_fields.iter().all(|key| record
                .get(*key)
                .and_then(Value::as_str)
                .is_some_and(|s| !s.is_empty())),
            "invalid TRASSIR record"
        );
        record.retain(|k, v| {
            fields.contains(&k.as_str()) && (v.is_string() || v.is_number() || v.is_boolean())
        });
        result.push(Value::Object(record));
    }
    Ok(result)
}

pub(super) fn objects(value: Value) -> Result<Vec<Value>> {
    rows(
        value,
        &["guid", "class"],
        &["guid", "name", "class", "parent"],
    )
}
pub(super) fn channels(value: Value) -> Result<Vec<Value>> {
    let Value::Object(mut envelope) = value else {
        bail!("invalid TRASSIR channel response")
    };
    let items = envelope
        .remove("channels")
        .ok_or_else(|| anyhow!("missing TRASSIR channel list"))?;
    const FIELDS: &[&str] = &[
        "guid",
        "name",
        "rights",
        "codec",
        "have_mainstream",
        "have_substream",
        "have_ptz",
        "have_hardware_archive",
        "fish_eye",
        "have_voice_comm",
        "aspect_ratio",
        "flip",
        "rotate",
        "server_guid",
        "server_name",
    ];
    let mut channels = rows(items, &["guid"], FIELDS)?;
    for channel in &mut channels {
        if let Some(fields) = channel.as_object_mut() {
            // The list that contains the row establishes whether the channel is local.
            fields.remove("server_guid");
        }
    }
    if let Some(remote) = envelope.remove("remote_channels") {
        channels.extend(rows(remote, &["guid", "server_guid"], FIELDS)?);
    }
    Ok(channels)
}
pub(super) fn events(value: Value) -> Result<Vec<Value>> {
    let events = rows(
        value,
        &["type"],
        &[
            "timestamp",
            "type",
            "origin",
            "username",
            "ip_address",
            "server_address",
            "under_username",
        ],
    )?;
    ensure!(events.len() <= 100, "invalid TRASSIR recent events count");
    Ok(events)
}

pub(super) fn valid_timestamp(value: &str) -> bool {
    let bytes = value.as_bytes();
    if value == "0" || ([10, 16].contains(&bytes.len()) && bytes.iter().all(u8::is_ascii_digit)) {
        return true;
    }
    let separators: &[(usize, &[u8])] = match bytes.len() {
        15 => &[(8, b"T-")],
        19 => &[(4, b"-"), (7, b"-"), (10, b" T"), (13, b":"), (16, b":")],
        _ => return false,
    };
    bytes.iter().enumerate().all(
        |(index, b)| match separators.iter().find(|(i, _)| *i == index) {
            Some((_, allowed)) => allowed.contains(b),
            None => b.is_ascii_digit(),
        },
    )
}

#[cfg(test)]
mod projection_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn remote_channel_identity_survives_projection() {
        let items = channels(json!({
            "channels": [{"guid":"a", "name":"Local", "password":"private"}],
            "remote_channels": [{"guid":"a","server_guid":"r","name":"Remote","custom_field":"internal"}],
            "zombies": [{"guid":"removed"}]
        })).unwrap();
        assert_eq!(
            items,
            [
                json!({"guid":"a","name":"Local"}),
                json!({"guid":"a","server_guid":"r","name":"Remote"})
            ]
        );
        assert!(channels(json!({"channels":[], "remote_channels":[{"guid":"orphan"}]})).is_err());
    }

    #[test]
    fn projected_records_exclude_unexpected_fields_and_nested_objects() {
        let projected = objects(json!([{"guid":"node", "class":"Server", "name":"Office", "sid":"hidden", "parent":{"secret":1}}])).unwrap();
        assert_eq!(
            projected,
            [json!({"guid":"node","class":"Server","name":"Office"})]
        );
        let projected = events(
            json!([{"type":"Motion Start","origin":"ch","timestamp":"1","internal":"private"}]),
        )
        .unwrap();
        assert_eq!(
            projected,
            [json!({"type":"Motion Start","origin":"ch","timestamp":"1"})]
        );
    }
}
