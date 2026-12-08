use super::{wire, Identity, Node};
use anyhow::{anyhow, ensure, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use hyper::http::Method;
use openssl::sha::sha256;
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;
use tokio::time::sleep;

const MAX_JIT_DURATION_SECS: u64 = 1800;
const MAX_INLINE_EXPORT_BYTES: usize = 2 * 1024 * 1024;
const MAX_PTZ_HOLD_MS: u64 = 2000;

struct WebserverPorts {
    videoserver_port: u16,
    rtsp_port: u16,
    http_port: u16,
}

pub struct StreamUrlParams {
    pub channel_guid: String,
    pub container: String,
    pub stream: String,
    pub quality: Option<u8>,
    pub framerate: Option<u32>,
    pub hw: Option<bool>,
}

pub struct ArchiveCommandParams {
    pub channel_guid: Option<String>,
    pub token: Option<String>,
    pub stream: String,
    pub command: String,
    pub start: Option<String>,
    pub stop: Option<String>,
    pub speed: Option<u8>,
    pub timestamp: Option<String>,
    pub direction: Option<i8>,
}

pub struct LocalExportParams {
    pub channel_guid: String,
    pub start_time: String,
    pub end_time: String,
    pub filename: String,
    pub options: Option<Value>,
}

pub struct JitExportParams {
    pub resource_guid: String,
    pub start_ts: u64,
    pub end_ts: u64,
    pub is_hardware: bool,
    pub prefer_substream: bool,
    pub include_base64: bool,
}

pub struct PtzControlParams {
    pub channel_guid: String,
    pub command: String,
    pub speed: Option<i8>,
    pub speed_x: Option<i8>,
    pub speed_y: Option<i8>,
    pub pan: Option<f64>,
    pub tilt: Option<f64>,
    pub zoom: Option<f64>,
    pub preset: Option<u32>,
    pub hold_ms: Option<u64>,
}

fn validate_guid<'a>(raw: &'a str, label: &str) -> Result<&'a str> {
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

fn validate_timestamp(raw: &str, label: &str) -> Result<String> {
    let s = raw.trim();
    ensure!(
        !s.is_empty()
            && s.len() <= 32
            && s.bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b'-' | b'_' | b':' | b'T' | b' ')),
        "invalid TRASSIR {label}"
    );
    Ok(s.to_owned())
}

fn validate_export_filename(raw: &str) -> Result<&str> {
    let s = raw.trim();
    ensure!(
        !s.is_empty()
            && s.len() <= 128
            && !s.contains("..")
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')),
        "invalid export filename: specify a single safe basename without path separators"
    );
    Ok(s)
}

fn parse_port(val: Option<&Value>) -> Option<u16> {
    match val? {
        Value::Number(n) => n.as_u64().and_then(|v| u16::try_from(v).ok()),
        Value::String(s) => s.trim().parse::<u16>().ok(),
        _ => None,
    }
    .filter(|p| *p > 0)
}

async fn webserver_ports(node: &Arc<Node>) -> WebserverPorts {
    let key = "webserver_ports".to_owned();
    let n = Arc::clone(node);
    if let Ok((val, _)) = node
        .json_cache
        .get_or_try_load(
            key,
            super::TTL_STATIC,
            false,
            |_| 64,
            move || {
                let n = Arc::clone(&n);
                async move {
                    let read_port = |key: &'static str, default: u16| {
                        let n = Arc::clone(&n);
                        async move {
                            n.read_path_segments(&["settings", "webserver", key])
                                .await
                                .ok()
                                .and_then(|v| parse_port(v.get("value")))
                                .unwrap_or(default)
                        }
                    };
                    let default_http = n.base.port_or_known_default().unwrap_or(8080);
                    let videoserver_port = read_port("videoserver_port", 555).await;
                    let rtsp_port = read_port("rtsp_port", 554).await;
                    let http_port = read_port("http_port", default_http).await;
                    Ok(json!({
                        "videoserver_port": videoserver_port,
                        "rtsp_port": rtsp_port,
                        "http_port": http_port,
                    }))
                }
            },
        )
        .await
    {
        let default_http = node.base.port_or_known_default().unwrap_or(8080);
        return WebserverPorts {
            videoserver_port: val
                .get("videoserver_port")
                .and_then(Value::as_u64)
                .and_then(|v| u16::try_from(v).ok())
                .unwrap_or(555),
            rtsp_port: val
                .get("rtsp_port")
                .and_then(Value::as_u64)
                .and_then(|v| u16::try_from(v).ok())
                .unwrap_or(554),
            http_port: val
                .get("http_port")
                .and_then(Value::as_u64)
                .and_then(|v| u16::try_from(v).ok())
                .unwrap_or(default_http),
        };
    }
    let default_http = node.base.port_or_known_default().unwrap_or(8080);
    WebserverPorts {
        videoserver_port: 555,
        rtsp_port: 554,
        http_port: default_http,
    }
}

async fn request_video_token(
    node: &Node,
    channel_guid: &str,
    container: &str,
    stream: &str,
    extra_query: &[(&str, &str)],
) -> Result<String> {
    let mut query: Vec<(&str, &str)> = Vec::with_capacity(3 + extra_query.len());
    query.push(("channel", channel_guid));
    query.push(("container", container));
    query.push(("stream", stream));
    query.extend_from_slice(extra_query);

    let body = node
        .call_json(Identity::User, Method::GET, &["get_video"], &query, None)
        .await?;
    ensure!(
        wire::success(&body) != Some(false),
        "TRASSIR rejected get_video request"
    );
    let token = body
        .get("token")
        .and_then(Value::as_str)
        .filter(|t| {
            !t.is_empty()
                && t.len() <= 256
                && t.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        })
        .ok_or_else(|| anyhow!("TRASSIR returned an invalid video stream token"))?;
    Ok(token.to_owned())
}

fn formatted_host(node: &Node) -> Result<String> {
    let host = node
        .base
        .host_str()
        .ok_or_else(|| anyhow!("invalid TRASSIR server URL"))?;
    Ok(if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_owned()
    })
}

pub(super) async fn channel_stream_url(node: Arc<Node>, params: StreamUrlParams) -> Result<Value> {
    let channel_guid = validate_guid(&params.channel_guid, "channel_guid")?;
    let container = params.container.as_str();
    let stream = params.stream.as_str();
    ensure!(
        matches!(
            container,
            "rtsp" | "hls" | "mjpeg" | "flv" | "jpeg" | "custom"
        ),
        "container must be one of: rtsp, hls, mjpeg, flv, jpeg, custom"
    );
    ensure!(
        matches!(stream, "main" | "sub" | "archive_main" | "archive_sub"),
        "stream must be one of: main, sub, archive_main, archive_sub"
    );

    let quality_str = params
        .quality
        .map(|q| {
            ensure!(q <= 100, "quality must be between 0 and 100");
            Ok::<_, anyhow::Error>(q.to_string())
        })
        .transpose()?;
    let framerate_str = params
        .framerate
        .map(|f| {
            ensure!(f <= 60_000, "framerate must be between 0 and 60000 ms");
            Ok::<_, anyhow::Error>(f.to_string())
        })
        .transpose()?;

    let mut extra = Vec::new();
    if let Some(ref q) = quality_str {
        extra.push(("quality", q.as_str()));
    }
    if let Some(ref f) = framerate_str {
        extra.push(("framerate", f.as_str()));
    }
    if let Some(hw_flag) = params.hw {
        extra.push(("hw", if hw_flag { "true" } else { "false" }));
    }

    let ports = webserver_ports(&node).await;
    let token = request_video_token(&node, channel_guid, container, stream, &extra).await?;
    let host = formatted_host(&node)?;

    let primary_url = match container {
        "rtsp" => format!("rtsp://{host}:{}/{token}", ports.videoserver_port),
        "hls" => format!("https://{host}:{}/hls/{token}/master.m3u8", ports.http_port),
        "custom" => format!(
            "http://{host}:{}/media/{token}?stream=audio&container=ogg&channels=2&bitrate=64000&samplerate=44100",
            ports.videoserver_port
        ),
        _ => format!("http://{host}:{}/{token}", ports.videoserver_port),
    };

    let mut out = json!({
        "channel_guid": channel_guid,
        "container": container,
        "stream": stream,
        "token": token,
        "url": primary_url,
        "ping_url": format!("http://{host}:{}/{token}?ping", ports.videoserver_port),
        "videoserver_port": ports.videoserver_port,
        "rtsp_port": ports.rtsp_port,
        "http_port": ports.http_port,
        "expires_hint_seconds": 10,
    });
    if container == "rtsp" && ports.rtsp_port != ports.videoserver_port {
        out["rtsp_native_port_url"] = json!(format!("rtsp://{host}:{}/{token}", ports.rtsp_port));
    }
    Ok(out)
}

async fn open_archive_token(node: &Arc<Node>, channel_guid: &str, stream: &str) -> Result<String> {
    ensure!(
        matches!(stream, "archive_main" | "archive_sub"),
        "archive stream must be archive_main or archive_sub"
    );
    let ports = webserver_ports(node).await;
    let token = request_video_token(node, channel_guid, "mjpeg", stream, &[]).await?;
    node.activate_stream_token(ports.videoserver_port, &token)
        .await?;
    Ok(token)
}

pub(super) async fn archive_status(
    node: Arc<Node>,
    raw_channel_guid: &str,
    query_type: &str,
    stream: &str,
) -> Result<Value> {
    let channel_guid = validate_guid(raw_channel_guid, "channel_guid")?;
    ensure!(
        matches!(query_type, "calendar" | "timeline" | "state" | "all"),
        "query_type must be one of: calendar, timeline, state, all"
    );

    let token = open_archive_token(&node, channel_guid, stream).await?;
    if query_type != "all" {
        let data = node
            .call_json(
                Identity::User,
                Method::GET,
                &["archive_status"],
                &[("type", query_type)],
                None,
            )
            .await?;
        return Ok(json!({
            "channel_guid": channel_guid,
            "stream": stream,
            "stream_token": token,
            "type": query_type,
            "data": data,
        }));
    }

    let state = node
        .call_json(
            Identity::User,
            Method::GET,
            &["archive_status"],
            &[("type", "state")],
            None,
        )
        .await?;
    let calendar = node
        .call_json(
            Identity::User,
            Method::GET,
            &["archive_status"],
            &[("type", "calendar")],
            None,
        )
        .await?;
    let timeline = node
        .call_json(
            Identity::User,
            Method::GET,
            &["archive_status"],
            &[("type", "timeline")],
            None,
        )
        .await?;
    Ok(json!({
        "channel_guid": channel_guid,
        "stream": stream,
        "stream_token": token,
        "state": state,
        "calendar": calendar,
        "timeline": timeline,
    }))
}

pub(super) async fn archive_playback_control(
    node: Arc<Node>,
    params: ArchiveCommandParams,
) -> Result<Value> {
    ensure!(
        matches!(
            params.command.as_str(),
            "play"
                | "stop"
                | "seek"
                | "next"
                | "prev"
                | "frame_first"
                | "frame_last"
                | "frame_next"
                | "frame_prev"
        ),
        "unsupported archive_command"
    );
    let token = match params.token {
        Some(ref t) => validate_guid(t, "stream token")?.to_owned(),
        None => {
            let ch = params
                .channel_guid
                .as_deref()
                .ok_or_else(|| anyhow!("specify either token or channel_guid"))?;
            let ch = validate_guid(ch, "channel_guid")?;
            open_archive_token(&node, ch, &params.stream).await?
        }
    };

    let start_s = params
        .start
        .as_deref()
        .map(|s| validate_timestamp(s, "start"))
        .transpose()?;
    let stop_s = params
        .stop
        .as_deref()
        .map(|s| validate_timestamp(s, "stop"))
        .transpose()?;
    let ts_s = params
        .timestamp
        .as_deref()
        .map(|s| validate_timestamp(s, "timestamp"))
        .transpose()?;
    let speed_s = params
        .speed
        .map(|v| {
            ensure!(
                (1..=16).contains(&v),
                "archive speed must be between 1 and 16"
            );
            Ok::<_, anyhow::Error>(v.to_string())
        })
        .transpose()?;
    let dir_s = params
        .direction
        .map(|d| {
            ensure!(matches!(d, -1..=1), "direction must be -1, 0, or 1");
            Ok::<_, anyhow::Error>(d.to_string())
        })
        .transpose()?;

    let mut query: Vec<(&str, &str)> = vec![
        ("command", params.command.as_str()),
        ("token", token.as_str()),
    ];
    if let Some(ref s) = start_s {
        query.push(("start", s.as_str()));
    }
    if let Some(ref s) = stop_s {
        query.push(("stop", s.as_str()));
    }
    if let Some(ref s) = speed_s {
        query.push(("speed", s.as_str()));
    }
    if let Some(ref s) = ts_s {
        query.push(("timestamp", s.as_str()));
    }
    if let Some(ref s) = dir_s {
        query.push(("direction", s.as_str()));
    }

    let response = node
        .call_json(
            Identity::User,
            Method::GET,
            &["archive_command"],
            &query,
            None,
        )
        .await?;
    Ok(json!({
        "command": params.command,
        "token": token,
        "response": response,
    }))
}

pub(super) async fn archive_export_local(node: &Node, params: LocalExportParams) -> Result<Value> {
    let channel_guid = validate_guid(&params.channel_guid, "channel_guid")?;
    let start = validate_timestamp(&params.start_time, "start_time")?.replace('T', " ");
    let end = validate_timestamp(&params.end_time, "end_time")?.replace('T', " ");
    let filename = validate_export_filename(&params.filename)?;
    let options_str = params
        .options
        .as_ref()
        .map(|opt| {
            ensure!(opt.is_object(), "export options must be a JSON object");
            serde_json::to_string(opt).map_err(|_| anyhow!("invalid export options JSON"))
        })
        .transpose()?;

    let mut query = vec![
        ("start_time_YYYYMMDD_HHMMSS", start.as_str()),
        ("end_time_YYYYMMDD_HHMMSS", end.as_str()),
        ("filename", filename),
    ];
    if let Some(ref opts) = options_str {
        query.push(("options", opts.as_str()));
    }

    let response = node
        .call_json(
            Identity::Sdk,
            Method::GET,
            &["objects", channel_guid, "export_archive"],
            &query,
            None,
        )
        .await?;
    Ok(json!({
        "channel_guid": channel_guid,
        "filename": filename,
        "start_time": start,
        "end_time": end,
        "response": response,
    }))
}

pub(super) async fn archive_export_tasks(
    node: &Node,
    cancel_task_id: Option<&str>,
) -> Result<Value> {
    if let Some(raw_id) = cancel_task_id {
        ensure!(
            !node.config.read_only,
            "this server is configured as read-only"
        );
        let task_id = validate_guid(raw_id, "task_id")?;
        let cancel_resp = node
            .call_json(
                Identity::User,
                Method::GET,
                &["export_cancel"],
                &[("task_id", task_id)],
                None,
            )
            .await?;
        return Ok(json!({
            "cancelled_task_id": task_id,
            "response": cancel_resp,
        }));
    }
    let tasks = node
        .call_json(Identity::User, Method::GET, &["export_tasks"], &[], None)
        .await?;
    Ok(json!({ "tasks": tasks }))
}

fn to_micros(ts: u64) -> u64 {
    if ts < 100_000_000_000 {
        ts.saturating_mul(1_000_000)
    } else {
        ts
    }
}

pub(super) async fn archive_jit_export(node: &Node, params: JitExportParams) -> Result<Value> {
    let resource_guid = validate_guid(&params.resource_guid, "resource_guid")?;
    ensure!(
        params.start_ts > 0 && params.end_ts > 0,
        "start_ts and end_ts must be positive UNIX timestamps"
    );
    let start_us = to_micros(params.start_ts);
    let end_us = to_micros(params.end_ts);
    ensure!(end_us > start_us, "end_ts must be strictly after start_ts");
    let duration_secs = (end_us - start_us) / 1_000_000;
    ensure!(
        duration_secs <= MAX_JIT_DURATION_SECS,
        "JIT export duration cannot exceed {MAX_JIT_DURATION_SECS} seconds (30 minutes)"
    );

    let payload = json!({
        "resource_guid": resource_guid,
        "start_ts": start_us,
        "end_ts": end_us,
        "is_hardware": i32::from(params.is_hardware),
        "prefer_substream": i32::from(params.prefer_substream),
    })
    .to_string();

    let created = node
        .call_json(
            Identity::User,
            Method::POST,
            &["jit-export-create-task"],
            &[],
            Some(&payload),
        )
        .await?;
    let task_id = created
        .get("task_id")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("TRASSIR JIT export did not return a task_id"))?
        .to_owned();

    let download = node
        .download_binary(
            Identity::User,
            &["jit-export-download"],
            &[("task_id", &task_id)],
        )
        .await;
    let bytes = match download {
        Ok(data) => data,
        Err(err) => {
            let _ = node
                .call_json(
                    Identity::User,
                    Method::GET,
                    &["jit-export-cancel-task"],
                    &[("task_id", &task_id)],
                    None,
                )
                .await;
            return Err(err);
        }
    };

    let digest = sha256(&bytes);
    let mut sha256_hex = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write;
        let _ = write!(&mut sha256_hex, "{byte:02x}");
    }
    let is_mp4 = bytes.len() >= 8 && &bytes[4..8] == b"ftyp";
    let mut result = json!({
        "task_id": task_id,
        "resource_guid": resource_guid,
        "start_ts_us": start_us,
        "end_ts_us": end_us,
        "duration_seconds": duration_secs,
        "content_type": "video/mp4",
        "size_bytes": bytes.len(),
        "sha256": sha256_hex,
        "is_mp4": is_mp4,
    });
    if params.include_base64 {
        if bytes.len() <= MAX_INLINE_EXPORT_BYTES {
            result["data_base64"] = json!(STANDARD.encode(&bytes));
        } else {
            result["base64_omitted_too_large"] = json!(true);
        }
    }
    Ok(result)
}

pub(super) async fn ptz_execute(node: &Node, params: PtzControlParams) -> Result<Value> {
    let channel_guid = validate_guid(&params.channel_guid, "channel_guid")?;
    ensure!(
        matches!(
            params.command.as_str(),
            "turn"
                | "zoom"
                | "focus"
                | "autofocus"
                | "iris"
                | "autoiris"
                | "position_set"
                | "stop"
                | "preset_goto"
                | "preset_save"
                | "preset_delete"
                | "preset_patrol_start"
                | "menu_on"
                | "menu_off"
                | "menu_up"
                | "menu_down"
                | "menu_left"
                | "menu_right"
                | "menu_zoom_in"
                | "menu_zoom_out"
                | "menu_escape"
                | "menu_enter"
        ),
        "unsupported PTZ command"
    );

    if let Some(ms) = params.hold_ms {
        ensure!(
            ms <= MAX_PTZ_HOLD_MS,
            "hold_ms cannot exceed {MAX_PTZ_HOLD_MS} ms"
        );
    }

    let validate_speed = |v: i8, label: &str| -> Result<String> {
        ensure!(
            (-10..=10).contains(&v),
            "{label} must be between -10 and 10"
        );
        Ok(v.to_string())
    };
    let speed_s = params
        .speed
        .map(|v| validate_speed(v, "speed"))
        .transpose()?;
    let sx_s = params
        .speed_x
        .map(|v| validate_speed(v, "speed_x"))
        .transpose()?;
    let sy_s = params
        .speed_y
        .map(|v| validate_speed(v, "speed_y"))
        .transpose()?;
    let pan_s = params
        .pan
        .map(|v| {
            ensure!(v.is_finite(), "pan must be finite");
            Ok::<_, anyhow::Error>(v.to_string())
        })
        .transpose()?;
    let tilt_s = params
        .tilt
        .map(|v| {
            ensure!(v.is_finite(), "tilt must be finite");
            Ok::<_, anyhow::Error>(v.to_string())
        })
        .transpose()?;
    let zoom_s = params
        .zoom
        .map(|v| {
            ensure!(v.is_finite(), "zoom must be finite");
            Ok::<_, anyhow::Error>(v.to_string())
        })
        .transpose()?;
    let preset_s = params.preset.map(|p| p.to_string());

    let mut action_query: Vec<(&str, &str)> = vec![("command", params.command.as_str())];
    if let Some(ref v) = speed_s {
        action_query.push(("speed", v.as_str()));
    }
    if let Some(ref v) = sx_s {
        action_query.push(("speed_x", v.as_str()));
    }
    if let Some(ref v) = sy_s {
        action_query.push(("speed_y", v.as_str()));
    }
    if let Some(ref v) = pan_s {
        action_query.push(("pan", v.as_str()));
    }
    if let Some(ref v) = tilt_s {
        action_query.push(("tilt", v.as_str()));
    }
    if let Some(ref v) = zoom_s {
        action_query.push(("zoom", v.as_str()));
    }
    if let Some(ref v) = preset_s {
        action_query.push(("preset", v.as_str()));
    }

    node.call_json(
        Identity::User,
        Method::GET,
        &["ptz"],
        &[("command", "open"), ("channel", channel_guid)],
        None,
    )
    .await?;

    let action_res = node
        .call_json(Identity::User, Method::GET, &["ptz"], &action_query, None)
        .await;

    if action_res.is_ok() {
        if let Some(ms) = params.hold_ms.filter(|m| *m > 0) {
            sleep(Duration::from_millis(ms)).await;
            let _ = node
                .call_json(
                    Identity::User,
                    Method::GET,
                    &["ptz"],
                    &[("command", "stop")],
                    None,
                )
                .await;
        }
    }

    let _ = node
        .call_json(
            Identity::User,
            Method::GET,
            &["ptz"],
            &[("command", "close")],
            None,
        )
        .await;

    let response = action_res?;
    Ok(json!({
        "channel_guid": channel_guid,
        "command": params.command,
        "response": response,
    }))
}
