use crate::policy::Operation;
use anyhow::{anyhow, ensure, Result};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::HashSet;
use std::time::Duration;
use tokio::sync::mpsc;

const TELEGRAM_API_BASE: &str = "https://api.telegram.org";
const TELEGRAM_TIMEOUT: Duration = Duration::from_secs(8);
const TELEGRAM_PHOTO_TIMEOUT: Duration = Duration::from_secs(15);
const NOTIFY_QUEUE_CAPACITY: usize = 256;
const TELEGRAM_MAX_MESSAGE_CHARS: usize = 4096;
const TELEGRAM_MAX_CAPTION_CHARS: usize = 1024;
const TELEGRAM_MAX_RETRY_AFTER_SECS: u64 = 15;

#[derive(Clone, Default, PartialEq, Eq)]
pub struct TelegramSettings {
    pub enabled: bool,
    pub bot_token: Option<String>,
    pub bot_token_hint: Option<String>,
    pub default_chat_id: Option<String>,
    pub default_thread_id: Option<i64>,
    pub notify_on_success: bool,
    pub notify_on_denied: bool,
    pub notify_on_error: bool,
    pub notify_vms_events: bool,
    pub vms_event_types: Vec<String>,
    pub vms_poll_interval_secs: i32,
    pub vms_thread_id: Option<i64>,
}

impl std::fmt::Debug for TelegramSettings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TelegramSettings")
            .field("enabled", &self.enabled)
            .field("has_bot_token", &self.bot_token.is_some())
            .field("bot_token_hint", &self.bot_token_hint)
            .field("default_chat_id", &self.default_chat_id)
            .field("default_thread_id", &self.default_thread_id)
            .field("notify_on_success", &self.notify_on_success)
            .field("notify_on_denied", &self.notify_on_denied)
            .field("notify_on_error", &self.notify_on_error)
            .field("notify_vms_events", &self.notify_vms_events)
            .field("vms_event_types", &self.vms_event_types)
            .field("vms_poll_interval_secs", &self.vms_poll_interval_secs)
            .field("vms_thread_id", &self.vms_thread_id)
            .finish()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelegramRule {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub match_kind: String,
    pub categories: Vec<String>,
    pub operations: Vec<String>,
    pub match_servers: Vec<String>,
    pub match_tokens: Vec<String>,
    pub include_success: bool,
    pub include_denied: bool,
    pub include_errors: bool,
    pub chat_id: Option<String>,
    pub thread_id: Option<i64>,
    pub priority: i32,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TelegramConfig {
    pub settings: TelegramSettings,
    pub rules: Vec<TelegramRule>,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct TelegramTarget {
    pub chat_id: String,
    pub thread_id: Option<i64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ActionOutcome {
    Ok,
    Denied,
    Error,
}

#[derive(Clone, Debug)]
pub struct McpActionEvent {
    pub token_id: Option<String>,
    pub caller_label: String,
    pub transport: &'static str,
    pub tool_name: String,
    pub operation: Option<Operation>,
    pub server_id: Option<String>,
    pub target_summary: String,
    pub outcome: ActionOutcome,
    pub detail: String,
    pub duration_ms: u64,
}

pub fn mask_bot_token(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some((prefix, secret)) = trimmed.split_once(':') {
        let tail: String = secret
            .chars()
            .rev()
            .take(4)
            .collect::<String>()
            .chars()
            .rev()
            .collect();
        return format!("{prefix}:***{tail}");
    }
    let head: String = trimmed.chars().take(6).collect();
    format!("{head}***")
}

impl TelegramSettings {
    fn allows_outcome(&self, outcome: ActionOutcome) -> bool {
        match outcome {
            ActionOutcome::Ok => self.notify_on_success,
            ActionOutcome::Denied => self.notify_on_denied,
            ActionOutcome::Error => self.notify_on_error,
        }
    }
}

impl TelegramConfig {
    pub fn resolve_targets(&self, event: &McpActionEvent) -> Vec<TelegramTarget> {
        if !self.settings.enabled || self.settings.bot_token.is_none() {
            return Vec::new();
        }
        let active_rules: Vec<&TelegramRule> = self.rules.iter().filter(|r| r.enabled).collect();
        if active_rules.is_empty() {
            if !self.settings.allows_outcome(event.outcome) {
                return Vec::new();
            }
            if let Some(chat_id) = self
                .settings
                .default_chat_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                return vec![TelegramTarget {
                    chat_id: chat_id.to_owned(),
                    thread_id: self.settings.default_thread_id,
                }];
            }
            return Vec::new();
        }

        let mut out = Vec::new();
        let mut seen = HashSet::new();
        for rule in active_rules {
            if !rule_matches(rule, event) {
                continue;
            }
            let Some(chat_id) = rule
                .chat_id
                .as_deref()
                .or(self.settings.default_chat_id.as_deref())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                continue;
            };
            let thread_id = match rule.thread_id {
                Some(0) => None,
                Some(id) => Some(id),
                None => self.settings.default_thread_id,
            };
            let target = TelegramTarget {
                chat_id: chat_id.to_owned(),
                thread_id,
            };
            if seen.insert(target.clone()) {
                out.push(target);
            }
        }
        out
    }
}

fn rule_matches(rule: &TelegramRule, event: &McpActionEvent) -> bool {
    let outcome_ok = match event.outcome {
        ActionOutcome::Ok => rule.include_success,
        ActionOutcome::Denied => rule.include_denied,
        ActionOutcome::Error => rule.include_errors,
    };
    if !outcome_ok {
        return false;
    }
    if !rule.match_servers.is_empty() {
        let Some(ref srv) = event.server_id else {
            return false;
        };
        if !rule.match_servers.iter().any(|s| s == srv) {
            return false;
        }
    }
    if !rule.match_tokens.is_empty() {
        let Some(ref tok) = event.token_id else {
            return false;
        };
        if !rule.match_tokens.iter().any(|t| t == tok) {
            return false;
        }
    }
    match rule.match_kind.as_str() {
        "all" => true,
        "writes" => event.operation.is_some_and(|op| op.is_write()),
        "reads" => event.operation.is_some_and(|op| !op.is_write()),
        "denied" => matches!(event.outcome, ActionOutcome::Denied),
        "error" => matches!(event.outcome, ActionOutcome::Error),
        "category" => event
            .operation
            .is_some_and(|op| rule.categories.iter().any(|c| c == op.meta().category)),
        "operation" => {
            event
                .operation
                .is_some_and(|op| rule.operations.iter().any(|o| o == op.grant_name()))
                || rule.operations.iter().any(|o| o == &event.tool_name)
        }
        _ => false,
    }
}

pub fn escape_html(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            c if !c.is_control() || c == '\n' => out.push(c),
            _ => {}
        }
    }
    out
}

pub fn extract_safe_action_context(args: Option<&Map<String, Value>>) -> (Option<String>, String) {
    let Some(map) = args else {
        return (None, String::new());
    };
    let server_id = map
        .get("server_id")
        .or_else(|| map.get("source_server_id"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    const SAFE_KEYS: &[&str] = &[
        "target_server_id",
        "channel_guid",
        "device_guid",
        "source_device_guid",
        "username",
        "name",
        "user_id",
        "group_id",
        "script_guid",
        "object_guid",
        "method",
        "path",
        "command",
        "action",
        "query",
        "filename",
    ];
    let mut parts = Vec::new();
    for &k in SAFE_KEYS {
        let Some(v) = map.get(k) else {
            continue;
        };
        let formatted = match v {
            Value::String(s) if !s.trim().is_empty() => {
                let s = s.trim();
                if s.chars().count() > 48 {
                    let prefix: String = s.chars().take(48).collect();
                    format!("{prefix}…")
                } else {
                    s.to_owned()
                }
            }
            Value::Number(n) => n.to_string(),
            Value::Bool(b) => b.to_string(),
            _ => continue,
        };
        parts.push(format!("{k}={formatted}"));
        if parts.len() >= 4 {
            break;
        }
    }
    (server_id, parts.join(", "))
}

pub fn format_mcp_message(event: &McpActionEvent) -> String {
    let (badge, state_label) = match event.outcome {
        ActionOutcome::Ok => ("✅", "Выполнено"),
        ActionOutcome::Denied => ("⛔", "Отказ в доступе"),
        ActionOutcome::Error => ("⚠️", "Ошибка"),
    };
    let title = event
        .operation
        .map(|op| op.meta().title_ru)
        .unwrap_or(&event.tool_name);
    let mut lines = vec![format!(
        "{badge} <b>MCP: {}</b> (<code>{}</code>)",
        escape_html(title),
        escape_html(&event.tool_name)
    )];
    lines.push(format!(
        "<b>Статус:</b> {state_label} ({} мс)",
        event.duration_ms
    ));
    lines.push(format!(
        "<b>Клиент:</b> {} · <code>{}</code>",
        escape_html(&event.caller_label),
        escape_html(event.transport)
    ));
    if let Some(ref srv) = event.server_id {
        lines.push(format!("<b>Сервер:</b> <code>{}</code>", escape_html(srv)));
    }
    if !event.target_summary.is_empty() {
        lines.push(format!(
            "<b>Параметры:</b> <code>{}</code>",
            escape_html(&event.target_summary)
        ));
    }
    if !event.detail.is_empty() {
        let detail_clipped: String = event.detail.chars().take(280).collect();
        lines.push(format!("<b>Детали:</b> {}", escape_html(&detail_clipped)));
    }
    lines.join("\n")
}

pub fn format_vms_event_message(
    server_id: &str,
    server_name: &str,
    ev_type: &str,
    origin: Option<&str>,
    username: Option<&str>,
    ip_address: Option<&str>,
    timestamp: Option<&str>,
) -> String {
    let mut lines = vec![format!(
        "🚨 <b>Событие TRASSIR:</b> <code>{}</code>",
        escape_html(ev_type)
    )];
    lines.push(format!(
        "<b>Сервер:</b> {} (<code>{}</code>)",
        escape_html(server_name),
        escape_html(server_id)
    ));
    if let Some(u) = username.filter(|s| !s.is_empty()) {
        lines.push(format!(
            "<b>Пользователь:</b> <code>{}</code>",
            escape_html(u)
        ));
    }
    if let Some(ip) = ip_address.filter(|s| !s.is_empty()) {
        lines.push(format!("<b>IP-адрес:</b> <code>{}</code>", escape_html(ip)));
    }
    if let Some(o) = origin.filter(|s| !s.is_empty()) {
        lines.push(format!("<b>Объект:</b> <code>{}</code>", escape_html(o)));
    }
    if let Some(ts) = timestamp.filter(|s| !s.is_empty()) {
        lines.push(format!(
            "<b>Время VMS:</b> <code>{}</code>",
            escape_html(ts)
        ));
    }
    lines.join("\n")
}

pub fn truncate_telegram_html(html: &str, max_chars: usize) -> String {
    if html.chars().count() <= max_chars {
        return html.to_string();
    }
    let suffix = "\n…";
    let reserve = 32usize;
    let budget = max_chars.saturating_sub(reserve).max(16);
    let mut out = String::with_capacity(html.len().min(max_chars * 4));
    for (kept_lines, line) in html.split('\n').enumerate() {
        let next_chars = if kept_lines == 0 {
            line.chars().count()
        } else {
            out.chars().count() + 1 + line.chars().count()
        };
        if next_chars > budget {
            break;
        }
        if kept_lines > 0 {
            out.push('\n');
        }
        out.push_str(line);
    }
    if out.is_empty() {
        for (taken, (idx, _ch)) in html.char_indices().enumerate() {
            if taken >= budget {
                out.push_str(&html[..idx]);
                break;
            }
        }
        if let Some(lt) = out.rfind('<') {
            if !out[lt..].contains('>') {
                out.truncate(lt);
            }
        }
        if let Some(amp) = out.rfind('&') {
            if !out[amp..].contains(';') {
                out.truncate(amp);
            }
        }
    }
    out.push_str(suffix);
    for tag in ["pre", "code", "b", "i"] {
        let open = format!("<{tag}>");
        let close = format!("</{tag}>");
        let opens = out.matches(&open).count();
        let closes = out.matches(&close).count();
        for _ in closes..opens {
            if out.chars().count() + close.chars().count() <= max_chars {
                out.push_str(&close);
            }
        }
    }
    out
}

pub fn build_telegram_client() -> Result<Client> {
    Client::builder()
        .https_only(true)
        .timeout(TELEGRAM_PHOTO_TIMEOUT)
        .connect_timeout(Duration::from_secs(5))
        .build()
        .map_err(|_| anyhow!("Не удалось инициализировать HTTPS-клиент Telegram"))
}

fn validate_telegram_target<'a>(
    bot_token: &'a str,
    chat_id: &'a str,
) -> Result<(&'a str, &'a str)> {
    let trimmed_token = bot_token.trim();
    ensure!(
        !trimmed_token.is_empty()
            && !trimmed_token
                .chars()
                .any(|c| c.is_control() || c.is_whitespace()),
        "Токен Telegram-бота не задан или содержит недопустимые символы"
    );
    let trimmed_chat = chat_id.trim();
    ensure!(
        !trimmed_chat.is_empty(),
        "Не указан chat_id группы или канала Telegram"
    );
    Ok((trimmed_token, trimmed_chat))
}

async fn post_telegram_with_429_retry<F>(build_req: F) -> Result<()>
where
    F: Fn() -> reqwest::RequestBuilder,
{
    for attempt in 0..=1 {
        let response = build_req()
            .timeout(TELEGRAM_TIMEOUT.max(TELEGRAM_PHOTO_TIMEOUT))
            .send()
            .await
            .map_err(|err| {
                if err.is_timeout() {
                    anyhow!("Telegram API не ответил вовремя")
                } else {
                    anyhow!("Ошибка сети при обращении к Telegram API")
                }
            })?;
        let status = response.status();
        let retry_header = response
            .headers()
            .get(reqwest::header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<u64>().ok());
        let body: Value = response
            .json()
            .await
            .unwrap_or_else(|_| json!({"ok": false}));
        let ok = body.get("ok").and_then(Value::as_bool).unwrap_or(false);
        if status.is_success() && ok {
            return Ok(());
        }
        if status.as_u16() == 429 && attempt == 0 {
            let retry_after = body
                .get("parameters")
                .and_then(|p| p.get("retry_after"))
                .and_then(Value::as_u64)
                .or(retry_header)
                .unwrap_or(2)
                .clamp(1, TELEGRAM_MAX_RETRY_AFTER_SECS);
            tokio::time::sleep(Duration::from_secs(retry_after)).await;
            continue;
        }
        let desc = body
            .get("description")
            .and_then(Value::as_str)
            .unwrap_or("Telegram отклонил запрос");
        return Err(anyhow!("Telegram API ({}): {desc}", status.as_u16()));
    }
    Err(anyhow!("Telegram API отклонил запрос после повтора"))
}

pub async fn send_telegram_message(
    client: &Client,
    bot_token: &str,
    chat_id: &str,
    thread_id: Option<i64>,
    html_text: &str,
) -> Result<()> {
    send_telegram_message_with_base(
        client,
        TELEGRAM_API_BASE,
        bot_token,
        chat_id,
        thread_id,
        html_text,
    )
    .await
}

pub async fn send_telegram_message_with_base(
    client: &Client,
    api_base: &str,
    bot_token: &str,
    chat_id: &str,
    thread_id: Option<i64>,
    html_text: &str,
) -> Result<()> {
    let (trimmed_token, trimmed_chat) = validate_telegram_target(bot_token, chat_id)?;
    let url = format!(
        "{}/bot{trimmed_token}/sendMessage",
        api_base.trim_end_matches('/')
    );
    let safe_text = truncate_telegram_html(html_text, TELEGRAM_MAX_MESSAGE_CHARS);
    let mut payload = serde_json::Map::new();
    payload.insert("chat_id".into(), json!(trimmed_chat));
    payload.insert("text".into(), json!(safe_text));
    payload.insert("parse_mode".into(), json!("HTML"));
    payload.insert("disable_web_page_preview".into(), json!(true));
    if let Some(tid) = thread_id.filter(|&id| id > 0) {
        payload.insert("message_thread_id".into(), json!(tid));
    }
    let body = Value::Object(payload);
    post_telegram_with_429_retry(|| client.post(&url).json(&body)).await
}

pub async fn send_telegram_photo(
    client: &Client,
    bot_token: &str,
    chat_id: &str,
    thread_id: Option<i64>,
    jpeg_bytes: &[u8],
    caption_html: &str,
) -> Result<()> {
    send_telegram_photo_with_base(
        client,
        TELEGRAM_API_BASE,
        bot_token,
        chat_id,
        thread_id,
        jpeg_bytes,
        caption_html,
    )
    .await
}

fn build_photo_multipart(
    boundary: &str,
    chat_id: &str,
    thread_id: Option<i64>,
    caption_html: &str,
    jpeg_bytes: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(jpeg_bytes.len() + caption_html.len() + 512);
    let push_field = |buf: &mut Vec<u8>, name: &str, value: &str| {
        buf.extend_from_slice(b"--");
        buf.extend_from_slice(boundary.as_bytes());
        buf.extend_from_slice(b"\r\nContent-Disposition: form-data; name=\"");
        buf.extend_from_slice(name.as_bytes());
        buf.extend_from_slice(b"\"\r\n\r\n");
        buf.extend_from_slice(value.as_bytes());
        buf.extend_from_slice(b"\r\n");
    };
    push_field(&mut out, "chat_id", chat_id);
    push_field(&mut out, "caption", caption_html);
    push_field(&mut out, "parse_mode", "HTML");
    if let Some(tid) = thread_id.filter(|&id| id > 0) {
        push_field(&mut out, "message_thread_id", &tid.to_string());
    }
    out.extend_from_slice(b"--");
    out.extend_from_slice(boundary.as_bytes());
    out.extend_from_slice(
        b"\r\nContent-Disposition: form-data; name=\"photo\"; filename=\"snapshot.jpg\"\r\nContent-Type: image/jpeg\r\n\r\n",
    );
    out.extend_from_slice(jpeg_bytes);
    out.extend_from_slice(b"\r\n--");
    out.extend_from_slice(boundary.as_bytes());
    out.extend_from_slice(b"--\r\n");
    out
}

pub async fn send_telegram_photo_with_base(
    client: &Client,
    api_base: &str,
    bot_token: &str,
    chat_id: &str,
    thread_id: Option<i64>,
    jpeg_bytes: &[u8],
    caption_html: &str,
) -> Result<()> {
    let (trimmed_token, trimmed_chat) = validate_telegram_target(bot_token, chat_id)?;
    ensure!(
        !jpeg_bytes.is_empty(),
        "Пустой снимок для отправки в Telegram"
    );
    let mut rnd = [0u8; 8];
    let _ = getrandom::fill(&mut rnd);
    let mut hex = String::with_capacity(16);
    for b in rnd {
        hex.push_str(&format!("{b:02x}"));
    }
    let boundary = format!("----trassir-mcp-{hex}");
    let content_type = format!("multipart/form-data; boundary={boundary}");
    let safe_caption = truncate_telegram_html(caption_html, TELEGRAM_MAX_CAPTION_CHARS);
    let body = build_photo_multipart(
        &boundary,
        trimmed_chat,
        thread_id,
        &safe_caption,
        jpeg_bytes,
    );
    let url = format!(
        "{}/bot{trimmed_token}/sendPhoto",
        api_base.trim_end_matches('/')
    );
    post_telegram_with_429_retry(|| {
        client
            .post(&url)
            .header(reqwest::header::CONTENT_TYPE, &content_type)
            .body(body.clone())
    })
    .await
}

#[derive(Clone)]
pub struct TelegramNotifier {
    tx: mpsc::Sender<McpActionEvent>,
}

impl TelegramNotifier {
    pub fn spawn(registry: crate::registry::Registry) -> Self {
        let (tx, mut rx) = mpsc::channel::<McpActionEvent>(NOTIFY_QUEUE_CAPACITY);
        let client = build_telegram_client().ok();
        tokio::spawn(async move {
            let Some(client) = client else {
                tracing::error!("cannot initialize HTTPS client for Telegram notifications");
                return;
            };
            while let Some(event) = rx.recv().await {
                let config = match registry.load_telegram().await {
                    Ok(cfg) => cfg,
                    Err(err) => {
                        tracing::warn!(error = %err, "failed to load Telegram config");
                        continue;
                    }
                };
                let targets = config.resolve_targets(&event);
                if targets.is_empty() {
                    continue;
                }
                let Some(token) = config.settings.bot_token.as_deref() else {
                    continue;
                };
                let text = format_mcp_message(&event);
                for target in targets {
                    if let Err(err) = send_telegram_message(
                        &client,
                        token,
                        &target.chat_id,
                        target.thread_id,
                        &text,
                    )
                    .await
                    {
                        tracing::warn!(
                            chat_id = %target.chat_id,
                            thread_id = ?target.thread_id,
                            error = %err,
                            "Telegram delivery failed"
                        );
                    }
                }
            }
        });
        Self { tx }
    }

    pub fn notify(&self, event: McpActionEvent) {
        if let Err(err) = self.tx.try_send(event) {
            tracing::debug!(error = %err, "Telegram notification queue dropped event");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn sample_settings() -> TelegramSettings {
        TelegramSettings {
            enabled: true,
            bot_token: Some("123456:ABC-DEF".into()),
            bot_token_hint: Some("123456:***EF".into()),
            default_chat_id: Some("-100111222333".into()),
            default_thread_id: Some(10),
            notify_on_success: true,
            notify_on_denied: true,
            notify_on_error: true,
            ..Default::default()
        }
    }

    #[test]
    fn fallback_uses_default_chat_and_thread_when_no_rules() {
        let cfg = TelegramConfig {
            settings: sample_settings(),
            rules: Vec::new(),
        };
        let ev = McpActionEvent {
            token_id: None,
            caller_label: "stdio".into(),
            transport: "stdio",
            tool_name: "user_create".into(),
            operation: Some(Operation::CreateUser),
            server_id: Some("dom25".into()),
            target_summary: "username=alice".into(),
            outcome: ActionOutcome::Ok,
            detail: String::new(),
            duration_ms: 15,
        };
        assert_eq!(
            cfg.resolve_targets(&ev),
            vec![TelegramTarget {
                chat_id: "-100111222333".into(),
                thread_id: Some(10)
            }]
        );
    }

    #[test]
    fn rule_matching_routes_writes_and_denials_to_distinct_topics() {
        let cfg = TelegramConfig {
            settings: sample_settings(),
            rules: vec![
                TelegramRule {
                    id: "r1".into(),
                    name: "Пользователи".into(),
                    enabled: true,
                    match_kind: "category".into(),
                    categories: vec!["users".into()],
                    operations: vec![],
                    match_servers: vec![],
                    match_tokens: vec![],
                    include_success: true,
                    include_denied: false,
                    include_errors: true,
                    chat_id: None,
                    thread_id: Some(55),
                    priority: 10,
                },
                TelegramRule {
                    id: "r2".into(),
                    name: "Отказы".into(),
                    enabled: true,
                    match_kind: "denied".into(),
                    categories: vec![],
                    operations: vec![],
                    match_servers: vec![],
                    match_tokens: vec![],
                    include_success: false,
                    include_denied: true,
                    include_errors: false,
                    chat_id: Some("-100999".into()),
                    thread_id: Some(0), // root chat without thread
                    priority: 20,
                },
            ],
        };
        let ok_user = McpActionEvent {
            token_id: Some("tok1".into()),
            caller_label: "Токен: Ops".into(),
            transport: "http",
            tool_name: "user_create".into(),
            operation: Some(Operation::CreateUser),
            server_id: Some("dom25".into()),
            target_summary: "username=bob".into(),
            outcome: ActionOutcome::Ok,
            detail: String::new(),
            duration_ms: 33,
        };
        assert_eq!(
            cfg.resolve_targets(&ok_user),
            vec![TelegramTarget {
                chat_id: "-100111222333".into(),
                thread_id: Some(55)
            }]
        );

        let denied_ev = McpActionEvent {
            outcome: ActionOutcome::Denied,
            detail: "Операция недоступна".into(),
            ..ok_user
        };
        assert_eq!(
            cfg.resolve_targets(&denied_ev),
            vec![TelegramTarget {
                chat_id: "-100999".into(),
                thread_id: None
            }]
        );
    }

    #[tokio::test]
    async fn send_telegram_message_posts_thread_id_and_never_leaks_token_on_error() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let mut captured = Vec::new();
            for (status, body) in [
                ("200 OK", r#"{"ok":true}"#),
                (
                    "400 Bad Request",
                    r#"{"ok":false,"description":"Bad Request: chat not found"}"#,
                ),
            ] {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut raw = Vec::new();
                let mut tmp = [0u8; 1024];
                loop {
                    let n = sock.read(&mut tmp).await.unwrap();
                    if n == 0 {
                        break;
                    }
                    raw.extend_from_slice(&tmp[..n]);
                    let s = String::from_utf8_lossy(&raw);
                    if s.contains("\r\n\r\n") && s.contains('}') {
                        break;
                    }
                }
                captured.push(String::from_utf8_lossy(&raw).to_string());
                let reply = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                sock.write_all(reply.as_bytes()).await.unwrap();
                sock.shutdown().await.unwrap();
            }
            captured
        });

        let client = Client::new();
        let base = format!("http://{addr}");
        let secret = "999888:SUPERSECRET";
        send_telegram_message_with_base(&client, &base, secret, "-100123", Some(42), "<b>hi</b>")
            .await
            .unwrap();
        let err = send_telegram_message_with_base(&client, &base, secret, "-100000", None, "test")
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("chat not found"));
        assert!(!err.contains(secret));

        let reqs = server.await.unwrap();
        assert!(reqs[0].contains("POST /bot999888:SUPERSECRET/sendMessage"));
        assert!(reqs[0].contains("\"message_thread_id\":42"));
        assert!(reqs[0].contains("\"chat_id\":\"-100123\""));
    }

    #[tokio::test]
    async fn send_telegram_retries_once_on_429_and_sends_photo() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let mut paths = Vec::new();
            for (status, body) in [
                (
                    "429 Too Many Requests",
                    r#"{"ok":false,"description":"Too Many Requests","parameters":{"retry_after":1}}"#,
                ),
                ("200 OK", r#"{"ok":true}"#),
                ("200 OK", r#"{"ok":true}"#),
            ] {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut raw = Vec::new();
                let mut tmp = [0u8; 2048];
                loop {
                    let n = sock.read(&mut tmp).await.unwrap();
                    if n == 0 {
                        break;
                    }
                    raw.extend_from_slice(&tmp[..n]);
                    if let Some(hdr_end) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        let hdr = String::from_utf8_lossy(&raw[..hdr_end]);
                        let content_len = hdr
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.eq_ignore_ascii_case("content-length")
                                    .then(|| v.trim().parse::<usize>().ok())
                                    .flatten()
                            })
                            .unwrap_or(0);
                        if raw.len() >= hdr_end + 4 + content_len {
                            break;
                        }
                    }
                }
                let req_str = String::from_utf8_lossy(&raw).to_string();
                let first_line = req_str.lines().next().unwrap_or("").to_string();
                paths.push(first_line);
                let reply = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                sock.write_all(reply.as_bytes()).await.unwrap();
                sock.shutdown().await.unwrap();
            }
            paths
        });

        let client = Client::new();
        let base = format!("http://{addr}");
        send_telegram_message_with_base(&client, &base, "111:SECRET", "-100", None, "hello")
            .await
            .unwrap();
        send_telegram_photo_with_base(
            &client,
            &base,
            "111:SECRET",
            "-100",
            Some(9),
            &[0xff, 0xd8, 0xff, 0xe0],
            "<b>snap</b>",
        )
        .await
        .unwrap();

        let paths = server.await.unwrap();
        assert_eq!(paths.len(), 3);
        assert!(paths[0].contains("/sendMessage"));
        assert!(paths[1].contains("/sendMessage"));
        assert!(paths[2].contains("/sendPhoto"));
    }
}
