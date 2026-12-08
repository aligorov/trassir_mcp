use crate::{
    admin::{record_audit, require_writer, ApiError, Panel, Principal, DB_UNAVAILABLE},
    config::{ConfigDb, ServerConfig},
    policy::generate_mcp_token,
    telegram::mask_bot_token,
    trassir::utc_now_rfc3339,
};
use anyhow::{ensure, Context, Result};
use axum::{
    extract::{rejection::JsonRejection, State},
    http::{StatusCode, Uri},
    Extension, Json,
};
use reqwest::Certificate;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};

pub const CONFIG_BUNDLE_FORMAT: &str = "trassir_mcp.config.v1";
pub const CONFIG_BUNDLE_VERSION: u32 = 1;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RegistrySettingsBackup {
    pub log_level: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ChannelGrantBackup {
    pub operation: String,
    #[serde(default)]
    pub source_server_guid: Option<String>,
    pub resource_guid: String,
}

fn default_screenshot_profile() -> String {
    "dssl_query".to_owned()
}

fn default_true() -> bool {
    true
}

fn default_poll_interval() -> i32 {
    15
}

fn default_priority() -> i32 {
    100
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ServerBackup {
    pub id: String,
    pub name: String,
    pub url: String,
    pub username: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sdk_password: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_pem: Option<String>,
    #[serde(default)]
    pub has_password: bool,
    #[serde(default)]
    pub has_sdk_password: bool,
    #[serde(default)]
    pub has_ca: bool,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_true")]
    pub read_only: bool,
    #[serde(default = "default_screenshot_profile")]
    pub screenshot_profile: String,
    #[serde(default)]
    pub vms_build: Option<String>,
    #[serde(default)]
    pub vms_platform: Option<String>,
    #[serde(default)]
    pub operations: Vec<String>,
    #[serde(default)]
    pub channel_grants: Vec<ChannelGrantBackup>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TelegramSettingsBackup {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bot_token: Option<String>,
    #[serde(default)]
    pub has_bot_token: bool,
    #[serde(default)]
    pub bot_token_hint: Option<String>,
    #[serde(default)]
    pub clear_bot_token: bool,
    #[serde(default)]
    pub default_chat_id: Option<String>,
    #[serde(default)]
    pub default_thread_id: Option<i64>,
    #[serde(default = "default_true")]
    pub notify_on_success: bool,
    #[serde(default = "default_true")]
    pub notify_on_denied: bool,
    #[serde(default = "default_true")]
    pub notify_on_error: bool,
    #[serde(default)]
    pub notify_vms_events: bool,
    #[serde(default)]
    pub vms_event_types: Vec<String>,
    #[serde(default = "default_poll_interval")]
    pub vms_poll_interval_secs: i32,
    #[serde(default)]
    pub vms_thread_id: Option<i64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TelegramRuleBackup {
    #[serde(default)]
    pub id: Option<String>,
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub match_kind: String,
    #[serde(default)]
    pub categories: Vec<String>,
    #[serde(default)]
    pub operations: Vec<String>,
    #[serde(default)]
    pub match_servers: Vec<String>,
    #[serde(default)]
    pub match_tokens: Vec<String>,
    #[serde(default = "default_true")]
    pub include_success: bool,
    #[serde(default = "default_true")]
    pub include_denied: bool,
    #[serde(default = "default_true")]
    pub include_errors: bool,
    #[serde(default)]
    pub chat_id: Option<String>,
    #[serde(default)]
    pub thread_id: Option<i64>,
    #[serde(default = "default_priority")]
    pub priority: i32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TelegramBackup {
    pub settings: TelegramSettingsBackup,
    #[serde(default)]
    pub rules: Vec<TelegramRuleBackup>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TokenBackup {
    #[serde(default)]
    pub id: Option<String>,
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub token_prefix: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_digest_hex: Option<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub read_only: bool,
    #[serde(default)]
    pub all_servers: bool,
    #[serde(default)]
    pub allowed_servers: Vec<String>,
    #[serde(default)]
    pub all_operations: bool,
    #[serde(default)]
    pub allowed_operations: Vec<String>,
    #[serde(default)]
    pub expires_at: Option<String>,
    #[serde(default)]
    pub created_by: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ConfigBundle {
    pub format: String,
    pub version: u32,
    pub exported_at: String,
    #[serde(default)]
    pub includes_secrets: bool,
    pub registry_settings: RegistrySettingsBackup,
    #[serde(default)]
    pub servers: Vec<ServerBackup>,
    pub telegram: TelegramBackup,
    #[serde(default)]
    pub mcp_tokens: Vec<TokenBackup>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImportConfigRequest {
    #[serde(default = "default_import_mode")]
    pub mode: String,
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default)]
    pub recreate_missing_tokens: bool,
    pub bundle: ConfigBundle,
}

fn default_import_mode() -> String {
    "merge".to_owned()
}

#[derive(Debug, Serialize)]
pub struct CreatedTokenSecret {
    pub id: String,
    pub name: String,
    pub token: String,
    pub token_prefix: String,
}

#[derive(Debug, Serialize)]
pub struct ImportSummary {
    pub ok: bool,
    pub mode: String,
    pub dry_run: bool,
    pub servers_created: usize,
    pub servers_updated: usize,
    pub tokens_created: usize,
    pub tokens_updated: usize,
    pub tokens_skipped: usize,
    pub telegram_settings_updated: bool,
    pub telegram_rules_created: usize,
    pub telegram_rules_updated: usize,
    pub created_tokens: Vec<CreatedTokenSecret>,
    pub warnings: Vec<String>,
}

fn decode_hex_32(hex: &str) -> Result<[u8; 32]> {
    let trimmed = hex.trim();
    ensure!(
        trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()),
        "Некорректный формат 256-битного digest токена в hex"
    );
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&trimmed[i * 2..i * 2 + 2], 16)
            .context("Некорректный hex в token_digest_hex")?;
    }
    Ok(out)
}

pub async fn export_bundle(db: &ConfigDb, include_secrets: bool) -> Result<ConfigBundle> {
    let client = db
        .connect(crate::admin::ROLE)
        .await
        .context("Не удалось подключиться к PostgreSQL")?;

    let log_level: String = client
        .query_one("SELECT mcp_admin.get_registry_log_level()", &[])
        .await?
        .try_get(0)?;

    let server_rows = client
        .query(
            "SELECT * FROM mcp_admin.export_servers($1)",
            &[&include_secrets],
        )
        .await?;
    let mut servers = Vec::with_capacity(server_rows.len());
    for row in server_rows {
        let grants_raw: String = row.try_get("channel_grants")?;
        let channel_grants: Vec<ChannelGrantBackup> =
            serde_json::from_str(&grants_raw).unwrap_or_default();
        servers.push(ServerBackup {
            id: row.try_get("id")?,
            name: row.try_get("name")?,
            url: ServerConfig::normalize_origin(row.try_get("url")?)?,
            username: row.try_get("username")?,
            password: row.try_get("password")?,
            sdk_password: row.try_get("sdk_password")?,
            ca_pem: row.try_get("ca_pem")?,
            has_password: row.try_get("has_password")?,
            has_sdk_password: row.try_get("has_sdk_password")?,
            has_ca: row.try_get("has_ca")?,
            enabled: row.try_get("enabled")?,
            read_only: row.try_get("read_only")?,
            screenshot_profile: row.try_get("screenshot_profile")?,
            vms_build: row.try_get("vms_build")?,
            vms_platform: row.try_get("vms_platform")?,
            operations: row.try_get("operations")?,
            channel_grants,
        });
    }

    let tg_row = client
        .query_one("SELECT * FROM mcp_admin.get_telegram_settings()", &[])
        .await?;
    let bot_token = if include_secrets {
        let sec_row = client
            .query_one("SELECT bot_token FROM mcp_admin.telegram_bot_secret()", &[])
            .await?;
        sec_row.try_get::<_, Option<String>>("bot_token")?
    } else {
        None
    };
    let tg_settings = TelegramSettingsBackup {
        enabled: tg_row.try_get("enabled")?,
        bot_token,
        has_bot_token: tg_row.try_get("has_bot_token")?,
        bot_token_hint: tg_row.try_get("bot_token_hint")?,
        clear_bot_token: false,
        default_chat_id: tg_row.try_get("default_chat_id")?,
        default_thread_id: tg_row.try_get("default_thread_id")?,
        notify_on_success: tg_row.try_get("notify_on_success")?,
        notify_on_denied: tg_row.try_get("notify_on_denied")?,
        notify_on_error: tg_row.try_get("notify_on_error")?,
        notify_vms_events: tg_row.try_get("notify_vms_events")?,
        vms_event_types: tg_row.try_get("vms_event_types")?,
        vms_poll_interval_secs: tg_row.try_get("vms_poll_interval_secs")?,
        vms_thread_id: tg_row.try_get("vms_thread_id")?,
    };

    let rule_rows = client
        .query("SELECT * FROM mcp_admin.list_telegram_rules()", &[])
        .await?;
    let mut rules = Vec::with_capacity(rule_rows.len());
    for r in rule_rows {
        rules.push(TelegramRuleBackup {
            id: Some(r.try_get("id")?),
            name: r.try_get("name")?,
            enabled: r.try_get("enabled")?,
            match_kind: r.try_get("match_kind")?,
            categories: r.try_get("categories")?,
            operations: r.try_get("operations")?,
            match_servers: r.try_get("match_servers")?,
            match_tokens: r.try_get("match_tokens")?,
            include_success: r.try_get("include_success")?,
            include_denied: r.try_get("include_denied")?,
            include_errors: r.try_get("include_errors")?,
            chat_id: r.try_get("chat_id")?,
            thread_id: r.try_get("thread_id")?,
            priority: r.try_get("priority")?,
        });
    }

    let tok_rows = client
        .query(
            "SELECT * FROM mcp_admin.export_tokens($1)",
            &[&include_secrets],
        )
        .await?;
    let mut mcp_tokens = Vec::with_capacity(tok_rows.len());
    for t in tok_rows {
        mcp_tokens.push(TokenBackup {
            id: Some(t.try_get("id")?),
            name: t.try_get("name")?,
            description: t.try_get("description")?,
            token_prefix: Some(t.try_get("token_prefix")?),
            token_digest_hex: t.try_get("token_digest_hex")?,
            enabled: t.try_get("enabled")?,
            read_only: t.try_get("read_only")?,
            all_servers: t.try_get("all_servers")?,
            allowed_servers: t.try_get("allowed_servers")?,
            all_operations: t.try_get("all_operations")?,
            allowed_operations: t.try_get("allowed_operations")?,
            expires_at: t.try_get("expires_at")?,
            created_by: Some(t.try_get("created_by")?),
        });
    }

    Ok(ConfigBundle {
        format: CONFIG_BUNDLE_FORMAT.to_owned(),
        version: CONFIG_BUNDLE_VERSION,
        exported_at: utc_now_rfc3339(),
        includes_secrets: include_secrets,
        registry_settings: RegistrySettingsBackup { log_level },
        servers,
        telegram: TelegramBackup {
            settings: tg_settings,
            rules,
        },
        mcp_tokens,
    })
}

pub async fn import_bundle(
    db: &ConfigDb,
    req: ImportConfigRequest,
    actor: &str,
) -> Result<ImportSummary> {
    ensure!(
        req.bundle.format == CONFIG_BUNDLE_FORMAT && req.bundle.version == CONFIG_BUNDLE_VERSION,
        "Неподдерживаемый формат файла: ожидается '{}' версии {}",
        CONFIG_BUNDLE_FORMAT,
        CONFIG_BUNDLE_VERSION
    );
    ensure!(
        matches!(req.mode.as_str(), "merge" | "replace"),
        "Неверный режим импорта: допустимы 'merge' или 'replace'"
    );
    ensure!(
        matches!(
            req.bundle.registry_settings.log_level.as_str(),
            "error" | "warn" | "info" | "debug" | "trace"
        ),
        "Некорректный log_level в registry_settings"
    );
    let replace = req.mode == "replace";

    let mut client = db
        .connect(crate::admin::ROLE)
        .await
        .context("Не удалось подключиться к PostgreSQL")?;
    let tx = client.transaction().await?;

    let known_ops: HashSet<String> = tx
        .query("SELECT operation FROM mcp_admin.all_operations()", &[])
        .await?
        .into_iter()
        .map(|r| r.get::<_, String>(0))
        .collect();

    if replace {
        tx.execute("SELECT mcp_admin.clear_registry_for_replace()", &[])
            .await?;
    }

    let existing_servers: HashSet<String> = tx
        .query("SELECT id FROM mcp_admin.list_servers()", &[])
        .await?
        .into_iter()
        .map(|r| r.get::<_, String>(0))
        .collect();

    let mut existing_tokens_by_name: HashMap<String, String> = HashMap::new();
    let mut existing_token_ids: HashSet<String> = HashSet::new();
    for r in tx
        .query("SELECT id, name FROM mcp_admin.list_tokens()", &[])
        .await?
    {
        let id: String = r.get("id");
        let name: String = r.get("name");
        existing_token_ids.insert(id.clone());
        existing_tokens_by_name.insert(name, id);
    }

    let mut existing_rules_by_key: HashMap<(String, String), String> = HashMap::new();
    for r in tx
        .query(
            "SELECT id, name, match_kind FROM mcp_admin.list_telegram_rules()",
            &[],
        )
        .await?
    {
        existing_rules_by_key.insert((r.get("name"), r.get("match_kind")), r.get("id"));
    }

    tx.execute(
        "SELECT mcp_admin.set_registry_log_level($1)",
        &[&req.bundle.registry_settings.log_level],
    )
    .await?;

    let mut summary = ImportSummary {
        ok: true,
        mode: req.mode.clone(),
        dry_run: req.dry_run,
        servers_created: 0,
        servers_updated: 0,
        tokens_created: 0,
        tokens_updated: 0,
        tokens_skipped: 0,
        telegram_settings_updated: false,
        telegram_rules_created: 0,
        telegram_rules_updated: 0,
        created_tokens: Vec::new(),
        warnings: Vec::new(),
    };

    for srv in &req.bundle.servers {
        let url = ServerConfig::normalize_origin(srv.url.trim())
            .with_context(|| format!("Некорректный HTTPS-адрес у сервера '{}'", srv.id))?;
        if let Some(pem) = srv.ca_pem.as_deref().filter(|p| !p.is_empty()) {
            let valid_reqwest =
                Certificate::from_pem_bundle(pem.as_bytes()).is_ok_and(|b| !b.is_empty());
            let valid_openssl =
                openssl::x509::X509::stack_from_pem(pem.as_bytes()).is_ok_and(|c| !c.is_empty());
            ensure!(
                valid_reqwest && valid_openssl,
                "Некорректный PEM-сертификат CA у сервера '{}'",
                srv.id
            );
        }
        let create = !existing_servers.contains(&srv.id);
        if create && srv.password.as_deref().is_none_or(|p| p.is_empty()) {
            anyhow::bail!(
                "Для нового сервера '{}' отсутствует пароль (экспортируйте настройки с секретами или укажите password в JSON).",
                srv.id
            );
        }

        let mut ops = Vec::with_capacity(srv.operations.len());
        for op in &srv.operations {
            if known_ops.contains(op) {
                if !ops.contains(op) {
                    ops.push(op.clone());
                }
            } else {
                summary.warnings.push(format!(
                    "Сервер '{}': пропущена неизвестная операция '{op}'.",
                    srv.id
                ));
            }
        }

        tx.execute(
            "SELECT mcp_admin.upsert_server($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)",
            &[
                &create,
                &srv.id,
                &srv.name,
                &url,
                &srv.username,
                &srv.password,
                &srv.sdk_password,
                &srv.ca_pem,
                &srv.enabled,
                &srv.read_only,
                &srv.screenshot_profile,
                &srv.vms_build,
                &srv.vms_platform,
                &Some(ops),
            ],
        )
        .await
        .with_context(|| format!("Ошибка сохранения сервера '{}'", srv.id))?;

        let grants_json = serde_json::to_string(&srv.channel_grants)?;
        tx.execute(
            "SELECT mcp_admin.set_server_channel_grants($1, $2)",
            &[&srv.id, &grants_json],
        )
        .await?;

        if create {
            summary.servers_created += 1;
        } else {
            summary.servers_updated += 1;
        }
    }

    let mut token_id_map: HashMap<String, String> = HashMap::new();
    for tok in &req.bundle.mcp_tokens {
        let mut ops = Vec::with_capacity(tok.allowed_operations.len());
        for op in &tok.allowed_operations {
            if known_ops.contains(op) {
                if !ops.contains(op) {
                    ops.push(op.clone());
                }
            } else {
                summary.warnings.push(format!(
                    "Токен '{}': пропущена неизвестная операция '{op}'.",
                    tok.name
                ));
            }
        }

        let existing_id = tok
            .id
            .as_ref()
            .filter(|id| existing_token_ids.contains(*id))
            .cloned()
            .or_else(|| existing_tokens_by_name.get(&tok.name).cloned());
        let digest_bytes = match tok.token_digest_hex.as_deref() {
            Some(hex) => Some(decode_hex_32(hex)?),
            None => None,
        };

        match (existing_id, digest_bytes) {
            (Some(eid), maybe_digest) => {
                tx.execute(
                    "SELECT mcp_admin.update_token($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)",
                    &[
                        &eid,
                        &tok.name,
                        &tok.description,
                        &tok.enabled,
                        &tok.read_only,
                        &tok.all_servers,
                        &tok.allowed_servers,
                        &tok.all_operations,
                        &ops,
                        &tok.expires_at,
                    ],
                )
                .await
                .with_context(|| format!("Ошибка обновления токена '{}'", tok.name))?;
                if let (Some(dig), Some(prefix)) = (maybe_digest, tok.token_prefix.as_deref()) {
                    tx.execute(
                        "SELECT mcp_admin.restore_token_secret($1,$2,$3)",
                        &[&eid, &prefix, &dig.to_vec()],
                    )
                    .await?;
                }
                if let Some(ref old_id) = tok.id {
                    token_id_map.insert(old_id.clone(), eid);
                }
                summary.tokens_updated += 1;
            }
            (None, Some(dig)) => {
                let prefix = tok
                    .token_prefix
                    .clone()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| "tmcp_restored...".to_owned());
                let created_by = tok.created_by.as_deref().unwrap_or(actor);
                let new_id: String = tx
                    .query_one(
                        "SELECT mcp_admin.create_token_with_id($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)",
                        &[
                            &tok.id,
                            &tok.name,
                            &tok.description,
                            &prefix,
                            &dig.to_vec(),
                            &tok.enabled,
                            &tok.read_only,
                            &tok.all_servers,
                            &tok.allowed_servers,
                            &tok.all_operations,
                            &ops,
                            &tok.expires_at,
                            &created_by,
                        ],
                    )
                    .await
                    .with_context(|| format!("Ошибка импорта токена '{}'", tok.name))?
                    .try_get(0)?;
                if let Some(ref old_id) = tok.id {
                    token_id_map.insert(old_id.clone(), new_id);
                }
                summary.tokens_created += 1;
            }
            (None, None) => {
                if req.recreate_missing_tokens {
                    let (raw_token, prefix, dig) = generate_mcp_token()?;
                    let created_by = tok.created_by.as_deref().unwrap_or(actor);
                    let new_id: String = tx
                        .query_one(
                            "SELECT mcp_admin.create_token_with_id($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)",
                            &[
                                &tok.id,
                                &tok.name,
                                &tok.description,
                                &prefix,
                                &dig.to_vec(),
                                &tok.enabled,
                                &tok.read_only,
                                &tok.all_servers,
                                &tok.allowed_servers,
                                &tok.all_operations,
                                &ops,
                                &tok.expires_at,
                                &created_by,
                            ],
                        )
                        .await
                        .with_context(|| format!("Ошибка создания токена '{}'", tok.name))?
                        .try_get(0)?;
                    if let Some(ref old_id) = tok.id {
                        token_id_map.insert(old_id.clone(), new_id.clone());
                    }
                    summary.tokens_created += 1;
                    if req.dry_run {
                        summary.warnings.push(format!(
                            "Dry-run: для токена '{}' будет выпущен новый секрет tmcp_...",
                            tok.name
                        ));
                    } else {
                        summary.created_tokens.push(CreatedTokenSecret {
                            id: new_id,
                            name: tok.name.clone(),
                            token: raw_token,
                            token_prefix: prefix,
                        });
                    }
                } else {
                    summary.tokens_skipped += 1;
                    summary.warnings.push(format!(
                        "Токен '{}' пропущен (экспорт без секрета; включите перевыпуск токенов или экспортируйте с секретами).",
                        tok.name
                    ));
                }
            }
        }
    }

    let tgs = &req.bundle.telegram.settings;
    let new_bot_token = tgs
        .bot_token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let hint = new_bot_token.as_deref().map(mask_bot_token);
    tx.execute(
        "SELECT mcp_admin.save_telegram_settings($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)",
        &[
            &tgs.enabled,
            &new_bot_token,
            &hint,
            &tgs.clear_bot_token,
            &tgs.default_chat_id,
            &tgs.default_thread_id,
            &tgs.notify_on_success,
            &tgs.notify_on_denied,
            &tgs.notify_on_error,
            &tgs.notify_vms_events,
            &tgs.vms_event_types,
            &tgs.vms_poll_interval_secs,
            &tgs.vms_thread_id,
        ],
    )
    .await
    .context("Ошибка импорта настроек Telegram")?;
    summary.telegram_settings_updated = true;

    for rule in &req.bundle.telegram.rules {
        let mut ops = Vec::with_capacity(rule.operations.len());
        for op in &rule.operations {
            if known_ops.contains(op) {
                ops.push(op.clone());
            }
        }
        let mut remapped_tokens = Vec::new();
        for tid in &rule.match_tokens {
            if let Some(mapped) = token_id_map.get(tid) {
                remapped_tokens.push(mapped.clone());
            } else if existing_tokens_by_name.values().any(|id| id == tid) {
                remapped_tokens.push(tid.clone());
            }
        }
        let matched_rule_id = existing_rules_by_key
            .get(&(rule.name.clone(), rule.match_kind.clone()))
            .cloned();
        let is_update = matched_rule_id.is_some();
        tx.execute(
            "SELECT mcp_admin.upsert_telegram_rule($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)",
            &[
                &matched_rule_id,
                &rule.name,
                &rule.enabled,
                &rule.match_kind,
                &rule.categories,
                &ops,
                &rule.match_servers,
                &remapped_tokens,
                &rule.include_success,
                &rule.include_denied,
                &rule.include_errors,
                &rule.chat_id,
                &rule.thread_id,
                &rule.priority,
            ],
        )
        .await
        .with_context(|| format!("Ошибка импорта правила Telegram '{}'", rule.name))?;

        if is_update {
            summary.telegram_rules_updated += 1;
        } else {
            summary.telegram_rules_created += 1;
        }
    }

    if req.dry_run {
        tx.rollback().await?;
    } else {
        tx.commit().await?;
    }

    Ok(summary)
}

fn query_flag(uri: &Uri, name: &str) -> bool {
    uri.query().is_some_and(|q| {
        q.split('&').any(|pair| {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            k == name && matches!(v, "true" | "1" | "yes")
        })
    })
}

pub async fn http_export_config(
    State(panel): State<Panel>,
    Extension(principal): Extension<Principal>,
    uri: Uri,
) -> Result<Json<Value>, ApiError> {
    require_writer(&principal)?;
    let include_secrets = query_flag(&uri, "include_secrets");
    let bundle = export_bundle(&panel.db, include_secrets)
        .await
        .map_err(|_| DB_UNAVAILABLE)?;
    record_audit(
        &panel.db,
        &principal.username,
        "backup",
        "export",
        if include_secrets {
            "with_secrets"
        } else {
            "redacted"
        },
        "ok",
        &format!("servers={}", bundle.servers.len()),
    )
    .await;
    let val = serde_json::to_value(bundle).map_err(|_| DB_UNAVAILABLE)?;
    Ok(Json(val))
}

pub async fn http_import_config(
    State(panel): State<Panel>,
    Extension(principal): Extension<Principal>,
    body: Result<Json<ImportConfigRequest>, JsonRejection>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    if let Err(err) = require_writer(&principal) {
        return Err((err.0, Json(json!({ "error": err.1 }))));
    }
    let Json(input) = body.map_err(|rejection| {
        (
            rejection.status(),
            Json(json!({
                "error": format!("Некорректный JSON импорта: {}", rejection.body_text())
            })),
        )
    })?;
    let summary = import_bundle(&panel.db, input, &principal.username)
        .await
        .map_err(|err| {
            (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": err.to_string() })),
            )
        })?;
    record_audit(
        &panel.db,
        &principal.username,
        "backup",
        if summary.dry_run {
            "import_dry_run"
        } else {
            "import_apply"
        },
        &summary.mode,
        "ok",
        &format!(
            "servers=+{}/~{}, tokens=+{}/~{}/-{}",
            summary.servers_created,
            summary.servers_updated,
            summary.tokens_created,
            summary.tokens_updated,
            summary.tokens_skipped
        ),
    )
    .await;
    Ok(Json(
        serde_json::to_value(summary).unwrap_or_else(|_| json!({ "ok": true })),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_roundtrip_accepts_64_chars_and_rejects_bad_lengths() {
        let hex = "0123456789abcdef".repeat(4);
        let bytes = decode_hex_32(&hex).unwrap();
        assert_eq!(bytes[0], 0x01);
        assert_eq!(bytes[31], 0xef);
        assert!(decode_hex_32("abcd").is_err());
        assert!(decode_hex_32(&"zz".repeat(32)).is_err());
    }
}
