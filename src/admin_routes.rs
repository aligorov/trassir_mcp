use crate::{
    admin::{
        database, extract_admin_bearer, generate_session_token, hash_password, record_audit,
        require_superadmin, require_writer, verify_password, AdminRole, ApiError, Panel, Principal,
        DB_UNAVAILABLE, ROLE, SESSION_TOKEN_PREFIX, UNAUTHORIZED,
    },
    config::ServerConfig,
    policy::generate_mcp_token,
    telegram::{
        build_telegram_client, format_vms_event_message, mask_bot_token, send_telegram_message,
        TelegramRule,
    },
    trassir::TrassirManager,
};
use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    routing::{get, patch, post},
    Extension, Json, Router,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::time::Duration;
use tokio::time::{sleep, timeout};
use tokio_postgres::Row;

const SESSION_TTL_SECS: i32 = 43_200;

pub(crate) fn public_routes() -> Router<Panel> {
    Router::new().route("/api/auth/login", post(login))
}

pub(crate) fn protected_routes() -> Router<Panel> {
    Router::new()
        .route("/api/auth/me", get(me))
        .route("/api/auth/logout", post(logout))
        .route("/api/auth/password", post(change_own_password))
        .route("/api/tokens", get(list_tokens).post(create_token))
        .route("/api/tokens/{id}", patch(update_token).delete(delete_token))
        .route("/api/tokens/{id}/rotate", post(rotate_token))
        .route("/api/telegram", get(get_telegram).put(save_telegram))
        .route("/api/telegram/test", post(test_telegram))
        .route("/api/telegram/rules", post(create_telegram_rule))
        .route(
            "/api/telegram/rules/{id}",
            patch(update_telegram_rule).delete(delete_telegram_rule),
        )
        .route(
            "/api/admin-users",
            get(list_admin_users).post(create_admin_user),
        )
        .route(
            "/api/admin-users/{id}",
            patch(update_admin_user).delete(delete_admin_user),
        )
        .route("/api/audit", get(list_audit_events))
}

// --- Auth & Admin Users ----------------------------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LoginInput {
    username: String,
    password: String,
}

async fn login(
    State(panel): State<Panel>,
    Json(input): Json<LoginInput>,
) -> Result<Json<Value>, ApiError> {
    let uname = input.username.trim().to_owned();
    if uname.is_empty() || input.password.is_empty() {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "Введите логин и пароль администратора.",
        ));
    }
    let uname_q = uname.clone();
    let row = database(&panel.db, |client| async move {
        client
            .query_opt(
                "SELECT id, username, display_name, role, password_hash, enabled
                 FROM mcp_admin.get_user_auth($1)",
                &[&uname_q],
            )
            .await
    })
    .await?;

    let Some(row) = row else {
        record_audit(
            &panel.db,
            &uname,
            "auth",
            "login",
            &uname,
            "denied",
            "unknown user",
        )
        .await;
        return Err(UNAUTHORIZED);
    };
    let enabled: bool = row.try_get("enabled").map_err(|_| DB_UNAVAILABLE)?;
    let stored_hash: String = row.try_get("password_hash").map_err(|_| DB_UNAVAILABLE)?;
    if !enabled || !verify_password(&input.password, &stored_hash) {
        record_audit(
            &panel.db,
            &uname,
            "auth",
            "login",
            &uname,
            "denied",
            "invalid password or disabled",
        )
        .await;
        return Err(UNAUTHORIZED);
    }

    let uid: String = row.try_get("id").map_err(|_| DB_UNAVAILABLE)?;
    let username: String = row.try_get("username").map_err(|_| DB_UNAVAILABLE)?;
    let display_name: String = row.try_get("display_name").map_err(|_| DB_UNAVAILABLE)?;
    let role: String = row.try_get("role").map_err(|_| DB_UNAVAILABLE)?;

    let (token, digest_arr) = generate_session_token().map_err(|_| DB_UNAVAILABLE)?;
    let digest = digest_arr.to_vec();
    let uid_save = uid.clone();
    database(&panel.db, |client| async move {
        client
            .execute(
                "SELECT mcp_admin.create_session($1,$2,$3)",
                &[&uid_save, &digest, &SESSION_TTL_SECS],
            )
            .await
    })
    .await?;

    record_audit(
        &panel.db, &username, "auth", "login", &username, "ok", "password",
    )
    .await;
    Ok(Json(json!({
        "token": token,
        "user": Principal {
            id: Some(uid),
            username,
            display_name,
            role,
            auth_type: "session",
        }
    })))
}

async fn me(Extension(principal): Extension<Principal>) -> Json<Value> {
    Json(json!({ "user": principal }))
}

async fn logout(
    State(panel): State<Panel>,
    Extension(principal): Extension<Principal>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    if let Some(tok) = extract_admin_bearer(&headers) {
        if tok.starts_with(SESSION_TOKEN_PREFIX) {
            let digest = Sha256::digest(tok.as_bytes()).to_vec();
            let _ = database(&panel.db, |client| async move {
                client
                    .execute("SELECT mcp_admin.revoke_session($1)", &[&digest])
                    .await
            })
            .await;
        }
    }
    record_audit(
        &panel.db,
        &principal.username,
        "auth",
        "logout",
        "",
        "ok",
        "",
    )
    .await;
    Ok(Json(json!({ "ok": true })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ChangePasswordInput {
    current_password: String,
    new_password: String,
}

async fn change_own_password(
    State(panel): State<Panel>,
    Extension(principal): Extension<Principal>,
    Json(input): Json<ChangePasswordInput>,
) -> Result<Json<Value>, ApiError> {
    let Some(ref uid) = principal.id else {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "Вход выполнен по CLI-токену; смена пароля доступна только для учётной записи.",
        ));
    };
    let uname = principal.username.clone();
    let row = database(&panel.db, |client| async move {
        client
            .query_opt(
                "SELECT password_hash FROM mcp_admin.get_user_auth($1)",
                &[&uname],
            )
            .await
    })
    .await?
    .ok_or(UNAUTHORIZED)?;
    let stored: String = row.try_get("password_hash").map_err(|_| DB_UNAVAILABLE)?;
    if !verify_password(&input.current_password, &stored) {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "Текущий пароль указан неверно.",
        ));
    }
    let next_hash = hash_password(&input.new_password).map_err(|_| {
        ApiError(
            StatusCode::BAD_REQUEST,
            "Новый пароль должен быть длиной от 8 до 256 символов.",
        )
    })?;
    let uid_save = uid.clone();
    database(&panel.db, |client| async move {
        client
            .execute(
                "SELECT mcp_admin.update_own_password($1,$2)",
                &[&uid_save, &next_hash],
            )
            .await
    })
    .await?;
    record_audit(
        &panel.db,
        &principal.username,
        "auth",
        "change_password",
        &principal.username,
        "ok",
        "",
    )
    .await;
    Ok(Json(json!({ "ok": true })))
}

#[derive(Serialize)]
struct AdminUserDto {
    id: String,
    username: String,
    display_name: String,
    role: String,
    enabled: bool,
    created_at: String,
    last_login_at: Option<String>,
}

async fn list_admin_users(
    State(panel): State<Panel>,
    Extension(principal): Extension<Principal>,
) -> Result<Json<Value>, ApiError> {
    require_superadmin(&principal)?;
    let users = database(&panel.db, |client| async move {
        client
            .query("SELECT * FROM mcp_admin.list_users()", &[])
            .await?
            .into_iter()
            .map(|r| {
                Ok(AdminUserDto {
                    id: r.try_get("id")?,
                    username: r.try_get("username")?,
                    display_name: r.try_get("display_name")?,
                    role: r.try_get("role")?,
                    enabled: r.try_get("enabled")?,
                    created_at: r.try_get("created_at")?,
                    last_login_at: r.try_get("last_login_at")?,
                })
            })
            .collect::<Result<Vec<_>, tokio_postgres::Error>>()
    })
    .await?;
    Ok(Json(json!({ "users": users })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AdminUserCreateInput {
    username: String,
    display_name: Option<String>,
    role: String,
    password: String,
    enabled: Option<bool>,
}

async fn create_admin_user(
    State(panel): State<Panel>,
    Extension(principal): Extension<Principal>,
    Json(input): Json<AdminUserCreateInput>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    require_superadmin(&principal)?;
    if AdminRole::parse(&input.role).is_none() {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "Роль должна быть superadmin, admin или viewer.",
        ));
    }
    let pw_hash = hash_password(&input.password).map_err(|_| {
        ApiError(
            StatusCode::BAD_REQUEST,
            "Пароль должен быть длиной от 8 до 256 символов.",
        )
    })?;
    let uname = input.username.trim().to_owned();
    let dname = input.display_name.unwrap_or_else(|| uname.clone());
    let enabled = input.enabled.unwrap_or(true);
    let role = input.role.clone();
    let uname_save = uname.clone();
    let id = database(&panel.db, |client| async move {
        let none_id: Option<String> = None;
        let row = client
            .query_one(
                "SELECT mcp_admin.upsert_user($1,$2,$3,$4,$5,$6)",
                &[&none_id, &uname_save, &dname, &role, &pw_hash, &enabled],
            )
            .await?;
        row.try_get::<_, String>(0)
    })
    .await?;
    record_audit(
        &panel.db,
        &principal.username,
        "admin_users",
        "create",
        &uname,
        "ok",
        &input.role,
    )
    .await;
    Ok((StatusCode::CREATED, Json(json!({ "id": id }))))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AdminUserUpdateInput {
    display_name: Option<String>,
    role: Option<String>,
    password: Option<String>,
    enabled: Option<bool>,
}

async fn update_admin_user(
    State(panel): State<Panel>,
    Extension(principal): Extension<Principal>,
    Path(id): Path<String>,
    Json(input): Json<AdminUserUpdateInput>,
) -> Result<Json<Value>, ApiError> {
    require_superadmin(&principal)?;
    if let Some(ref r) = input.role {
        if AdminRole::parse(r).is_none() {
            return Err(ApiError(
                StatusCode::BAD_REQUEST,
                "Роль должна быть superadmin, admin или viewer.",
            ));
        }
    }
    let pw_hash = match input.password.as_deref().filter(|s| !s.is_empty()) {
        Some(p) => Some(hash_password(p).map_err(|_| {
            ApiError(
                StatusCode::BAD_REQUEST,
                "Пароль должен быть длиной от 8 до 256 символов.",
            )
        })?),
        None => None,
    };
    let uid = id.clone();
    database(&panel.db, |client| async move {
        let placeholder_uname: Option<String> = None;
        client
            .query_one(
                "SELECT mcp_admin.upsert_user($1,$2,$3,$4,$5,$6)",
                &[
                    &uid,
                    &placeholder_uname,
                    &input.display_name,
                    &input.role,
                    &pw_hash,
                    &input.enabled,
                ],
            )
            .await
    })
    .await?;
    record_audit(
        &panel.db,
        &principal.username,
        "admin_users",
        "update",
        &id,
        "ok",
        "",
    )
    .await;
    Ok(Json(json!({ "ok": true })))
}

async fn delete_admin_user(
    State(panel): State<Panel>,
    Extension(principal): Extension<Principal>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    require_superadmin(&principal)?;
    if principal.id.as_deref() == Some(id.as_str()) {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "Нельзя удалить собственную активную учётную запись.",
        ));
    }
    let uid = id.clone();
    database(&panel.db, |client| async move {
        client
            .execute("SELECT mcp_admin.delete_user($1)", &[&uid])
            .await
    })
    .await?;
    record_audit(
        &panel.db,
        &principal.username,
        "admin_users",
        "delete",
        &id,
        "ok",
        "",
    )
    .await;
    Ok(Json(json!({ "deleted": true })))
}

// --- MCP Access Tokens -----------------------------------------------------------------

#[derive(Serialize)]
struct McpTokenDto {
    id: String,
    name: String,
    description: String,
    token_prefix: String,
    enabled: bool,
    read_only: bool,
    all_servers: bool,
    allowed_servers: Vec<String>,
    all_operations: bool,
    allowed_operations: Vec<String>,
    expires_at: Option<String>,
    created_by: String,
    created_at: String,
}

impl McpTokenDto {
    fn read(r: Row) -> Result<Self, tokio_postgres::Error> {
        Ok(Self {
            id: r.try_get("id")?,
            name: r.try_get("name")?,
            description: r.try_get("description")?,
            token_prefix: r.try_get("token_prefix")?,
            enabled: r.try_get("enabled")?,
            read_only: r.try_get("read_only")?,
            all_servers: r.try_get("all_servers")?,
            allowed_servers: r.try_get("allowed_servers")?,
            all_operations: r.try_get("all_operations")?,
            allowed_operations: r.try_get("allowed_operations")?,
            expires_at: r.try_get("expires_at")?,
            created_by: r.try_get("created_by")?,
            created_at: r.try_get("created_at")?,
        })
    }
}

async fn list_tokens(State(panel): State<Panel>) -> Result<Json<Value>, ApiError> {
    let tokens = database(&panel.db, |client| async move {
        client
            .query("SELECT * FROM mcp_admin.list_tokens()", &[])
            .await?
            .into_iter()
            .map(McpTokenDto::read)
            .collect::<Result<Vec<_>, _>>()
    })
    .await?;
    Ok(Json(json!({ "tokens": tokens })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct McpTokenInput {
    name: String,
    description: Option<String>,
    enabled: Option<bool>,
    read_only: Option<bool>,
    all_servers: bool,
    allowed_servers: Option<Vec<String>>,
    all_operations: bool,
    allowed_operations: Option<Vec<String>>,
    expires_at: Option<String>,
}

async fn create_token(
    State(panel): State<Panel>,
    Extension(principal): Extension<Principal>,
    Json(input): Json<McpTokenInput>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    require_writer(&principal)?;
    let (raw_token, prefix, digest_arr) = generate_mcp_token().map_err(|_| DB_UNAVAILABLE)?;
    let digest = digest_arr.to_vec();
    let name = input.name.trim().to_owned();
    let desc = input.description.unwrap_or_default();
    let enabled = input.enabled.unwrap_or(true);
    let read_only = input.read_only.unwrap_or(false);
    let servers = input.allowed_servers.unwrap_or_default();
    let ops = input.allowed_operations.unwrap_or_default();
    let expires_at = input.expires_at;
    let created_by = principal.username.clone();
    let prefix_ret = prefix.clone();
    let name_audit = name.clone();

    let id = database(&panel.db, |client| async move {
        let row = client
            .query_one(
                "SELECT mcp_admin.create_token($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)",
                &[
                    &name,
                    &desc,
                    &prefix,
                    &digest,
                    &enabled,
                    &read_only,
                    &input.all_servers,
                    &servers,
                    &input.all_operations,
                    &ops,
                    &expires_at,
                    &created_by,
                ],
            )
            .await?;
        row.try_get::<_, String>(0)
    })
    .await?;

    record_audit(
        &panel.db,
        &principal.username,
        "tokens",
        "create",
        &name_audit,
        "ok",
        &prefix_ret,
    )
    .await;
    Ok((
        StatusCode::CREATED,
        Json(json!({ "id": id, "token": raw_token, "token_prefix": prefix_ret })),
    ))
}

async fn update_token(
    State(panel): State<Panel>,
    Extension(principal): Extension<Principal>,
    Path(id): Path<String>,
    Json(input): Json<McpTokenInput>,
) -> Result<Json<Value>, ApiError> {
    require_writer(&principal)?;
    let tid = id.clone();
    let name = input.name.trim().to_owned();
    let desc = input.description.unwrap_or_default();
    let enabled = input.enabled.unwrap_or(true);
    let read_only = input.read_only.unwrap_or(false);
    let servers = input.allowed_servers.unwrap_or_default();
    let ops = input.allowed_operations.unwrap_or_default();
    let expires_at = input.expires_at;

    database(&panel.db, |client| async move {
        client
            .execute(
                "SELECT mcp_admin.update_token($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)",
                &[
                    &tid,
                    &name,
                    &desc,
                    &enabled,
                    &read_only,
                    &input.all_servers,
                    &servers,
                    &input.all_operations,
                    &ops,
                    &expires_at,
                ],
            )
            .await
    })
    .await?;
    record_audit(
        &panel.db,
        &principal.username,
        "tokens",
        "update",
        &id,
        "ok",
        "",
    )
    .await;
    Ok(Json(json!({ "ok": true })))
}

async fn rotate_token(
    State(panel): State<Panel>,
    Extension(principal): Extension<Principal>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    require_writer(&principal)?;
    let (raw_token, prefix, digest_arr) = generate_mcp_token().map_err(|_| DB_UNAVAILABLE)?;
    let digest = digest_arr.to_vec();
    let tid = id.clone();
    let prefix_ret = prefix.clone();
    database(&panel.db, |client| async move {
        client
            .execute(
                "SELECT mcp_admin.rotate_token($1,$2,$3)",
                &[&tid, &prefix, &digest],
            )
            .await
    })
    .await?;
    record_audit(
        &panel.db,
        &principal.username,
        "tokens",
        "rotate",
        &id,
        "ok",
        &prefix_ret,
    )
    .await;
    Ok(Json(
        json!({ "id": id, "token": raw_token, "token_prefix": prefix_ret }),
    ))
}

async fn delete_token(
    State(panel): State<Panel>,
    Extension(principal): Extension<Principal>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    require_writer(&principal)?;
    let tid = id.clone();
    database(&panel.db, |client| async move {
        client
            .execute("SELECT mcp_admin.delete_token($1)", &[&tid])
            .await
    })
    .await?;
    record_audit(
        &panel.db,
        &principal.username,
        "tokens",
        "delete",
        &id,
        "ok",
        "",
    )
    .await;
    Ok(Json(json!({ "deleted": true })))
}

// --- Telegram Settings, Rules, Test & Poller -------------------------------------------

#[derive(Serialize)]
struct TelegramSettingsDto {
    enabled: bool,
    has_bot_token: bool,
    bot_token_hint: Option<String>,
    default_chat_id: Option<String>,
    default_thread_id: Option<i64>,
    notify_on_success: bool,
    notify_on_denied: bool,
    notify_on_error: bool,
    notify_vms_events: bool,
    vms_event_types: Vec<String>,
    vms_poll_interval_secs: i32,
    vms_thread_id: Option<i64>,
    updated_at: String,
}

async fn get_telegram(State(panel): State<Panel>) -> Result<Json<Value>, ApiError> {
    let (settings, rules) = database(&panel.db, |client| async move {
        let s_row = client
            .query_one("SELECT * FROM mcp_admin.get_telegram_settings()", &[])
            .await?;
        let settings = TelegramSettingsDto {
            enabled: s_row.try_get("enabled")?,
            has_bot_token: s_row.try_get("has_bot_token")?,
            bot_token_hint: s_row.try_get("bot_token_hint")?,
            default_chat_id: s_row.try_get("default_chat_id")?,
            default_thread_id: s_row.try_get("default_thread_id")?,
            notify_on_success: s_row.try_get("notify_on_success")?,
            notify_on_denied: s_row.try_get("notify_on_denied")?,
            notify_on_error: s_row.try_get("notify_on_error")?,
            notify_vms_events: s_row.try_get("notify_vms_events")?,
            vms_event_types: s_row.try_get("vms_event_types")?,
            vms_poll_interval_secs: s_row.try_get("vms_poll_interval_secs")?,
            vms_thread_id: s_row.try_get("vms_thread_id")?,
            updated_at: s_row.try_get("updated_at")?,
        };
        let rules = client
            .query("SELECT * FROM mcp_admin.list_telegram_rules()", &[])
            .await?
            .into_iter()
            .map(|r| {
                Ok(TelegramRule {
                    id: r.try_get("id")?,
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
                })
            })
            .collect::<Result<Vec<_>, tokio_postgres::Error>>()?;
        Ok((settings, rules))
    })
    .await?;
    Ok(Json(json!({ "settings": settings, "rules": rules })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TelegramSettingsInput {
    enabled: bool,
    bot_token: Option<String>,
    clear_bot_token: Option<bool>,
    default_chat_id: Option<String>,
    default_thread_id: Option<i64>,
    notify_on_success: bool,
    notify_on_denied: bool,
    notify_on_error: bool,
    notify_vms_events: bool,
    vms_event_types: Option<Vec<String>>,
    vms_poll_interval_secs: Option<i32>,
    vms_thread_id: Option<i64>,
}

async fn save_telegram(
    State(panel): State<Panel>,
    Extension(principal): Extension<Principal>,
    Json(input): Json<TelegramSettingsInput>,
) -> Result<Json<Value>, ApiError> {
    require_writer(&principal)?;
    let new_token = input
        .bot_token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let hint = new_token.as_deref().map(mask_bot_token);
    let clear = input.clear_bot_token.unwrap_or(false);
    let vms_types = input.vms_event_types.unwrap_or_default();
    let poll_secs = input.vms_poll_interval_secs.unwrap_or(15);
    let chat_audit = input.default_chat_id.clone().unwrap_or_default();
    let default_chat_id = input.default_chat_id;

    database(&panel.db, |client| async move {
        client
            .execute(
                "SELECT mcp_admin.save_telegram_settings($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)",
                &[
                    &input.enabled,
                    &new_token,
                    &hint,
                    &clear,
                    &default_chat_id,
                    &input.default_thread_id,
                    &input.notify_on_success,
                    &input.notify_on_denied,
                    &input.notify_on_error,
                    &input.notify_vms_events,
                    &vms_types,
                    &poll_secs,
                    &input.vms_thread_id,
                ],
            )
            .await
    })
    .await?;
    record_audit(
        &panel.db,
        &principal.username,
        "telegram",
        "save_settings",
        &chat_audit,
        "ok",
        "",
    )
    .await;
    Ok(Json(json!({ "ok": true })))
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct TelegramTestInput {
    bot_token: Option<String>,
    chat_id: Option<String>,
    thread_id: Option<i64>,
}

async fn test_telegram(
    State(panel): State<Panel>,
    Extension(principal): Extension<Principal>,
    body: Option<Json<TelegramTestInput>>,
) -> Result<Json<Value>, ApiError> {
    require_writer(&principal)?;
    let input = body.map(|b| b.0).unwrap_or_default();
    let row = database(&panel.db, |client| async move {
        client
            .query_one("SELECT * FROM mcp_admin.telegram_bot_secret()", &[])
            .await
    })
    .await?;
    let saved_token: Option<String> = row.try_get("bot_token").map_err(|_| DB_UNAVAILABLE)?;
    let saved_chat: Option<String> = row.try_get("default_chat_id").map_err(|_| DB_UNAVAILABLE)?;
    let saved_thread: Option<i64> = row
        .try_get("default_thread_id")
        .map_err(|_| DB_UNAVAILABLE)?;

    let bot_token = input
        .bot_token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or(saved_token)
        .ok_or(ApiError(
            StatusCode::BAD_REQUEST,
            "Укажите и сохраните токен Telegram-бота.",
        ))?;
    let chat_id = input
        .chat_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or(saved_chat)
        .ok_or(ApiError(
            StatusCode::BAD_REQUEST,
            "Укажите chat_id группы или канала Telegram.",
        ))?;
    let thread_id = match input.thread_id {
        Some(0) => None,
        Some(n) => Some(n),
        None => saved_thread,
    };

    let client = build_telegram_client().map_err(|_| {
        ApiError(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Не удалось инициализировать HTTPS-клиент Telegram.",
        )
    })?;
    let text = format!(
        "🔔 <b>TRASSIR MCP: тестовое уведомление</b>\nИнициатор: <code>{}</code>\nТопик: <code>{}</code>",
        crate::telegram::escape_html(&principal.username),
        thread_id
            .map(|t| t.to_string())
            .unwrap_or_else(|| "общий чат".into())
    );
    if let Err(err) = send_telegram_message(&client, &bot_token, &chat_id, thread_id, &text).await {
        let msg = err.to_string();
        record_audit(
            &panel.db,
            &principal.username,
            "telegram",
            "test",
            &chat_id,
            "error",
            &msg,
        )
        .await;
        return Err(ApiError(
            StatusCode::BAD_GATEWAY,
            "Telegram API не принял сообщение. Проверьте токен бота, chat_id, права в группе и ID топика.",
        ));
    }
    record_audit(
        &panel.db,
        &principal.username,
        "telegram",
        "test",
        &chat_id,
        "ok",
        "",
    )
    .await;
    Ok(Json(json!({ "ok": true })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TelegramRuleInput {
    name: String,
    enabled: Option<bool>,
    match_kind: String,
    categories: Option<Vec<String>>,
    operations: Option<Vec<String>>,
    match_servers: Option<Vec<String>>,
    match_tokens: Option<Vec<String>>,
    include_success: Option<bool>,
    include_denied: Option<bool>,
    include_errors: Option<bool>,
    chat_id: Option<String>,
    thread_id: Option<i64>,
    priority: Option<i32>,
}

async fn create_telegram_rule(
    State(panel): State<Panel>,
    Extension(principal): Extension<Principal>,
    Json(input): Json<TelegramRuleInput>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    require_writer(&principal)?;
    let id = save_tg_rule(&panel, None, input).await?;
    record_audit(
        &panel.db,
        &principal.username,
        "telegram",
        "create_rule",
        &id,
        "ok",
        "",
    )
    .await;
    Ok((StatusCode::CREATED, Json(json!({ "id": id }))))
}

async fn update_telegram_rule(
    State(panel): State<Panel>,
    Extension(principal): Extension<Principal>,
    Path(id): Path<String>,
    Json(input): Json<TelegramRuleInput>,
) -> Result<Json<Value>, ApiError> {
    require_writer(&principal)?;
    save_tg_rule(&panel, Some(id.clone()), input).await?;
    record_audit(
        &panel.db,
        &principal.username,
        "telegram",
        "update_rule",
        &id,
        "ok",
        "",
    )
    .await;
    Ok(Json(json!({ "ok": true })))
}

async fn save_tg_rule(
    panel: &Panel,
    id: Option<String>,
    input: TelegramRuleInput,
) -> Result<String, ApiError> {
    let enabled = input.enabled.unwrap_or(true);
    let cats = input.categories.unwrap_or_default();
    let ops = input.operations.unwrap_or_default();
    let srvs = input.match_servers.unwrap_or_default();
    let toks = input.match_tokens.unwrap_or_default();
    let inc_ok = input.include_success.unwrap_or(true);
    let inc_denied = input.include_denied.unwrap_or(true);
    let inc_err = input.include_errors.unwrap_or(true);
    let priority = input.priority.unwrap_or(100);

    database(&panel.db, |client| async move {
        let row = client
            .query_one(
                "SELECT mcp_admin.upsert_telegram_rule($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)",
                &[
                    &id,
                    &input.name,
                    &enabled,
                    &input.match_kind,
                    &cats,
                    &ops,
                    &srvs,
                    &toks,
                    &inc_ok,
                    &inc_denied,
                    &inc_err,
                    &input.chat_id,
                    &input.thread_id,
                    &priority,
                ],
            )
            .await?;
        row.try_get::<_, String>(0)
    })
    .await
}

async fn delete_telegram_rule(
    State(panel): State<Panel>,
    Extension(principal): Extension<Principal>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    require_writer(&principal)?;
    let rid = id.clone();
    database(&panel.db, |client| async move {
        client
            .execute("SELECT mcp_admin.delete_telegram_rule($1)", &[&rid])
            .await
    })
    .await?;
    record_audit(
        &panel.db,
        &principal.username,
        "telegram",
        "delete_rule",
        &id,
        "ok",
        "",
    )
    .await;
    Ok(Json(json!({ "deleted": true })))
}

// --- Audit Log -------------------------------------------------------------------------

#[derive(Serialize)]
struct AuditEventDto {
    id: i64,
    recorded_at: String,
    actor: String,
    category: String,
    action: String,
    target: String,
    status: String,
    details: String,
}

async fn list_audit_events(State(panel): State<Panel>) -> Result<Json<Value>, ApiError> {
    let events = database(&panel.db, |client| async move {
        client
            .query("SELECT * FROM mcp_admin.list_admin_events(200)", &[])
            .await?
            .into_iter()
            .map(|r| {
                Ok(AuditEventDto {
                    id: r.try_get("id")?,
                    recorded_at: r.try_get("recorded_at")?,
                    actor: r.try_get("actor")?,
                    category: r.try_get("category")?,
                    action: r.try_get("action")?,
                    target: r.try_get("target")?,
                    status: r.try_get("status")?,
                    details: r.try_get("details")?,
                })
            })
            .collect::<Result<Vec<_>, tokio_postgres::Error>>()
    })
    .await?;
    Ok(Json(json!({ "events": events })))
}

// --- Background VMS Event Poller for Telegram ------------------------------------------

pub(crate) fn spawn_vms_telegram_poller(db: crate::config::ConfigDb) {
    let Ok(tg_client) = build_telegram_client() else {
        return;
    };
    tokio::spawn(async move {
        let mut last_ts: HashMap<String, String> = HashMap::new();
        loop {
            let interval_secs = poll_cycle_tick(&db, &tg_client, &mut last_ts).await;
            sleep(Duration::from_secs(interval_secs)).await;
        }
    });
}

async fn poll_cycle_tick(
    db: &crate::config::ConfigDb,
    tg_client: &reqwest::Client,
    last_ts: &mut HashMap<String, String>,
) -> u64 {
    let Ok(Ok(pg)) = timeout(Duration::from_secs(4), db.connect(ROLE)).await else {
        return 15;
    };
    let Ok(has_row) = pg
        .query_one(
            "SELECT pg_catalog.to_regprocedure('mcp_admin.telegram_bot_secret()') IS NOT NULL",
            &[],
        )
        .await
    else {
        return 15;
    };
    if !has_row.try_get::<_, bool>(0).unwrap_or(false) {
        return 15;
    }
    let Ok(Some(row)) = pg
        .query_opt("SELECT * FROM mcp_admin.telegram_bot_secret()", &[])
        .await
    else {
        return 15;
    };
    let enabled: bool = row.get("enabled");
    let notify_vms: bool = row.get("notify_vms_events");
    let bot_token: Option<String> = row.get("bot_token");
    let chat_id: Option<String> = row.get("default_chat_id");
    let default_thread: Option<i64> = row.get("default_thread_id");
    let vms_thread: Option<i64> = row.get("vms_thread_id");
    let vms_types: Vec<String> = row.get("vms_event_types");
    let cfg_secs: i32 = row.get("vms_poll_interval_secs");
    let interval_secs = u64::try_from(cfg_secs.clamp(5, 300)).unwrap_or(15);

    if enabled && notify_vms {
        if let (Some(tok), Some(chat)) = (
            bot_token.as_deref().filter(|s| !s.is_empty()),
            chat_id.as_deref().filter(|s| !s.is_empty()),
        ) {
            let thread = vms_thread.or(default_thread);
            poll_servers_once(db, &pg, tg_client, tok, chat, thread, &vms_types, last_ts).await;
        }
    }
    interval_secs
}

#[allow(clippy::too_many_arguments)]
async fn poll_servers_once(
    db: &crate::config::ConfigDb,
    pg: &tokio_postgres::Client,
    tg_client: &reqwest::Client,
    bot_token: &str,
    chat_id: &str,
    thread_id: Option<i64>,
    vms_types: &[String],
    last_ts: &mut HashMap<String, String>,
) {
    let Ok(server_rows) = pg
        .query("SELECT id FROM mcp_admin.list_servers()", &[])
        .await
    else {
        return;
    };
    let mut configs = HashMap::new();
    for srow in server_rows {
        let id: String = srow.get("id");
        if let Ok(Some(crow)) = pg
            .query_opt("SELECT * FROM mcp_admin.connection($1)", &[&id])
            .await
        {
            if let Ok(cfg) = ServerConfig::from_row(&crow) {
                if cfg.sdk_password.is_some() {
                    if let Ok(enabled) = crow.try_get::<_, bool>("enabled") {
                        if enabled {
                            configs.insert(id, cfg);
                        }
                    }
                }
            }
        }
    }
    if configs.is_empty() {
        return;
    }
    let Ok(manager) = TrassirManager::new(configs.clone()) else {
        return;
    };
    let filters: HashSet<String> = vms_types.iter().map(|s| s.to_lowercase()).collect();

    for (id, cfg) in &configs {
        let Ok(Ok(events)) = timeout(Duration::from_secs(6), manager.recent_events(id)).await
        else {
            continue;
        };
        let newest = events
            .iter()
            .filter_map(|e| e.get("timestamp").and_then(Value::as_str))
            .max()
            .map(str::to_owned);
        let Some(prev_ts) = last_ts.get(id).cloned() else {
            if let Some(ts) = newest {
                last_ts.insert(id.clone(), ts);
            }
            continue;
        };
        for ev in &events {
            let Some(ts) = ev.get("timestamp").and_then(Value::as_str) else {
                continue;
            };
            if ts <= prev_ts.as_str() {
                continue;
            }
            let ev_type = ev.get("type").and_then(Value::as_str).unwrap_or("");
            let lower = ev_type.to_lowercase();
            let matches = filters.is_empty() || filters.iter().any(|f| lower.contains(f.as_str()));
            if !matches {
                continue;
            }
            let text = format_vms_event_message(
                id,
                &cfg.name,
                ev_type,
                ev.get("origin").and_then(Value::as_str),
                ev.get("username").and_then(Value::as_str),
                ev.get("ip_address").and_then(Value::as_str),
                Some(ts),
            );
            let status = if send_telegram_message(tg_client, bot_token, chat_id, thread_id, &text)
                .await
                .is_ok()
            {
                "ok"
            } else {
                "error"
            };
            record_audit(
                db,
                "vms-poller",
                "telegram",
                "vms_event",
                id,
                status,
                ev_type,
            )
            .await;
        }
        if let Some(ts) = newest {
            if ts > prev_ts {
                last_ts.insert(id.clone(), ts);
            }
        }
    }
}
