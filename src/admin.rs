use crate::{
    admin_routes,
    config::{ConfigDb, ServerConfig},
    config_backup::{
        export_bundle, http_export_config, http_import_config, import_bundle, ConfigBundle,
        ImportConfigRequest,
    },
    mcp::TrassirMcpServer,
    openapi::build_admin_openapi_spec,
    policy::Operation,
    scheduler::{list_poll_statuses, CheckServerError, SchedulerHandle, ServerPollStatusDto},
};
use anyhow::{bail, ensure, Context, Result};
use axum::{
    extract::{rejection::JsonRejection, DefaultBodyLimit, Path, Request, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::{get, patch, post},
    Extension, Json, Router,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use openssl::{hash::MessageDigest, memcmp, pkcs5::pbkdf2_hmac};
use reqwest::{Certificate, Url};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{ffi::OsString, future::Future, net::SocketAddr, path::PathBuf, time::Duration};
use tokio::{net::TcpListener, time::timeout};
use tokio_postgres::{Client, Row};

pub(crate) const ROLE: &str = "trassir_admin";
const DEFAULT_LISTEN: &str = "127.0.0.1:8765";
const DEFAULT_ORIGIN: &str = "http://127.0.0.1:8765";
const DB_TIMEOUT: Duration = Duration::from_secs(5);
const TOKEN_BYTES: usize = 32;
pub(crate) const SESSION_TOKEN_PREFIX: &str = "adm_";
const PBKDF2_ITERS: usize = 100_000;
const CSP: &str = "default-src 'none'; base-uri 'none'; form-action 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; frame-ancestors 'none'";
const HELP: &str = "trassir_mcp admin serve [--socket-dir DIR] [--port PG_PORT] [--listen ADDR] [--origin URL] [--allow-any-host]\n\
    trassir_mcp admin token [--socket-dir DIR] [--port PG_PORT]\n\
    trassir_mcp admin user --username NAME (--password PASS | --password-env VAR) [--display-name LABEL] [--role superadmin|admin|viewer] [--disabled]\n\
    trassir_mcp admin export [--socket-dir DIR] [--port PG_PORT] [--include-secrets] [--out FILE]\n\
    trassir_mcp admin import [--socket-dir DIR] [--port PG_PORT] [--mode merge|replace] [--dry-run] [--recreate-tokens] [--in FILE]\n\n\
    The token command rotates the backup CLI token and prints it once.";

#[derive(Clone)]
pub(crate) struct Panel {
    pub db: ConfigDb,
    pub host: String,
    pub origin: String,
    pub allow_any_host: bool,
    pub scheduler: SchedulerHandle,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AdminRole {
    Superadmin,
    Admin,
    Viewer,
}

impl AdminRole {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "superadmin" => Some(Self::Superadmin),
            "admin" => Some(Self::Admin),
            "viewer" => Some(Self::Viewer),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Superadmin => "superadmin",
            Self::Admin => "admin",
            Self::Viewer => "viewer",
        }
    }

    pub fn can_write(self) -> bool {
        matches!(self, Self::Superadmin | Self::Admin)
    }

    pub fn is_superadmin(self) -> bool {
        matches!(self, Self::Superadmin)
    }
}

#[derive(Clone, Debug, Serialize)]
pub(crate) struct Principal {
    pub id: Option<String>,
    pub username: String,
    pub display_name: String,
    pub role: String,
    pub auth_type: &'static str,
}

impl Principal {
    pub fn role_enum(&self) -> AdminRole {
        AdminRole::parse(&self.role).unwrap_or(AdminRole::Viewer)
    }
}

pub(crate) fn require_writer(principal: &Principal) -> Result<(), ApiError> {
    if principal.role_enum().can_write() {
        Ok(())
    } else {
        Err(ApiError(
            StatusCode::FORBIDDEN,
            "Недостаточно прав: учётная запись имеет роль только для чтения (viewer).",
        ))
    }
}

pub(crate) fn require_superadmin(principal: &Principal) -> Result<(), ApiError> {
    if principal.role_enum().is_superadmin() {
        Ok(())
    } else {
        Err(ApiError(
            StatusCode::FORBIDDEN,
            "Недостаточно прав: требуется роль superadmin.",
        ))
    }
}

pub(crate) fn hash_password(password: &str) -> Result<String> {
    ensure!(
        (8..=256).contains(&password.len()) && !password.contains('\0'),
        "Пароль должен быть длиной от 8 до 256 символов."
    );
    let mut salt = [0u8; 16];
    getrandom::fill(&mut salt).map_err(|_| anyhow::anyhow!("Cannot generate password salt"))?;
    let mut out = [0u8; 32];
    pbkdf2_hmac(
        password.as_bytes(),
        &salt,
        PBKDF2_ITERS,
        MessageDigest::sha256(),
        &mut out,
    )
    .map_err(|_| anyhow::anyhow!("PBKDF2 password hashing failed"))?;
    Ok(format!(
        "pbkdf2_sha256${PBKDF2_ITERS}${}${}",
        URL_SAFE_NO_PAD.encode(salt),
        URL_SAFE_NO_PAD.encode(out)
    ))
}

pub(crate) fn verify_password(password: &str, stored: &str) -> bool {
    let mut parts = stored.split('$');
    let (Some("pbkdf2_sha256"), Some(iter_str), Some(salt_b64), Some(hash_b64), None) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return false;
    };
    let Ok(iters) = iter_str.parse::<usize>() else {
        return false;
    };
    if !(10_000..=1_000_000).contains(&iters) {
        return false;
    }
    let (Ok(salt), Ok(expected)) = (
        URL_SAFE_NO_PAD.decode(salt_b64),
        URL_SAFE_NO_PAD.decode(hash_b64),
    ) else {
        return false;
    };
    if expected.len() != 32 {
        return false;
    }
    let mut derived = [0u8; 32];
    if pbkdf2_hmac(
        password.as_bytes(),
        &salt,
        iters,
        MessageDigest::sha256(),
        &mut derived,
    )
    .is_err()
    {
        return false;
    }
    memcmp::eq(&derived, &expected)
}

pub(crate) fn generate_session_token() -> Result<(String, [u8; 32])> {
    let mut raw = [0u8; TOKEN_BYTES];
    getrandom::fill(&mut raw).map_err(|_| anyhow::anyhow!("Cannot generate session token"))?;
    let tok = format!("{SESSION_TOKEN_PREFIX}{}", URL_SAFE_NO_PAD.encode(raw));
    let digest: [u8; 32] = Sha256::digest(tok.as_bytes()).into();
    Ok((tok, digest))
}

pub async fn run(args: impl IntoIterator<Item = OsString>) -> Result<()> {
    let mut args = args.into_iter();
    let command = args.next().context(
        "Specify 'admin serve', 'admin token', 'admin user', 'admin export', or 'admin import'",
    )?;
    if command == "--help" || command == "-h" {
        println!("{HELP}");
        return Ok(());
    }
    if command == "user" {
        return run_user_cli(args).await;
    }
    if command == "export" {
        return run_export_cli(args).await;
    }
    if command == "import" {
        return run_import_cli(args).await;
    }
    let token = command == "token";
    ensure!(token || command == "serve", "Unknown admin subcommand");
    let mut socket_dir = None;
    let mut port = None;
    let mut listen = None;
    let mut origin = None;
    let mut allow_any_host = false;
    while let Some(flag) = args.next() {
        let flag = flag.to_str();
        if flag == Some("--allow-any-host") && !token {
            allow_any_host = true;
            continue;
        }
        let Some(value) = args.next() else {
            bail!("Missing value for admin option");
        };
        match flag {
            Some("--socket-dir") if socket_dir.is_none() => {
                socket_dir = Some(PathBuf::from(value));
            }
            Some("--port") if port.is_none() => {
                port = Some(parse_option::<u16>(value, "PostgreSQL port")?);
            }
            Some("--listen") if !token && listen.is_none() => {
                listen = Some(parse_option::<SocketAddr>(value, "listen address")?);
            }
            Some("--origin") if !token && origin.is_none() => {
                origin = Some(
                    value
                        .into_string()
                        .map_err(|_| anyhow::anyhow!("Invalid origin"))?,
                );
            }
            _ => bail!("Unknown or repeated admin option"),
        }
    }
    let db = ConfigDb::from_socket(
        socket_dir.unwrap_or_else(|| "/tmp".into()),
        port.unwrap_or(5432),
    )?;
    if token {
        let mut raw = [0u8; TOKEN_BYTES];
        getrandom::fill(&mut raw).map_err(|_| anyhow::anyhow!("Could not generate panel token"))?;
        let digest = Sha256::digest(raw).to_vec();
        database(&db, |client| async move {
            client
                .execute("SELECT mcp_admin.set_token_digest($1)", &[&digest])
                .await
        })
        .await
        .map_err(|_| {
            anyhow::anyhow!("Could not set the panel token; verify role and migration 005")
        })?;
        println!("{}", URL_SAFE_NO_PAD.encode(raw));
        return Ok(());
    }

    let listen = listen.unwrap_or_else(|| DEFAULT_LISTEN.parse().expect("valid default address"));
    ensure!(listen.port() != 0, "Admin listen port must be nonzero");
    let (origin, host) = if allow_any_host {
        if let Some(ref raw) = origin {
            parse_origin_authority(raw, false)?
        } else {
            let fallback = format!("http://{listen}");
            (fallback, listen.to_string())
        }
    } else {
        browser_origin(origin.as_deref().unwrap_or(DEFAULT_ORIGIN))?
    };
    database(&db, |client| async move {
        client
            .query_one("SELECT mcp_admin.token_matches(NULL)", &[])
            .await
    })
    .await
    .map_err(|_| anyhow::anyhow!("Could not read panel state; verify role and migration 005"))?;
    let listener = TcpListener::bind(listen)
        .await
        .context("Cannot bind admin HTTP address")?;
    eprintln!("TRASSIR MCP admin panel: {origin} (allow_any_host={allow_any_host})");
    let scheduler = SchedulerHandle::new(db.clone());
    scheduler.spawn_background();
    axum::serve(
        listener,
        router(Panel {
            db,
            host,
            origin,
            allow_any_host,
            scheduler,
        }),
    )
    .with_graceful_shutdown(crate::shutdown_signal())
    .await
    .context("Admin HTTP service failed")
}

async fn run_user_cli(args: impl IntoIterator<Item = OsString>) -> Result<()> {
    let mut args = args.into_iter();
    let mut socket_dir = None;
    let mut port = None;
    let mut username = None;
    let mut password = None;
    let mut display_name = None;
    let mut role = String::from("superadmin");
    let mut enabled = true;
    while let Some(flag) = args.next() {
        let Some(key) = flag.to_str() else {
            bail!("Invalid option");
        };
        if key == "--disabled" {
            enabled = false;
            continue;
        }
        let val = args
            .next()
            .context("Missing value for admin user option")?
            .into_string()
            .map_err(|_| anyhow::anyhow!("Option value must be UTF-8"))?;
        match key {
            "--socket-dir" => socket_dir = Some(PathBuf::from(val)),
            "--port" => port = Some(val.parse::<u16>().context("Invalid port")?),
            "--username" => username = Some(val),
            "--password" => password = Some(val),
            "--password-env" => {
                password =
                    Some(std::env::var(&val).context("Password environment variable not set")?);
            }
            "--display-name" => display_name = Some(val),
            "--role" => {
                ensure!(
                    AdminRole::parse(&val).is_some(),
                    "Role must be superadmin, admin, or viewer"
                );
                role = val;
            }
            _ => bail!("Unknown admin user option '{key}'"),
        }
    }
    let uname = username.context("--username is required")?;
    let pass = password.context("--password or --password-env is required")?;
    let pw_hash = hash_password(&pass)?;
    let dname = display_name.unwrap_or_else(|| uname.clone());
    let db = ConfigDb::from_socket(
        socket_dir.unwrap_or_else(|| "/tmp".into()),
        port.unwrap_or(5432),
    )?;
    let client = db
        .connect(ROLE)
        .await
        .context("Cannot connect to PostgreSQL as trassir_admin")?;
    let none_id: Option<String> = None;
    let id: String = client
        .query_one(
            "SELECT mcp_admin.upsert_user($1,$2,$3,$4,$5,$6)",
            &[&none_id, &uname, &dname, &role, &pw_hash, &enabled],
        )
        .await
        .context("Failed to create/update admin user; verify migration 010 is applied")?
        .try_get(0)?;
    println!("Admin user '{uname}' ({role}) saved (id={id}).");
    Ok(())
}

async fn run_export_cli(args: impl IntoIterator<Item = OsString>) -> Result<()> {
    let mut args = args.into_iter();
    let mut socket_dir = None;
    let mut port = None;
    let mut include_secrets = false;
    let mut out_file = None;
    while let Some(flag) = args.next() {
        let Some(key) = flag.to_str() else {
            bail!("Invalid option");
        };
        if key == "--include-secrets" {
            include_secrets = true;
            continue;
        }
        let val = args
            .next()
            .context("Missing value for admin export option")?
            .into_string()
            .map_err(|_| anyhow::anyhow!("Option value must be UTF-8"))?;
        match key {
            "--socket-dir" => socket_dir = Some(PathBuf::from(val)),
            "--port" => port = Some(val.parse::<u16>().context("Invalid port")?),
            "--out" => out_file = Some(PathBuf::from(val)),
            _ => bail!("Unknown admin export option '{key}'"),
        }
    }
    let db = ConfigDb::from_socket(
        socket_dir.unwrap_or_else(|| "/tmp".into()),
        port.unwrap_or(5432),
    )?;
    let bundle = export_bundle(&db, include_secrets).await?;
    let json = serde_json::to_string_pretty(&bundle)?;
    if let Some(path) = out_file {
        std::fs::write(&path, format!("{json}\n"))
            .with_context(|| format!("Cannot write export file {}", path.display()))?;
        eprintln!("Конфигурация экспортирована в {}", path.display());
    } else {
        println!("{json}");
    }
    Ok(())
}

async fn run_import_cli(args: impl IntoIterator<Item = OsString>) -> Result<()> {
    let mut args = args.into_iter();
    let mut socket_dir = None;
    let mut port = None;
    let mut mode = String::from("merge");
    let mut dry_run = false;
    let mut recreate_missing_tokens = false;
    let mut in_file = None;
    while let Some(flag) = args.next() {
        let Some(key) = flag.to_str() else {
            bail!("Invalid option");
        };
        match key {
            "--dry-run" => {
                dry_run = true;
                continue;
            }
            "--recreate-tokens" => {
                recreate_missing_tokens = true;
                continue;
            }
            _ => {}
        }
        let val = args
            .next()
            .context("Missing value for admin import option")?
            .into_string()
            .map_err(|_| anyhow::anyhow!("Option value must be UTF-8"))?;
        match key {
            "--socket-dir" => socket_dir = Some(PathBuf::from(val)),
            "--port" => port = Some(val.parse::<u16>().context("Invalid port")?),
            "--mode" => mode = val,
            "--in" => in_file = Some(PathBuf::from(val)),
            _ => bail!("Unknown admin import option '{key}'"),
        }
    }
    let raw = if let Some(path) = in_file {
        std::fs::read_to_string(&path)
            .with_context(|| format!("Cannot read import file {}", path.display()))?
    } else {
        let mut buf = String::new();
        std::io::Read::read_to_string(&mut std::io::stdin(), &mut buf)?;
        buf
    };
    let bundle: ConfigBundle =
        serde_json::from_str(&raw).context("Некорректный JSON конфигурации")?;
    let db = ConfigDb::from_socket(
        socket_dir.unwrap_or_else(|| "/tmp".into()),
        port.unwrap_or(5432),
    )?;
    let summary = import_bundle(
        &db,
        ImportConfigRequest {
            mode,
            dry_run,
            recreate_missing_tokens,
            bundle,
        },
        "cli-import",
    )
    .await?;
    println!("{}", serde_json::to_string_pretty(&summary)?);
    Ok(())
}

fn parse_option<T: std::str::FromStr>(value: OsString, description: &str) -> Result<T> {
    value
        .to_str()
        .and_then(|value| value.parse().ok())
        .with_context(|| format!("Invalid {description}"))
}

fn browser_origin(input: &str) -> Result<(String, String)> {
    parse_origin_authority(input, true)
}

fn parse_origin_authority(input: &str, require_loopback: bool) -> Result<(String, String)> {
    let url = Url::parse(input).map_err(|_| anyhow::anyhow!("Invalid browser origin"))?;
    let scheme_ok = if require_loopback {
        url.scheme() == "http"
    } else {
        matches!(url.scheme(), "http" | "https")
    };
    let host_ok =
        !require_loopback || matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
    ensure!(
        scheme_ok
            && host_ok
            && url.host_str().is_some()
            && url.port() != Some(0)
            && url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none()
            && url.path() == "/",
        "Admin browser origin must be a valid local or configured origin"
    );
    let origin = url.origin().ascii_serialization();
    let authority = origin
        .strip_prefix("http://")
        .or_else(|| origin.strip_prefix("https://"))
        .unwrap_or(&origin)
        .to_owned();
    Ok((origin, authority))
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct ApiError(pub StatusCode, pub &'static str);

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(json!({"error": self.1}))).into_response()
    }
}

pub(crate) const UNAUTHORIZED: ApiError = ApiError(
    StatusCode::UNAUTHORIZED,
    "Введите действующий логин/пароль или токен администратора.",
);
pub(crate) const DB_UNAVAILABLE: ApiError = ApiError(
    StatusCode::SERVICE_UNAVAILABLE,
    "Панель не может обратиться к управляющей базе PostgreSQL.",
);
pub(crate) const NOT_FOUND: ApiError = ApiError(StatusCode::NOT_FOUND, "Запись не найдена.");

pub(crate) async fn database<T, F>(
    db: &ConfigDb,
    run: impl FnOnce(Client) -> F,
) -> Result<T, ApiError>
where
    F: Future<Output = Result<T, tokio_postgres::Error>>,
{
    timeout(DB_TIMEOUT, async {
        let client = db.connect(ROLE).await.map_err(|_| DB_UNAVAILABLE)?;
        run(client)
            .await
            .map_err(|err| match err.code().map(|code| code.code()) {
                Some("23505") => ApiError(
                    StatusCode::CONFLICT,
                    "Запись с таким идентификатором или именем уже существует.",
                ),
                Some("P0002") => NOT_FOUND,
                Some("22023" | "23514" | "23502" | "22P02") => ApiError(
                    StatusCode::BAD_REQUEST,
                    "Проверьте корректность введённых полей.",
                ),
                _ => DB_UNAVAILABLE,
            })
    })
    .await
    .map_err(|_| DB_UNAVAILABLE)?
}

pub(crate) async fn record_audit(
    db: &ConfigDb,
    actor: &str,
    category: &str,
    action: &str,
    target: &str,
    status: &str,
    details: &str,
) {
    let actor = actor.to_owned();
    let category = category.to_owned();
    let action = action.to_owned();
    let target = target.to_owned();
    let status = status.to_owned();
    let details = details.to_owned();
    let _ = timeout(DB_TIMEOUT, async {
        if let Ok(client) = db.connect(ROLE).await {
            let _ = client
                .execute(
                    "SELECT mcp_admin.record_admin_event($1,$2,$3,$4,$5,$6)",
                    &[&actor, &category, &action, &target, &status, &details],
                )
                .await;
        }
    })
    .await;
}

fn router(panel: Panel) -> Router {
    let protected = Router::new()
        .route("/api/operations", get(list_operations))
        .route("/api/servers", get(list_servers).post(create_server))
        .route(
            "/api/servers/{id}",
            patch(update_server).delete(delete_server),
        )
        .route("/api/servers/{id}/check", post(check_server))
        .route("/api/openapi.json", get(get_admin_openapi))
        .route("/api/openapi/mcp.json", get(get_mcp_openapi))
        .route("/api/config/export", get(http_export_config))
        .route("/api/config/import", post(http_import_config))
        .merge(admin_routes::protected_routes())
        .route_layer(middleware::from_fn_with_state(panel.clone(), authorize));

    Router::new()
        .route(
            "/",
            get(|| async { Html(include_str!("../web/index.html")) }),
        )
        .route(
            "/app.css",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/css; charset=utf-8")],
                    include_str!("../web/app.css"),
                )
            }),
        )
        .route(
            "/app.js",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
                    include_str!("../web/app.js"),
                )
            }),
        )
        .merge(admin_routes::public_routes())
        .merge(protected)
        .layer(DefaultBodyLimit::max(4 * 1024 * 1024))
        .layer(middleware::from_fn_with_state(panel.clone(), browser_guard))
        .with_state(panel)
}

fn is_valid_host_header(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 255
        && !host
            .bytes()
            .any(|b| b <= 0x20 || b >= 0x7f || matches!(b, b'/' | b'\\' | b'@' | b'?' | b'#'))
}

fn guard_allows(panel: &Panel, host_hdr: Option<&str>, origin_hdr: Option<&str>) -> bool {
    let Some(host) = host_hdr.map(str::trim).filter(|h| is_valid_host_header(h)) else {
        return false;
    };
    if !panel.allow_any_host {
        return host.eq_ignore_ascii_case(&panel.host)
            && origin_hdr.is_none_or(|o| o.as_bytes() == panel.origin.as_bytes());
    }
    match origin_hdr {
        None => true,
        Some(raw) => {
            if raw.as_bytes() == panel.origin.as_bytes() {
                return true;
            }
            parse_origin_authority(raw, false)
                .is_ok_and(|(_, authority)| authority.eq_ignore_ascii_case(host))
        }
    }
}

async fn browser_guard(State(panel): State<Panel>, request: Request, next: Next) -> Response {
    let headers = request.headers();
    let host_hdr = headers.get(header::HOST).and_then(|v| v.to_str().ok());
    let origin_hdr = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok());
    let mut response = if guard_allows(&panel, host_hdr, origin_hdr) {
        next.run(request).await
    } else {
        ApiError(
            StatusCode::FORBIDDEN,
            "Откройте панель по разрешённому адресу (проверьте заголовок Host/Origin).",
        )
        .into_response()
    };
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(CSP),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    response
}

enum AuthToken {
    Cli(Vec<u8>),
    Session(Vec<u8>),
}

pub(crate) fn extract_admin_bearer(headers: &HeaderMap) -> Option<&str> {
    let auth = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = auth.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("Bearer") {
        return None;
    }
    Some(token.trim())
}

#[cfg(test)]
fn token_digest(headers: &HeaderMap) -> Option<Vec<u8>> {
    match classify_token(extract_admin_bearer(headers)?)? {
        AuthToken::Cli(d) => Some(d),
        AuthToken::Session(_) => None,
    }
}

fn classify_token(token: &str) -> Option<AuthToken> {
    if token.starts_with(SESSION_TOKEN_PREFIX) && token.len() == SESSION_TOKEN_PREFIX.len() + 43 {
        let raw = URL_SAFE_NO_PAD
            .decode(&token[SESSION_TOKEN_PREFIX.len()..])
            .ok()?;
        if raw.len() == TOKEN_BYTES {
            return Some(AuthToken::Session(
                Sha256::digest(token.as_bytes()).to_vec(),
            ));
        }
        return None;
    }
    if token.len() == 43 {
        let raw = URL_SAFE_NO_PAD.decode(token).ok()?;
        if raw.len() == TOKEN_BYTES {
            return Some(AuthToken::Cli(Sha256::digest(&raw).to_vec()));
        }
    }
    None
}

async fn authorize(
    State(panel): State<Panel>,
    mut request: Request,
    next: Next,
) -> Result<Response, ApiError> {
    let raw_tok = extract_admin_bearer(request.headers()).ok_or(UNAUTHORIZED)?;
    let parsed = classify_token(raw_tok).ok_or(UNAUTHORIZED)?;
    let principal = match parsed {
        AuthToken::Cli(digest) => {
            let row = database(&panel.db, |client| async move {
                client
                    .query_one("SELECT mcp_admin.token_matches($1)", &[&digest])
                    .await
            })
            .await?;
            if !row.try_get::<_, bool>(0).map_err(|_| DB_UNAVAILABLE)? {
                return Err(UNAUTHORIZED);
            }
            Principal {
                id: None,
                username: "cli-admin".into(),
                display_name: "CLI Токен".into(),
                role: AdminRole::Superadmin.as_str().into(),
                auth_type: "cli_token",
            }
        }
        AuthToken::Session(digest) => {
            let opt = database(&panel.db, |client| async move {
                client
                    .query_opt(
                        "SELECT user_id, username, display_name, role FROM mcp_admin.session_user($1)",
                        &[&digest],
                    )
                    .await
            })
            .await?;
            let Some(row) = opt else {
                return Err(UNAUTHORIZED);
            };
            Principal {
                id: Some(row.try_get("user_id").map_err(|_| DB_UNAVAILABLE)?),
                username: row.try_get("username").map_err(|_| DB_UNAVAILABLE)?,
                display_name: row.try_get("display_name").map_err(|_| DB_UNAVAILABLE)?,
                role: row.try_get("role").map_err(|_| DB_UNAVAILABLE)?,
                auth_type: "session",
            }
        }
    };
    request.extensions_mut().insert(principal);
    Ok(next.run(request).await)
}

#[derive(Serialize)]
struct OperationDto {
    operation: &'static str,
    title_ru: &'static str,
    category: &'static str,
    category_ru: &'static str,
    description_ru: &'static str,
    is_write: bool,
}

async fn list_operations() -> Json<Value> {
    let ops: Vec<OperationDto> = Operation::all_metadata()
        .iter()
        .map(|m| OperationDto {
            operation: m.operation,
            title_ru: m.title_ru,
            category: m.category,
            category_ru: m.category_ru,
            description_ru: m.description_ru,
            is_write: m.is_write,
        })
        .collect();
    Json(json!({ "operations": ops }))
}

async fn get_admin_openapi(State(panel): State<Panel>, headers: HeaderMap) -> Json<Value> {
    let origin = if panel.allow_any_host {
        headers
            .get(header::HOST)
            .and_then(|v| v.to_str().ok())
            .filter(|h| is_valid_host_header(h))
            .map(|h| format!("http://{h}"))
            .unwrap_or_else(|| panel.origin.clone())
    } else {
        panel.origin.clone()
    };
    Json(build_admin_openapi_spec(&origin))
}

async fn get_mcp_openapi(headers: HeaderMap) -> Json<Value> {
    let mcp_origin = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .filter(|h| is_valid_host_header(h))
        .map(|h| {
            let host_only = if h.starts_with('[') {
                h.split(']')
                    .next()
                    .map(|p| format!("{p}]"))
                    .unwrap_or_else(|| h.to_owned())
            } else {
                h.split(':').next().unwrap_or(h).to_owned()
            };
            format!("http://{host_only}:8766")
        })
        .unwrap_or_else(|| "http://127.0.0.1:8766".to_owned());
    Json(TrassirMcpServer::all_tools_openapi_spec(Some(&mcp_origin)))
}

#[derive(Serialize)]
struct ServerSummary {
    id: String,
    name: String,
    url: String,
    username: String,
    enabled: bool,
    read_only: bool,
    screenshot_profile: String,
    vms_build: Option<String>,
    vms_platform: Option<String>,
    has_password: bool,
    has_sdk_password: bool,
    has_ca: bool,
    operations: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    poll_status: Option<ServerPollStatusDto>,
}

impl ServerSummary {
    fn read(
        row: Row,
        statuses: &std::collections::HashMap<String, ServerPollStatusDto>,
    ) -> Result<Self, tokio_postgres::Error> {
        let id: String = row.try_get("id")?;
        let poll_status = statuses.get(&id).cloned();
        Ok(Self {
            id,
            name: row.try_get("name")?,
            url: ServerConfig::normalize_origin(row.try_get("url")?).unwrap_or_default(),
            username: row.try_get("username")?,
            enabled: row.try_get("enabled")?,
            read_only: row.try_get("read_only")?,
            screenshot_profile: row.try_get("screenshot_profile")?,
            vms_build: row.try_get("vms_build")?,
            vms_platform: row.try_get("vms_platform")?,
            has_password: row.try_get("has_password")?,
            has_sdk_password: row.try_get("has_sdk_password")?,
            has_ca: row.try_get("has_ca")?,
            operations: row.try_get("operations")?,
            poll_status,
        })
    }
}

async fn list_servers(State(panel): State<Panel>) -> Result<Json<Value>, ApiError> {
    let servers = database(&panel.db, |client| async move {
        let rows = client
            .query("SELECT * FROM mcp_admin.list_servers() ORDER BY id", &[])
            .await?;
        let statuses = list_poll_statuses(&client).await;
        rows.into_iter()
            .map(|r| ServerSummary::read(r, &statuses))
            .collect::<Result<Vec<_>, _>>()
    })
    .await?;
    Ok(Json(json!({ "servers": servers })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ServerInput {
    id: Option<String>,
    name: String,
    url: String,
    username: String,
    password: Option<String>,
    sdk_password: Option<String>,
    ca_pem: Option<String>,
    enabled: bool,
    read_only: bool,
    screenshot_profile: String,
    vms_build: Option<String>,
    vms_platform: Option<String>,
    operations: Option<Vec<String>>,
}

type ServerBody = Result<Json<ServerInput>, JsonRejection>;

async fn create_server(
    State(panel): State<Panel>,
    Extension(principal): Extension<Principal>,
    body: ServerBody,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    require_writer(&principal)?;
    let id = save(&panel, None, body).await?;
    record_audit(
        &panel.db,
        &principal.username,
        "servers",
        "create_server",
        &id,
        "ok",
        "",
    )
    .await;
    Ok((StatusCode::CREATED, Json(json!({}))))
}

async fn update_server(
    State(panel): State<Panel>,
    Extension(principal): Extension<Principal>,
    Path(id): Path<String>,
    body: ServerBody,
) -> Result<Json<Value>, ApiError> {
    require_writer(&principal)?;
    let saved_id = save(&panel, Some(id), body).await?;
    record_audit(
        &panel.db,
        &principal.username,
        "servers",
        "update_server",
        &saved_id,
        "ok",
        "",
    )
    .await;
    Ok(Json(json!({})))
}

async fn delete_server(
    State(panel): State<Panel>,
    Extension(principal): Extension<Principal>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    require_writer(&principal)?;
    let server_id = id.clone();
    database(&panel.db, |client| async move {
        client
            .execute("SELECT mcp_admin.delete_server($1)", &[&server_id])
            .await
    })
    .await?;
    record_audit(
        &panel.db,
        &principal.username,
        "servers",
        "delete_server",
        &id,
        "ok",
        "",
    )
    .await;
    Ok(Json(json!({ "deleted": true })))
}

async fn save(
    panel: &Panel,
    path_id: Option<String>,
    body: ServerBody,
) -> Result<String, ApiError> {
    let Json(input) = body.map_err(|rejection| {
        ApiError(
            rejection.status(),
            "Некорректные поля или слишком большой запрос.",
        )
    })?;
    let create = path_id.is_none();
    let id = match (path_id, input.id.as_deref()) {
        (Some(id), None) => id,
        (Some(id), Some(body_id)) if id == body_id => id,
        (None, Some(id)) => id.to_owned(),
        _ => {
            return Err(ApiError(
                StatusCode::BAD_REQUEST,
                "Укажите идентификатор сервера. При редактировании он не меняется.",
            ))
        }
    };
    let url = ServerConfig::normalize_origin(input.url.trim()).map_err(|_| {
        ApiError(
            StatusCode::BAD_REQUEST,
            "Укажите HTTPS-адрес сервера без пути, параметров и учётных данных.",
        )
    })?;
    if let Some(pem) = input.ca_pem.as_deref().filter(|pem| !pem.is_empty()) {
        let valid_reqwest =
            Certificate::from_pem_bundle(pem.as_bytes()).is_ok_and(|bundle| !bundle.is_empty());
        let valid_openssl = openssl::x509::X509::stack_from_pem(pem.as_bytes())
            .is_ok_and(|certs| !certs.is_empty());
        if !(valid_reqwest && valid_openssl) {
            return Err(ApiError(
                StatusCode::BAD_REQUEST,
                "Укажите сертификат CA или сервера в формате PEM.",
            ));
        }
    }
    let id_ret = id.clone();
    database(&panel.db, |client| async move {
        client
            .execute(
                "SELECT mcp_admin.upsert_server($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)",
                &[
                    &create,
                    &id,
                    &input.name,
                    &url,
                    &input.username,
                    &input.password,
                    &input.sdk_password,
                    &input.ca_pem,
                    &input.enabled,
                    &input.read_only,
                    &input.screenshot_profile,
                    &input.vms_build,
                    &input.vms_platform,
                    &input.operations,
                ],
            )
            .await
    })
    .await?;
    Ok(id_ret)
}

async fn check_server(
    State(panel): State<Panel>,
    Extension(principal): Extension<Principal>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    require_writer(&principal)?;
    let row = database(&panel.db, |client| {
        let id = id.clone();
        async move {
            client
                .query_opt("SELECT * FROM mcp_admin.connection($1)", &[&id])
                .await
        }
    })
    .await?
    .ok_or(NOT_FOUND)?;
    let health = panel
        .scheduler
        .check_server_health_persistent(&id, &row)
        .await
        .map_err(|err| match err {
            CheckServerError::Busy => ApiError(
                StatusCode::TOO_MANY_REQUESTS,
                "Подождите несколько секунд перед повторной проверкой.",
            ),
            CheckServerError::InvalidConfig => ApiError(
                StatusCode::BAD_REQUEST,
                "Проверьте сохранённый адрес HTTPS и сертификат CA.",
            ),
            CheckServerError::Timeout => ApiError(
                StatusCode::GATEWAY_TIMEOUT,
                "Регистратор не ответил вовремя.",
            ),
            CheckServerError::Upstream => ApiError(
                StatusCode::BAD_GATEWAY,
                "Проверка VMS не прошла. Проверьте доступность, TLS, логин и права SDK.",
            ),
        })?;
    Ok(Json(json!({"ok":true,"health":health})))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn browser_origin_is_loopback_and_does_not_include_credentials() {
        assert_eq!(browser_origin(DEFAULT_ORIGIN).unwrap().1, "127.0.0.1:8765");
        assert_eq!(
            browser_origin("http://[::1]:9000/").unwrap().1,
            "[::1]:9000"
        );
        for invalid in [
            "http://0.0.0.0:8765",
            "http://127.0.0.1:8765/admin",
            "http://localhost:8765?foo",
            "http://name@localhost:8765",
            "http://localhost:0",
            "https://localhost:8765",
        ] {
            assert!(browser_origin(invalid).is_err());
        }
    }

    #[test]
    fn bearer_accepts_only_generated_token_shape() {
        let mut headers = HeaderMap::new();
        let token = URL_SAFE_NO_PAD.encode([1u8; TOKEN_BYTES]);
        assert!(token_digest(&headers).is_none());
        let header = format!("Bearer {token}");
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_str(&header).unwrap(),
        );
        assert_eq!(
            token_digest(&headers).unwrap(),
            Sha256::digest([1; TOKEN_BYTES]).to_vec()
        );
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer test"),
        );
        assert!(token_digest(&headers).is_none());
    }

    #[test]
    fn password_hashing_verifies_and_rejects_mismatch() {
        let hash = hash_password("StrongPass123!").unwrap();
        assert!(verify_password("StrongPass123!", &hash));
        assert!(!verify_password("WrongPass123!", &hash));
        assert!(!verify_password("StrongPass123!", "invalid-format"));
        assert!(hash_password("short").is_err());
    }

    #[test]
    fn browser_guard_enforces_loopback_or_same_origin_for_remote_hosts() {
        let db = ConfigDb::local();
        let strict = Panel {
            db: db.clone(),
            host: "127.0.0.1:8765".into(),
            origin: "http://127.0.0.1:8765".into(),
            allow_any_host: false,
            scheduler: SchedulerHandle::new(db),
        };
        assert!(guard_allows(
            &strict,
            Some("127.0.0.1:8765"),
            Some("http://127.0.0.1:8765")
        ));
        assert!(!guard_allows(
            &strict,
            Some("10.10.21.8:8765"),
            Some("http://10.10.21.8:8765")
        ));

        let remote = Panel {
            allow_any_host: true,
            ..strict
        };
        assert!(guard_allows(&remote, Some("10.10.21.8:8765"), None));
        assert!(guard_allows(
            &remote,
            Some("10.10.21.8:8765"),
            Some("http://10.10.21.8:8765")
        ));
        assert!(!guard_allows(
            &remote,
            Some("10.10.21.8:8765"),
            Some("http://evil.example:8765")
        ));
        assert!(!guard_allows(&remote, Some("10.10.21.8:8765/bad"), None));
    }
}
