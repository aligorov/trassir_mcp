use crate::{
    config::{ConfigDb, ServerConfig},
    trassir::TrassirManager,
};
use anyhow::{bail, ensure, Context, Result};
use axum::{
    extract::{rejection::JsonRejection, DefaultBodyLimit, Path, Request, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::{get, patch, post},
    Json, Router,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use reqwest::{Certificate, Url};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap, ffi::OsString, future::Future, net::SocketAddr, path::PathBuf, sync::Arc,
    time::Duration,
};
use tokio::{
    net::TcpListener,
    sync::Mutex,
    time::{timeout, Instant},
};
use tokio_postgres::{Client, Row};

const ROLE: &str = "trassir_admin";
const DEFAULT_LISTEN: &str = "127.0.0.1:8765";
const DEFAULT_ORIGIN: &str = "http://127.0.0.1:8765";
const DB_TIMEOUT: Duration = Duration::from_secs(5);
const TOKEN_BYTES: usize = 32;
const CSP: &str = "default-src 'none'; base-uri 'none'; form-action 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; frame-ancestors 'none'";
const HELP: &str = "trassir_mcp admin serve [--socket-dir DIR] [--port PG_PORT] [--listen ADDR] [--origin URL]\ntrassir_mcp admin token [--socket-dir DIR] [--port PG_PORT]\n\nThe token command rotates the panel token and prints it once.";

#[derive(Clone)]
struct Panel {
    db: ConfigDb,
    host: String,
    origin: String,
    last_check: Arc<Mutex<Option<Instant>>>,
}

pub async fn run(args: impl IntoIterator<Item = OsString>) -> Result<()> {
    let mut args = args.into_iter();
    let command = args
        .next()
        .context("Specify 'admin serve' or 'admin token'")?;
    if command == "--help" || command == "-h" {
        println!("{HELP}");
        return Ok(());
    }
    let token = command == "token";
    ensure!(token || command == "serve", "Unknown admin subcommand");
    let mut socket_dir = None;
    let mut port = None;
    let mut listen = None;
    let mut origin = None;
    while let Some(flag) = args.next() {
        let Some(value) = args.next() else {
            bail!("Missing value for admin option");
        };
        let flag = flag.to_str();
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
    let (origin, host) = browser_origin(origin.as_deref().unwrap_or(DEFAULT_ORIGIN))?;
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
    eprintln!("TRASSIR MCP admin panel: {origin}");
    axum::serve(
        listener,
        router(Panel {
            db,
            host,
            origin,
            last_check: Arc::default(),
        }),
    )
    .with_graceful_shutdown(shutdown())
    .await
    .context("Admin HTTP service failed")
}

async fn shutdown() {
    #[cfg(unix)]
    if let Ok(mut signal) =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
    {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = signal.recv() => {}
        }
        return;
    }
    let _ = tokio::signal::ctrl_c().await;
}

fn parse_option<T: std::str::FromStr>(value: OsString, description: &str) -> Result<T> {
    value
        .to_str()
        .and_then(|value| value.parse().ok())
        .with_context(|| format!("Invalid {description}"))
}

fn browser_origin(input: &str) -> Result<(String, String)> {
    let url = Url::parse(input).map_err(|_| anyhow::anyhow!("Invalid browser origin"))?;
    ensure!(
        url.scheme() == "http"
            && matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"))
            && url.port() != Some(0)
            && url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none()
            && url.path() == "/",
        "Admin browser origin must be a local HTTP origin"
    );
    let origin = url.origin().ascii_serialization();
    let authority = origin.trim_start_matches("http://").to_owned();
    Ok((origin, authority))
}

#[derive(Clone, Copy, Debug)]
struct ApiError(StatusCode, &'static str);

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(json!({"error": self.1}))).into_response()
    }
}

const UNAUTHORIZED: ApiError = ApiError(
    StatusCode::UNAUTHORIZED,
    "Введите действующий токен администратора.",
);
const DB_UNAVAILABLE: ApiError = ApiError(
    StatusCode::SERVICE_UNAVAILABLE,
    "Панель не может обратиться к управляющей базе PostgreSQL.",
);
const NOT_FOUND: ApiError = ApiError(StatusCode::NOT_FOUND, "Сервер не найден.");

async fn database<T, F>(db: &ConfigDb, run: impl FnOnce(Client) -> F) -> Result<T, ApiError>
where
    F: Future<Output = Result<T, tokio_postgres::Error>>,
{
    timeout(DB_TIMEOUT, async {
        let client = db.connect(ROLE).await.map_err(|_| DB_UNAVAILABLE)?;
        run(client).await.map_err(|err| {
            match err.code().map(|code| code.code()) {
                Some("23505") => ApiError(StatusCode::CONFLICT, "Сервер с таким идентификатором уже существует."),
                Some("P0002") => NOT_FOUND,
                Some("22023" | "23514") => ApiError(StatusCode::BAD_REQUEST, "Проверьте поля. При смене адреса заново укажите пароль и подтвердите замену или очистку SDK-пароля и CA."),
                _ => DB_UNAVAILABLE,
            }
        })
    })
    .await
    .map_err(|_| DB_UNAVAILABLE)?
}

fn router(panel: Panel) -> Router {
    let api = Router::new()
        .route("/api/servers", get(list_servers).post(create_server))
        .route("/api/servers/{id}", patch(update_server))
        .route("/api/servers/{id}/check", post(check_server))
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
        .merge(api)
        .layer(DefaultBodyLimit::max(128 * 1024))
        .layer(middleware::from_fn_with_state(panel.clone(), browser_guard))
        .with_state(panel)
}

async fn browser_guard(State(panel): State<Panel>, request: Request, next: Next) -> Response {
    let headers = request.headers();
    let expected_host = headers
        .get(header::HOST)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|host| host.eq_ignore_ascii_case(&panel.host));
    let expected_origin = headers
        .get(header::ORIGIN)
        .is_none_or(|value| value.as_bytes() == panel.origin.as_bytes());
    let mut response = if expected_host && expected_origin {
        next.run(request).await
    } else {
        ApiError(
            StatusCode::FORBIDDEN,
            "Откройте панель по указанному локальному адресу.",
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

fn token_digest(headers: &HeaderMap) -> Option<Vec<u8>> {
    let auth = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = auth.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("Bearer") || token.len() != 43 {
        return None;
    }
    let raw = URL_SAFE_NO_PAD.decode(token).ok()?;
    (raw.len() == TOKEN_BYTES).then(|| Sha256::digest(&raw).to_vec())
}

async fn authorize(
    State(panel): State<Panel>,
    request: Request,
    next: Next,
) -> Result<Response, ApiError> {
    let digest = token_digest(request.headers()).ok_or(UNAUTHORIZED)?;
    let row = database(&panel.db, |client| async move {
        client
            .query_one("SELECT mcp_admin.token_matches($1)", &[&digest])
            .await
    })
    .await?;
    if !row.try_get::<_, bool>(0).map_err(|_| DB_UNAVAILABLE)? {
        return Err(UNAUTHORIZED);
    }
    Ok(next.run(request).await)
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
}

impl ServerSummary {
    fn read(row: Row) -> Result<Self, tokio_postgres::Error> {
        Ok(Self {
            id: row.try_get("id")?,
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
        })
    }
}

async fn list_servers(State(panel): State<Panel>) -> Result<Json<Value>, ApiError> {
    let servers = database(&panel.db, |client| async move {
        client
            .query("SELECT * FROM mcp_admin.list_servers() ORDER BY id", &[])
            .await?
            .into_iter()
            .map(ServerSummary::read)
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
    body: ServerBody,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    save(&panel, None, body).await?;
    Ok((StatusCode::CREATED, Json(json!({}))))
}

async fn update_server(
    State(panel): State<Panel>,
    Path(id): Path<String>,
    body: ServerBody,
) -> Result<Json<Value>, ApiError> {
    save(&panel, Some(id), body).await?;
    Ok(Json(json!({})))
}

async fn save(panel: &Panel, path_id: Option<String>, body: ServerBody) -> Result<(), ApiError> {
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
        if !Certificate::from_pem_bundle(pem.as_bytes()).is_ok_and(|bundle| !bundle.is_empty()) {
            return Err(ApiError(
                StatusCode::BAD_REQUEST,
                "Укажите сертификат CA в формате PEM.",
            ));
        }
    }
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
    Ok(())
}

async fn check_server(
    State(panel): State<Panel>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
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
    let invalid = ApiError(
        StatusCode::BAD_REQUEST,
        "Проверьте сохранённый адрес HTTPS и сертификат CA.",
    );
    let server = ServerConfig::from_row(&row).map_err(|_| invalid)?;
    let manager =
        TrassirManager::new(HashMap::from([(id.clone(), server)])).map_err(|_| invalid)?;
    let busy = ApiError(
        StatusCode::TOO_MANY_REQUESTS,
        "Подождите несколько секунд перед повторной проверкой.",
    );
    let mut last_check = panel.last_check.try_lock().map_err(|_| busy)?;
    if last_check.is_some_and(|last| last.elapsed() < Duration::from_secs(5)) {
        return Err(busy);
    }
    *last_check = Some(Instant::now());
    let health = timeout(Duration::from_secs(12), manager.health(&id))
        .await
        .map_err(|_| {
            ApiError(
                StatusCode::GATEWAY_TIMEOUT,
                "Регистратор не ответил вовремя.",
            )
        })?
        .map_err(|_| {
            ApiError(
                StatusCode::BAD_GATEWAY,
                "Проверка VMS не прошла. Проверьте доступность, TLS, логин и права SDK.",
            )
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
}
