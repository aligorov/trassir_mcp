use crate::{
    mcp::{McpCacheBypass, McpTokenDigest, TrassirMcpServer},
    policy::{extract_bearer_token, hash_mcp_token},
    registry::Registry,
};
use anyhow::{bail, ensure, Context, Result};
use axum::{
    extract::{rejection::JsonRejection, DefaultBodyLimit, Path, Request, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{any_service, get, post},
    Extension, Json, Router,
};
use rmcp::transport::streamable_http_server::{
    session::local::LocalSessionManager, StreamableHttpServerConfig, StreamableHttpService,
};
use serde_json::{json, Map, Value};
use std::{ffi::OsString, net::SocketAddr, sync::Arc};
use tokio::net::TcpListener;

const DEFAULT_LISTEN: &str = "127.0.0.1:8766";
const MAX_REST_BODY_BYTES: usize = 2 * 1024 * 1024;

#[derive(Clone)]
pub struct HttpMcpState {
    pub mcp: TrassirMcpServer,
    pub public_origin: Option<String>,
}

pub struct ServeOptions {
    pub listen: SocketAddr,
    pub allowed_hosts: Vec<String>,
    pub allow_any_host: bool,
    pub socket_dir: Option<std::path::PathBuf>,
    pub port: Option<u16>,
}

impl ServeOptions {
    pub fn parse(args: impl IntoIterator<Item = OsString>) -> Result<Option<Self>> {
        let mut args = args.into_iter();
        let mut listen: SocketAddr = DEFAULT_LISTEN.parse().expect("valid default listen");
        let mut allowed_hosts = Vec::new();
        let mut allow_any_host = false;
        let mut socket_dir = None;
        let mut port = None;
        while let Some(flag) = args.next() {
            match flag.to_str() {
                Some("--help" | "-h") => return Ok(None),
                Some("--socket-dir") if socket_dir.is_none() => {
                    let v = args.next().context("--socket-dir requires a path")?;
                    let p = std::path::PathBuf::from(v);
                    ensure!(p.is_absolute(), "--socket-dir must be absolute");
                    socket_dir = Some(p);
                }
                Some("--port") if port.is_none() => {
                    let v = args.next().context("--port requires a port")?;
                    let n = v
                        .to_str()
                        .and_then(|s| s.parse::<u16>().ok())
                        .filter(|&n| n != 0)
                        .context("--port must be an integer 1..65535")?;
                    port = Some(n);
                }
                Some("--listen") => {
                    let v = args.next().context("--listen requires host:port")?;
                    listen = v
                        .to_str()
                        .and_then(|s| s.parse().ok())
                        .context("--listen must be a valid socket address, e.g. 0.0.0.0:8766")?;
                    ensure!(listen.port() != 0, "--listen port must be nonzero");
                }
                Some("--allowed-hosts") => {
                    let v = args
                        .next()
                        .context("--allowed-hosts requires comma-separated hostnames")?;
                    let raw = v.to_str().context("--allowed-hosts must be UTF-8")?;
                    allowed_hosts = raw
                        .split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned)
                        .collect();
                }
                Some("--allow-any-host") => {
                    allow_any_host = true;
                }
                _ => bail!("unknown option for 'serve' subcommand; use 'serve --help'"),
            }
        }
        Ok(Some(Self {
            listen,
            allowed_hosts,
            allow_any_host,
            socket_dir,
            port,
        }))
    }
}

pub async fn run(
    registry: Registry,
    opts: ServeOptions,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) -> Result<()> {
    let mcp = TrassirMcpServer::new(registry);
    let public_origin = Some(format!("http://{}", opts.listen));
    let state = HttpMcpState {
        mcp: mcp.clone(),
        public_origin,
    };

    let mut cfg = StreamableHttpServerConfig::default();
    if opts.allow_any_host {
        cfg = cfg.disable_allowed_hosts();
    } else if !opts.allowed_hosts.is_empty() {
        cfg = cfg.with_allowed_hosts(opts.allowed_hosts);
    }

    let app = router(state, cfg);
    let listener = TcpListener::bind(opts.listen)
        .await
        .context("Cannot bind HTTP MCP address")?;
    eprintln!(
        "TRASSIR HTTP MCP + OpenAPI server listening on http://{}",
        opts.listen
    );
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown)
        .await
        .context("HTTP MCP server failed")
}

pub fn router(state: HttpMcpState, cfg: StreamableHttpServerConfig) -> Router {
    let mcp_for_service = state.mcp.clone();
    let streamable_service = StreamableHttpService::new(
        move || Ok(mcp_for_service.clone()),
        Arc::new(LocalSessionManager::default()),
        cfg,
    );

    let protected = Router::new()
        .route("/mcp", any_service(streamable_service))
        .route("/tools/{tool_name}", post(call_rest_tool))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            require_bearer,
        ));

    Router::new()
        .route("/healthz", get(healthz))
        .route("/openapi.json", get(get_openapi))
        .merge(protected)
        .layer(DefaultBodyLimit::max(MAX_REST_BODY_BYTES))
        .with_state(state)
}

fn unauthorized(msg: &str) -> Response {
    let mut resp = (StatusCode::UNAUTHORIZED, Json(json!({ "error": msg }))).into_response();
    resp.headers_mut().insert(
        header::WWW_AUTHENTICATE,
        HeaderValue::from_static("Bearer realm=\"trassir_mcp\""),
    );
    resp
}

async fn validate_bearer_header(
    state: &HttpMcpState,
    headers: &HeaderMap,
) -> Result<[u8; 32], Response> {
    let Some(raw_header) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    else {
        return Err(unauthorized(
            "Требуется заголовок Authorization: Bearer tmcp_...",
        ));
    };
    let Some(token) = extract_bearer_token(raw_header) else {
        return Err(unauthorized(
            "Ожидается схема Authorization: Bearer tmcp_...",
        ));
    };
    let Some(digest) = hash_mcp_token(token) else {
        return Err(unauthorized("Некорректный формат токена доступа MCP."));
    };
    match state.mcp.resolve_token(digest).await {
        Ok(Some(_)) => Ok(digest),
        Ok(None) => Err(unauthorized(
            "Токен доступа MCP недействителен, отозван или истёк.",
        )),
        Err(msg) => Err((
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "error": msg })),
        )
            .into_response()),
    }
}

async fn require_bearer(
    State(state): State<HttpMcpState>,
    mut request: Request,
    next: Next,
) -> Response {
    let digest = match validate_bearer_header(&state, request.headers()).await {
        Ok(d) => d,
        Err(resp) => return resp,
    };
    let bypass = header_requests_fresh(request.headers());
    request.extensions_mut().insert(McpTokenDigest(digest));
    request.extensions_mut().insert(McpCacheBypass(bypass));
    next.run(request).await
}

fn header_requests_fresh(headers: &HeaderMap) -> bool {
    headers
        .get(header::CACHE_CONTROL)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| {
            let lower = v.to_ascii_lowercase();
            lower.contains("no-cache") || lower.contains("no-store")
        })
}

async fn healthz() -> Json<Value> {
    Json(json!({ "status": "ok", "service": "trassir_mcp" }))
}

async fn get_openapi(State(state): State<HttpMcpState>, headers: HeaderMap) -> Response {
    let token_digest = if headers.contains_key(header::AUTHORIZATION) {
        match validate_bearer_header(&state, &headers).await {
            Ok(d) => Some(d),
            Err(resp) => return resp,
        }
    } else {
        None
    };

    let origin = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(|h| format!("http://{h}"))
        .or_else(|| state.public_origin.clone());

    match state
        .mcp
        .openapi_spec(token_digest, origin.as_deref())
        .await
    {
        Ok(spec) => ([(header::CACHE_CONTROL, "no-store")], Json(spec)).into_response(),
        Err(msg) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "error": msg })),
        )
            .into_response(),
    }
}

async fn call_rest_tool(
    State(state): State<HttpMcpState>,
    Extension(token): Extension<McpTokenDigest>,
    Extension(cache_bypass): Extension<McpCacheBypass>,
    Path(tool_name): Path<String>,
    body: std::result::Result<Option<Json<Value>>, JsonRejection>,
) -> Response {
    let args: Option<Map<String, Value>> = match body {
        Ok(None) => None,
        Ok(Some(Json(Value::Object(map)))) => Some(map),
        Ok(Some(Json(Value::Null))) => None,
        Ok(Some(_)) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "Тело запроса должно быть JSON-объектом аргументов." })),
            )
                .into_response();
        }
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "Некорректный JSON в теле запроса." })),
            )
                .into_response();
        }
    };

    match state
        .mcp
        .call_tool_rest(tool_name.clone(), args, token.0, cache_bypass.0)
        .await
    {
        Ok(res) => {
            let is_err = res.is_error.unwrap_or(false);
            let mut data: Option<Value> = None;
            let mut first_text: Option<String> = None;
            let blocks: Vec<Value> = res
                .content
                .iter()
                .map(|c| match c {
                    rmcp::model::ContentBlock::Text(t) => {
                        if first_text.is_none() {
                            first_text = Some(t.text.clone());
                            if let Ok(parsed) = serde_json::from_str::<Value>(&t.text) {
                                data = Some(parsed);
                            }
                        }
                        json!({ "type": "text", "text": t.text })
                    }
                    rmcp::model::ContentBlock::Image(img) => json!({
                        "type": "image",
                        "mimeType": img.mime_type,
                        "data": img.data
                    }),
                    _ => json!({ "type": "other" }),
                })
                .collect();

            if is_err {
                let err_msg = first_text.unwrap_or_else(|| "Ошибка выполнения инструмента.".into());
                let status = if err_msg.contains(crate::policy::DENIED)
                    || err_msg.contains("только для чтения")
                {
                    StatusCode::FORBIDDEN
                } else {
                    StatusCode::BAD_REQUEST
                };
                return (
                    status,
                    Json(json!({ "tool": tool_name, "is_error": true, "error": err_msg })),
                )
                    .into_response();
            }

            (
                StatusCode::OK,
                Json(json!({
                    "tool": tool_name,
                    "is_error": false,
                    "data": data,
                    "content": blocks
                })),
            )
                .into_response()
        }
        Err(err) => {
            let status = match err.code {
                rmcp::model::ErrorCode::METHOD_NOT_FOUND => StatusCode::NOT_FOUND,
                rmcp::model::ErrorCode::INVALID_PARAMS => StatusCode::BAD_REQUEST,
                rmcp::model::ErrorCode::INVALID_REQUEST => StatusCode::UNAUTHORIZED,
                _ => StatusCode::INTERNAL_SERVER_ERROR,
            };
            (
                status,
                Json(json!({ "tool": tool_name, "error": err.message })),
            )
                .into_response()
        }
    }
}
