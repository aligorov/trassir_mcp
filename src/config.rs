use crate::{
    analytics::AnalyticsProfile,
    policy::{McpTokenPolicy, Operation, Policy},
    telegram::{TelegramConfig, TelegramRule, TelegramSettings},
};
use anyhow::{bail, ensure, Context, Result};
use reqwest::Url;
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::time::Duration;
use tokio_postgres::{Client, Config, IsolationLevel, NoTls, Row};
use tracing::Level;

const REGISTRY_DB: &str = "trassir_mcp";
const LOAD_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScreenshotProfile {
    DsslQuery,
    LegacyPath,
    V2Bearer,
}

// A snapshot contains VMS credentials and must never be serialized or logged wholesale.
#[derive(Clone, PartialEq, Eq)]
pub struct ServerConfig {
    pub id: String,
    pub name: String,
    pub url: String,
    pub username: String,
    pub password: String,
    pub sdk_password: Option<String>,
    pub ca_pem: Option<String>,
    pub read_only: bool,
    pub screenshot_profile: ScreenshotProfile,
}

impl ServerConfig {
    pub(crate) fn normalize_origin(raw_url: &str) -> Result<String> {
        let url = Url::parse(raw_url).map_err(|_| anyhow::anyhow!("Invalid HTTPS origin"))?;
        ensure!(
            url.scheme() == "https"
                && url.host().is_some()
                && url.username().is_empty()
                && url.password().is_none()
                && url.query().is_none()
                && url.fragment().is_none()
                && url.path() == "/",
            "Registry URL must be an HTTPS origin without credentials, path or query"
        );
        Ok(url.origin().ascii_serialization())
    }

    pub(crate) fn from_row(row: &Row) -> Result<Self> {
        let id: String = row.try_get("id")?;
        let raw_url: String = row.try_get("url")?;
        let url = Self::normalize_origin(&raw_url)
            .with_context(|| format!("Invalid HTTPS origin for {id}"))?;
        let screenshot_profile = match row.try_get::<_, &str>("screenshot_profile")? {
            "dssl_query" => ScreenshotProfile::DsslQuery,
            "legacy_path" => ScreenshotProfile::LegacyPath,
            "v2_bearer" => ScreenshotProfile::V2Bearer,
            _ => bail!("Unknown screenshot profile for {id}"),
        };
        Ok(Self {
            id,
            name: row.try_get("name")?,
            url,
            username: row.try_get("username")?,
            password: row.try_get("password")?,
            sdk_password: row.try_get("sdk_password")?,
            ca_pem: row.try_get("ca_pem")?,
            read_only: row.try_get("read_only")?,
            screenshot_profile,
        })
    }
}

pub struct RegistrySnapshot {
    pub servers: HashMap<String, ServerConfig>,
    pub log_level: Level,
    pub policy: Policy,
    pub analytics: HashMap<String, AnalyticsProfile>,
    pub tokens: HashMap<[u8; 32], McpTokenPolicy>,
}

#[derive(Clone)]
pub struct ConfigDb {
    socket_dir: PathBuf,
    port: u16,
}

impl ConfigDb {
    pub fn local() -> Self {
        Self {
            socket_dir: PathBuf::from("/tmp"),
            port: 5432,
        }
    }

    pub fn from_socket(socket_dir: PathBuf, port: u16) -> Result<Self> {
        ensure!(
            socket_dir.is_absolute(),
            "PostgreSQL socket directory must be absolute"
        );
        ensure!(port != 0, "PostgreSQL port must be nonzero");
        Ok(Self { socket_dir, port })
    }

    pub async fn load(&self) -> Result<RegistrySnapshot> {
        tokio::time::timeout(LOAD_TIMEOUT, self.read_registry())
            .await
            .context("PostgreSQL registry read timed out")?
    }

    pub(crate) async fn connect(&self, role: &'static str) -> Result<Client> {
        let mut options = Config::new();
        options
            .host_path(&self.socket_dir)
            .port(self.port)
            .dbname(REGISTRY_DB)
            .user(role)
            .application_name(role)
            .connect_timeout(LOAD_TIMEOUT);
        let (client, connection) = options
            .connect(NoTls)
            .await
            .context("Cannot connect to the local PostgreSQL configuration registry")?;
        tokio::spawn(async move {
            let _ = connection.await;
        });
        Ok(client)
    }

    async fn read_registry(&self) -> Result<RegistrySnapshot> {
        let mut client = self.connect(REGISTRY_DB).await?;
        let transaction = client
            .build_transaction()
            .read_only(true)
            .isolation_level(IsolationLevel::RepeatableRead)
            .start()
            .await?;
        let settings = transaction
            .query_one(
                "SELECT log_level FROM mcp_registry.settings WHERE singleton",
                &[],
            )
            .await
            .context("Cannot read registry settings; apply the registry migration as its owner")?;
        let log_level = match settings.try_get::<_, &str>(0)? {
            "error" => Level::ERROR,
            "warn" => Level::WARN,
            "info" => Level::INFO,
            "debug" => Level::DEBUG,
            "trace" => Level::TRACE,
            _ => bail!("Unknown PostgreSQL registry log level"),
        };
        let rows = transaction.query(
            "SELECT id, name, url, username, password, sdk_password, ca_pem, read_only, screenshot_profile
             FROM mcp_registry.enabled_servers", &[],
        ).await.context("Cannot read enabled servers from the PostgreSQL registry")?;
        let mut servers = HashMap::with_capacity(rows.len());
        for row in &rows {
            let server = ServerConfig::from_row(row)?;
            servers.insert(server.id.clone(), server);
        }
        let revision = transaction
            .query_one("SELECT revision FROM mcp_registry.policy_revision", &[])
            .await
            .context("Cannot read registry policy; apply migrations 001 and 002 as owner")?
            .try_get("revision")?;
        let mut policy = Policy::new(revision);
        let grants = transaction
            .query(
                "SELECT server_id, operation, source_server_guid, resource_guid
                 FROM mcp_registry.operation_grants",
                &[],
            )
            .await
            .context("Cannot read registry operation grants")?;
        for row in grants {
            let id: String = row.try_get("server_id")?;
            let action: &str = row.try_get("operation")?;
            let Some(operation) = Operation::from_grant(action) else {
                continue;
            };
            if servers.contains_key(&id) {
                policy.grant(
                    id,
                    operation,
                    row.try_get("source_server_guid")?,
                    row.try_get("resource_guid")?,
                )?;
            }
        }
        let mut analytics = HashMap::new();
        let has_analytics: bool = transaction
            .query_one(
                "SELECT pg_catalog.to_regclass('mcp_registry.analytics_sources') IS NOT NULL",
                &[],
            )
            .await?
            .try_get(0)?;
        if has_analytics {
            for row in transaction
                .query(
                    "SELECT server_id, socket_dir, port, dbname FROM mcp_registry.analytics_sources
                 WHERE module = 'events' AND adapter_version = 'events_v1'",
                    &[],
                )
                .await?
            {
                let socket_dir = PathBuf::from(row.try_get::<_, String>("socket_dir")?);
                let port = u16::try_from(row.try_get::<_, i32>("port")?)?;
                analytics.insert(
                    row.try_get("server_id")?,
                    AnalyticsProfile::new(socket_dir, port, row.try_get("dbname")?)?,
                );
            }
        }
        let mut tokens = HashMap::new();
        let has_tokens: bool = transaction
            .query_one(
                "SELECT pg_catalog.to_regclass('mcp_registry.active_mcp_tokens') IS NOT NULL",
                &[],
            )
            .await?
            .try_get(0)?;
        if has_tokens {
            for row in transaction
                .query(
                    "SELECT id, name, token_prefix, token_digest, read_only, all_servers,
                            allowed_servers, all_operations, allowed_operations
                     FROM mcp_registry.active_mcp_tokens",
                    &[],
                )
                .await?
            {
                let raw_digest: Vec<u8> = row.try_get("token_digest")?;
                let Ok(token_digest) = <[u8; 32]>::try_from(raw_digest.as_slice()) else {
                    continue;
                };
                let allowed_servers: HashSet<String> = row
                    .try_get::<_, Vec<String>>("allowed_servers")?
                    .into_iter()
                    .collect();
                let allowed_operations: HashSet<Operation> = row
                    .try_get::<_, Vec<String>>("allowed_operations")?
                    .into_iter()
                    .filter_map(|op| Operation::from_grant(&op))
                    .collect();
                tokens.insert(
                    token_digest,
                    McpTokenPolicy {
                        id: row.try_get("id")?,
                        name: row.try_get("name")?,
                        token_prefix: row.try_get("token_prefix")?,
                        token_digest,
                        read_only: row.try_get("read_only")?,
                        all_servers: row.try_get("all_servers")?,
                        allowed_servers,
                        all_operations: row.try_get("all_operations")?,
                        allowed_operations,
                    },
                );
            }
        }

        transaction.commit().await?;
        Ok(RegistrySnapshot {
            servers,
            log_level,
            policy,
            analytics,
            tokens,
        })
    }

    pub async fn load_telegram(&self) -> Result<TelegramConfig> {
        tokio::time::timeout(LOAD_TIMEOUT, async {
            let mut client = self.connect(REGISTRY_DB).await?;
            let tx = client
                .build_transaction()
                .read_only(true)
                .isolation_level(IsolationLevel::RepeatableRead)
                .start()
                .await?;
            let cfg = read_telegram_tx(&tx).await?;
            tx.commit().await?;
            Ok(cfg)
        })
        .await
        .context("PostgreSQL Telegram config read timed out")?
    }
}

async fn read_telegram_tx(transaction: &tokio_postgres::Transaction<'_>) -> Result<TelegramConfig> {
    let has_tg: bool = transaction
        .query_one(
            "SELECT pg_catalog.to_regclass('mcp_registry.telegram_settings') IS NOT NULL",
            &[],
        )
        .await?
        .try_get(0)?;
    if !has_tg {
        return Ok(TelegramConfig::default());
    }
    let settings = if let Some(row) = transaction
        .query_opt(
            "SELECT enabled, bot_token, bot_token_hint, default_chat_id, default_thread_id,
                    notify_on_success, notify_on_denied, notify_on_error,
                    notify_vms_events, vms_event_types, vms_poll_interval_secs, vms_thread_id
             FROM mcp_registry.telegram_settings WHERE singleton",
            &[],
        )
        .await?
    {
        TelegramSettings {
            enabled: row.try_get("enabled")?,
            bot_token: row.try_get("bot_token")?,
            bot_token_hint: row.try_get("bot_token_hint")?,
            default_chat_id: row.try_get("default_chat_id")?,
            default_thread_id: row.try_get("default_thread_id")?,
            notify_on_success: row.try_get("notify_on_success")?,
            notify_on_denied: row.try_get("notify_on_denied")?,
            notify_on_error: row.try_get("notify_on_error")?,
            notify_vms_events: row.try_get("notify_vms_events")?,
            vms_event_types: row.try_get("vms_event_types")?,
            vms_poll_interval_secs: row.try_get("vms_poll_interval_secs")?,
            vms_thread_id: row.try_get("vms_thread_id")?,
        }
    } else {
        TelegramSettings::default()
    };

    let mut rules = Vec::new();
    for row in transaction
        .query(
            "SELECT id, name, enabled, match_kind, categories, operations, match_servers,
                    match_tokens, include_success, include_denied, include_errors,
                    chat_id, thread_id, priority
             FROM mcp_registry.runtime_telegram_rules",
            &[],
        )
        .await?
    {
        rules.push(TelegramRule {
            id: row.try_get("id")?,
            name: row.try_get("name")?,
            enabled: row.try_get("enabled")?,
            match_kind: row.try_get("match_kind")?,
            categories: row.try_get("categories")?,
            operations: row.try_get("operations")?,
            match_servers: row.try_get("match_servers")?,
            match_tokens: row.try_get("match_tokens")?,
            include_success: row.try_get("include_success")?,
            include_denied: row.try_get("include_denied")?,
            include_errors: row.try_get("include_errors")?,
            chat_id: row.try_get("chat_id")?,
            thread_id: row.try_get("thread_id")?,
            priority: row.try_get("priority")?,
        });
    }
    Ok(TelegramConfig { settings, rules })
}
