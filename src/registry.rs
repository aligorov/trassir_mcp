use crate::analytics::AnalyticsProfile;
use crate::config::{ConfigDb, RegistrySnapshot, ServerConfig, ServerPollCacheEntry};
use crate::policy::{McpTokenPolicy, Policy};
use crate::telegram::TelegramConfig;
use crate::trassir::TrassirManager;
use anyhow::{Context, Result};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Mutex;
use tracing::Level;
use tracing_subscriber::{filter::Targets, prelude::*, reload};

const SNAPSHOT_MAX_AGE: Duration = Duration::from_secs(5);
const TELEGRAM_CACHE_TTL: Duration = Duration::from_secs(5);

pub struct RegistryLogging(reload::Handle<Targets, tracing_subscriber::Registry>);

impl RegistryLogging {
    fn filter(level: Level) -> Targets {
        // Third-party HTTP/SQL trace output may contain a URL, headers or credentials.
        Targets::new().with_target("trassir_mcp", level)
    }

    pub fn init(level: Level) -> Self {
        let (filter, handle) = reload::Layer::new(Self::filter(level));
        tracing_subscriber::registry()
            .with(filter)
            .with(
                tracing_subscriber::fmt::layer()
                    .with_ansi(false)
                    .with_writer(std::io::stderr),
            )
            .init();
        Self(handle)
    }
}

#[derive(Clone)]
pub struct Registry {
    database: Arc<ConfigDb>,
    cached: Arc<Mutex<CachedRegistry>>,
    tg_cached: Arc<Mutex<Option<(i64, Instant, TelegramConfig)>>>,
    logging: Arc<RegistryLogging>,
}

struct CachedRegistry {
    revision: i64,
    refreshed_at: Instant,
    servers: HashMap<String, ServerConfig>,
    manager: TrassirManager,
    log_level: Level,
    policy: Policy,
    analytics: HashMap<String, AnalyticsProfile>,
    tokens: HashMap<[u8; 32], McpTokenPolicy>,
    has_poll_cache: bool,
}

#[derive(Clone)]
pub struct Snapshot {
    pub manager: TrassirManager,
    pub policy: Policy,
    pub analytics: HashMap<String, AnalyticsProfile>,
    pub tokens: HashMap<[u8; 32], McpTokenPolicy>,
    pub has_poll_cache: bool,
}

impl Registry {
    pub fn new(
        database: ConfigDb,
        snapshot: RegistrySnapshot,
        logging: RegistryLogging,
    ) -> Result<Self> {
        let manager = TrassirManager::new(snapshot.servers.clone())?;
        tracing::info!(
            enabled_nodes = snapshot.servers.len(),
            "loaded service registry"
        );
        Ok(Self {
            database: Arc::new(database),
            logging: Arc::new(logging),
            tg_cached: Arc::new(Mutex::new(None)),
            cached: Arc::new(Mutex::new(CachedRegistry {
                revision: snapshot.revision,
                refreshed_at: Instant::now(),
                servers: snapshot.servers,
                manager,
                log_level: snapshot.log_level,
                policy: snapshot.policy,
                analytics: snapshot.analytics,
                tokens: snapshot.tokens,
                has_poll_cache: snapshot.has_poll_cache,
            })),
        })
    }

    /// Every call rechecks policy_revision before reusing cached snapshot; reloads on any change or max age.
    pub async fn load(&self) -> Result<Snapshot> {
        tokio::time::timeout(Duration::from_secs(8), self.refresh(false))
            .await
            .context("PostgreSQL registry refresh timed out")?
    }

    /// Forces a full reload from PostgreSQL (used by server_reload_config).
    pub async fn reload_forced(&self) -> Result<Snapshot> {
        tokio::time::timeout(Duration::from_secs(8), self.refresh(true))
            .await
            .context("PostgreSQL registry forced refresh timed out")?
    }

    pub async fn load_telegram(&self) -> Result<TelegramConfig> {
        let rev = self.database.read_policy_revision().await?;
        {
            let guard = self.tg_cached.lock().await;
            if let Some((cached_rev, at, cfg)) = guard.as_ref() {
                if *cached_rev == rev && at.elapsed() < TELEGRAM_CACHE_TTL {
                    return Ok(cfg.clone());
                }
            }
        }
        let cfg = self.database.load_telegram().await?;
        let mut guard = self.tg_cached.lock().await;
        *guard = Some((rev, Instant::now(), cfg.clone()));
        Ok(cfg)
    }

    pub async fn load_poll_cache(
        &self,
        server_ids: &[String],
    ) -> Result<HashMap<String, ServerPollCacheEntry>> {
        self.database.load_poll_cache(server_ids).await
    }

    async fn refresh(&self, force: bool) -> Result<Snapshot> {
        let mut cached = self.cached.lock().await;
        if !force && cached.refreshed_at.elapsed() < SNAPSHOT_MAX_AGE {
            let rev = self.database.read_policy_revision().await?;
            if rev == cached.revision {
                return Ok(Snapshot {
                    manager: cached.manager.clone(),
                    policy: cached.policy.clone(),
                    analytics: cached.analytics.clone(),
                    tokens: cached.tokens.clone(),
                    has_poll_cache: cached.has_poll_cache,
                });
            }
        }

        let snapshot = self.database.load().await?;
        if cached.log_level != snapshot.log_level {
            self.logging
                .0
                .reload(RegistryLogging::filter(snapshot.log_level))?;
            cached.log_level = snapshot.log_level;
        }
        if cached.servers != snapshot.servers {
            let manager = cached.manager.reconfigured(snapshot.servers.clone())?;
            cached.manager = manager;
            cached.servers = snapshot.servers;
            tracing::info!(
                enabled_nodes = cached.servers.len(),
                "updated service registry"
            );
        }
        cached.revision = snapshot.revision;
        cached.refreshed_at = Instant::now();
        cached.policy = snapshot.policy.clone();
        cached.analytics = snapshot.analytics.clone();
        cached.tokens = snapshot.tokens.clone();
        cached.has_poll_cache = snapshot.has_poll_cache;

        Ok(Snapshot {
            manager: cached.manager.clone(),
            policy: snapshot.policy,
            analytics: snapshot.analytics,
            tokens: snapshot.tokens,
            has_poll_cache: snapshot.has_poll_cache,
        })
    }
}
