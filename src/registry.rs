use crate::analytics::AnalyticsProfile;
use crate::config::{ConfigDb, RegistrySnapshot, ServerConfig};
use crate::policy::{McpTokenPolicy, Policy};
use crate::telegram::TelegramConfig;
use crate::trassir::TrassirManager;
use anyhow::{Context, Result};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Mutex;
use tracing::Level;
use tracing_subscriber::{filter::Targets, prelude::*, reload};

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
    logging: Arc<RegistryLogging>,
}

struct CachedRegistry {
    servers: HashMap<String, ServerConfig>,
    manager: TrassirManager,
    log_level: Level,
}

pub struct Snapshot {
    pub manager: TrassirManager,
    pub policy: Policy,
    pub analytics: HashMap<String, AnalyticsProfile>,
    pub tokens: HashMap<[u8; 32], McpTokenPolicy>,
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
            cached: Arc::new(Mutex::new(CachedRegistry {
                servers: snapshot.servers,
                manager,
                log_level: snapshot.log_level,
            })),
        })
    }

    /// Every call rechecks enabled nodes and credentials before choosing a client.
    /// Serialize refreshes so a delayed older query cannot overwrite a newer snapshot.
    pub async fn load(&self) -> Result<Snapshot> {
        tokio::time::timeout(Duration::from_secs(8), self.refresh())
            .await
            .context("PostgreSQL registry refresh timed out")?
    }

    pub async fn load_telegram(&self) -> Result<TelegramConfig> {
        self.database.load_telegram().await
    }

    async fn refresh(&self) -> Result<Snapshot> {
        let mut cached = self.cached.lock().await;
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
        Ok(Snapshot {
            manager: cached.manager.clone(),
            policy: snapshot.policy,
            analytics: snapshot.analytics,
            tokens: snapshot.tokens,
        })
    }
}
