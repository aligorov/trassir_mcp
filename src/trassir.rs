//! Read-only TRASSIR HTTP SDK operations. Credentials are bound to each operation.

use crate::config::{ScreenshotProfile, ServerConfig};
use anyhow::{anyhow, ensure, Result};
use reqwest::{Client, RequestBuilder, Url};
use serde_json::Value;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Mutex;
use tokio::time::{sleep_until, timeout, Instant};

mod device_inventory;
mod events;
mod settings;
#[cfg(test)]
mod tests;
mod users;
mod wire;
pub(crate) use events::Stream as EventStream;
pub(crate) use settings::Field as HealthSetting;

const LOGIN_SPACING: Duration = Duration::from_secs(5);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(12);
const OPERATION_TIMEOUT: Duration = Duration::from_secs(45);

#[derive(Clone)]
pub struct TrassirManager {
    nodes: HashMap<String, Arc<Node>>,
}

impl TrassirManager {
    pub fn new(configs: HashMap<String, ServerConfig>) -> Result<Self> {
        Self {
            nodes: HashMap::new(),
        }
        .reconfigured(configs)
    }

    /// Reuse clients and session state for unchanged servers when refreshing the PG registry.
    pub fn reconfigured(&self, configs: HashMap<String, ServerConfig>) -> Result<Self> {
        let mut nodes = HashMap::with_capacity(configs.len());
        for (id, config) in configs {
            ensure!(id == config.id, "invalid server registry entry");
            let node = match self.nodes.get(&id) {
                Some(current) if current.config == config => current.clone(),
                previous => Arc::new(Node::new(config, previous.map(Arc::as_ref))?),
            };
            nodes.insert(id, node);
        }
        Ok(Self { nodes })
    }

    pub fn list_servers(&self) -> Vec<&ServerConfig> {
        let mut servers: Vec<_> = self.nodes.values().map(|n| &n.config).collect();
        servers.sort_by(|a, b| a.id.cmp(&b.id));
        servers
    }

    fn node(&self, id: &str) -> Result<&Node> {
        self.nodes
            .get(id)
            .map(Arc::as_ref)
            .ok_or_else(|| anyhow!("unknown TRASSIR server"))
    }

    pub async fn health(&self, id: &str) -> Result<Value> {
        let response = self.node(id)?.fetch(Read::Health).await?;
        wire::health(response.json()?)
    }

    pub async fn health_setting(&self, id: &str, field: HealthSetting) -> Result<Value> {
        let response = self.node(id)?.fetch(Read::HealthSetting(field)).await?;
        field.decode(response.json()?)
    }

    pub async fn objects(&self, id: &str) -> Result<Vec<Value>> {
        wire::objects(self.node(id)?.fetch(Read::Objects).await?.json()?)
    }

    pub async fn channels(&self, id: &str) -> Result<Vec<Value>> {
        wire::channels(self.node(id)?.fetch(Read::Channels).await?.json()?)
    }

    pub async fn channel_get_settings(&self, id: &str, guid: &str) -> Result<Value> {
        let response = self.node(id)?.fetch(Read::DetectorSource { guid }).await?;
        device_inventory::detector_source(guid, response.json()?)
    }

    pub async fn ip_device_list(&self, id: &str) -> Result<Value> {
        device_inventory::ip_devices(self.objects(id).await?)
    }

    pub async fn ip_device_drivers(&self, id: &str) -> Result<Value> {
        let response = self.node(id)?.fetch(Read::DriverFamilies).await?;
        device_inventory::driver_families(response.json()?)
    }

    pub async fn user_list(&self, id: &str, after: Option<&str>, limit: usize) -> Result<Value> {
        let node = self.node(id)?;
        timeout(OPERATION_TIMEOUT, users::list(node, after, limit))
            .await
            .map_err(|_| anyhow!("TRASSIR user list timed out"))?
    }

    pub async fn user_get_details(&self, id: &str, user_id: &str) -> Result<Value> {
        let node = self.node(id)?;
        timeout(OPERATION_TIMEOUT, users::details(node, user_id))
            .await
            .map_err(|_| anyhow!("TRASSIR user details timed out"))?
    }

    /// SDK password mode returns up to 100 recent events, without consuming a session cursor.
    pub async fn recent_events(&self, id: &str) -> Result<Vec<Value>> {
        wire::events(self.node(id)?.fetch(Read::RecentEvents).await?.json()?)
    }

    pub async fn poll_events(
        &self,
        id: &str,
        stream: EventStream,
        cursor: Option<&str>,
    ) -> Result<Value> {
        let node = self.node(id)?;
        timeout(
            OPERATION_TIMEOUT,
            node.event_readers.poll(node, stream, cursor),
        )
        .await
        .map_err(|_| anyhow!("TRASSIR event poll timed out"))?
    }

    pub async fn screenshot(
        &self,
        id: &str,
        channel: &str,
        timestamp: Option<&str>,
    ) -> Result<Vec<u8>> {
        ensure!(
            !channel.is_empty()
                && channel.len() <= 128
                && channel
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')),
            "invalid TRASSIR channel identifier"
        );
        if let Some(value) = timestamp {
            ensure!(
                wire::valid_timestamp(value),
                "invalid TRASSIR screenshot timestamp"
            );
        }
        self.node(id)?
            .fetch(Read::Screenshot { channel, timestamp })
            .await?
            .jpeg()
    }
}

#[derive(Clone, Copy)]
enum Identity {
    User,
    Sdk,
}

#[derive(Clone, Copy)]
enum Read<'a> {
    Health,
    HealthSetting(HealthSetting),
    Users(users::Route<'a>),
    DetectorSource {
        guid: &'a str,
    },
    DriverFamilies,
    Objects,
    Channels,
    RecentEvents,
    Screenshot {
        channel: &'a str,
        timestamp: Option<&'a str>,
    },
}

#[derive(Default)]
struct Sessions {
    user: Mutex<Option<String>>,
    sdk: Mutex<Option<String>>,
}

struct Node {
    config: ServerConfig,
    base: Url,
    client: Client,
    sessions: Sessions,
    event_readers: events::Readers,
    next_login: Arc<Mutex<Option<Instant>>>,
}

impl Node {
    fn new(config: ServerConfig, previous: Option<&Self>) -> Result<Self> {
        let base = Url::parse(&config.url).map_err(|_| anyhow!("invalid TRASSIR server URL"))?;
        ensure!(
            base.scheme() == "https"
                && base.host_str().is_some()
                && base.path() == "/"
                && base.query().is_none()
                && base.fragment().is_none()
                && base.username().is_empty()
                && base.password().is_none(),
            "TRASSIR requires an HTTPS origin without credentials, path, query or fragment"
        );
        let mut builder = Client::builder()
            .https_only(true)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(5))
            .timeout(REQUEST_TIMEOUT);
        if let Some(pem) = &config.ca_pem {
            let certificates = reqwest::Certificate::from_pem_bundle(pem.as_bytes())
                .map_err(|_| anyhow!("invalid TRASSIR CA certificate bundle"))?;
            ensure!(
                !certificates.is_empty(),
                "empty TRASSIR CA certificate bundle"
            );
            for certificate in certificates {
                builder = builder.add_root_certificate(certificate);
            }
        }
        let client = builder
            .build()
            .map_err(|_| anyhow!("could not initialize TRASSIR HTTPS client"))?;
        let next_login = previous
            .filter(|node| node.base == base)
            .map(|node| node.next_login.clone())
            .unwrap_or_default();
        Ok(Self {
            config,
            base,
            client,
            sessions: Sessions::default(),
            event_readers: events::Readers::default(),
            next_login,
        })
    }

    fn sdk_password(&self) -> Result<&str> {
        self.config
            .sdk_password
            .as_deref()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow!("this operation requires an SDK credential for this server"))
    }

    async fn session(&self, identity: Identity, stale: Option<&str>) -> Result<String> {
        let mut session = match identity {
            Identity::User => &self.sessions.user,
            Identity::Sdk => &self.sessions.sdk,
        }
        .lock()
        .await;
        if let Some(current) = session.as_ref() {
            if Some(current.as_str()) != stale {
                return Ok(current.clone());
            }
        }
        *session = None;
        let sid = self.login(identity).await?;
        *session = Some(sid.clone());
        Ok(sid)
    }

    async fn login(&self, identity: Identity) -> Result<String> {
        let url = self.base.join("login")?;
        let login = self.client.get(url);
        let request = match identity {
            Identity::User => login.query(&[
                ("username", self.config.username.as_str()),
                ("password", self.config.password.as_str()),
            ]),
            Identity::Sdk => login.query(&[("password", self.sdk_password()?)]),
        };
        {
            let mut next = self.next_login.lock().await;
            if let Some(when) = *next {
                sleep_until(when).await;
            }
            *next = Some(Instant::now() + LOGIN_SPACING);
        }
        let value = wire::Response::get(request, wire::LOGIN_LIMIT)
            .await?
            .json()?;
        let sid = value
            .get("sid")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty() && s.len() <= 512 && s.bytes().all(|b| b.is_ascii_graphic()))
            .ok_or_else(|| anyhow!("TRASSIR returned an invalid login response"))?;
        ensure!(
            wire::success(&value) == Some(true),
            "TRASSIR did not confirm login"
        );
        Ok(sid.to_owned())
    }

    async fn fetch(&self, op: Read<'_>) -> Result<wire::Response> {
        timeout(OPERATION_TIMEOUT, self.fetch_inner(op))
            .await
            .map_err(|_| anyhow!("TRASSIR operation timed out"))?
    }

    async fn fetch_inner(&self, op: Read<'_>) -> Result<wire::Response> {
        if matches!(op, Read::RecentEvents) {
            let request = self
                .client
                .get(self.base.join("events")?)
                .query(&[("password", self.sdk_password()?)]);
            return wire::Response::get(request, wire::JSON_LIMIT).await;
        }
        let identity = match op {
            Read::Objects => Identity::Sdk,
            _ => Identity::User,
        };
        let sid = self.session(identity, None).await?;
        let limit = if matches!(op, Read::Screenshot { .. }) {
            wire::JPEG_LIMIT
        } else {
            wire::JSON_LIMIT
        };
        match wire::Response::get(self.session_read(op, &sid)?, limit).await {
            Err(error) if error.is::<wire::ExpiredSession>() => {
                let fresh = self.session(identity, Some(&sid)).await?;
                wire::Response::get(self.session_read(op, &fresh)?, limit).await
            }
            result => result,
        }
    }

    fn session_read(&self, op: Read<'_>, sid: &str) -> Result<RequestBuilder> {
        let detector_path;
        let user_path;
        let path = match op {
            Read::Health => "health",
            Read::HealthSetting(field) => field.path(),
            Read::Users(route) => {
                user_path = route.path();
                &user_path
            }
            Read::DetectorSource { guid } => {
                detector_path = device_inventory::detector_path(guid)?;
                &detector_path
            }
            Read::DriverFamilies => device_inventory::FAMILIES_PATH,
            Read::Objects => "objects/",
            Read::Channels => "channels",
            Read::Screenshot { .. } => match self.config.screenshot_profile {
                ScreenshotProfile::V2Bearer => "api/v2/screenshot",
                _ => "screenshot",
            },
            Read::RecentEvents => {
                return Err(anyhow!("event snapshot uses SDK password authentication"))
            }
        };
        let mut url = self.base.join(path)?;
        if let Read::Screenshot { channel, timestamp } = op {
            if matches!(
                self.config.screenshot_profile,
                ScreenshotProfile::LegacyPath
            ) {
                url.path_segments_mut()
                    .map_err(|_| anyhow!("invalid screenshot origin"))?
                    .push(channel);
            } else {
                url.query_pairs_mut().append_pair("channel", channel);
            }
            if let Some(ts) = timestamp {
                url.query_pairs_mut().append_pair("timestamp", ts);
            }
            if matches!(self.config.screenshot_profile, ScreenshotProfile::V2Bearer) {
                return Ok(self.client.get(url).bearer_auth(sid));
            }
        }
        Ok(self.client.get(url).query(&[("sid", sid)]))
    }
}
