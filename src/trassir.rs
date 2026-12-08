//! Read-only TRASSIR HTTP SDK operations. Credentials are bound to each operation.

#[cfg(test)]
use crate::cache::CacheStats;
use crate::cache::{estimate_json_bytes, estimate_json_vec_bytes, TtlCache};
use crate::config::{now_unix_millis, ScreenshotProfile, ServerConfig};
use anyhow::{anyhow, ensure, Result};
use hyper::http::Method;
use reqwest::{header::CONTENT_TYPE, Client, Url};
use serde_json::Value;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Mutex;
use tokio::time::{sleep_until, timeout, Instant};

mod config_transfer;
mod device_inventory;
mod events;
mod legacy_tls;
mod media_archive;
mod scripts_objects;
mod settings;
#[cfg(test)]
mod tests;
mod users;
mod wire;
pub(crate) use config_transfer::{utc_now_rfc3339, ExportVmsConfigParams, ImportVmsConfigParams};
pub(crate) use device_inventory::{
    ip_devices, AddIpDeviceParams, MigrateIpDeviceParams, MoveCameraParams, UpdateIpDeviceParams,
};
pub(crate) use events::Stream as EventStream;
pub(crate) use legacy_tls::{probe_peer_certificate, PeerCertInfo};
pub(crate) use media_archive::{
    ArchiveCommandParams, JitExportParams, LocalExportParams, PtzControlParams, StreamUrlParams,
};
pub(crate) use scripts_objects::DeployScriptParams;
pub(crate) use settings::{ChannelSettingsPatch, Field as HealthSetting, SettingEntry};
pub(crate) use users::{
    CameraRight, ClonePermissionsParams, CreateGroupParams, CreateUserParams, UpdateUserParams,
    DEFAULT_CAMERA_USER_BASE_RIGHTS,
};

const LOGIN_SPACING: Duration = Duration::from_secs(5);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(12);
const OPERATION_TIMEOUT: Duration = Duration::from_secs(45);

const TTL_CHANNELS: Duration = Duration::from_secs(10);
const TTL_OBJECTS: Duration = Duration::from_secs(10);
const TTL_METADATA: Duration = Duration::from_secs(15);
const TTL_STATIC: Duration = Duration::from_secs(900);
const TTL_ARCHIVE_JPEG: Duration = Duration::from_secs(300);

#[derive(Clone, Copy, Debug)]
pub(crate) enum CacheScope {
    Channels,
    Devices,
    Settings,
    Users,
    Scripts,
    All,
}

#[derive(Clone)]
pub struct TrassirManager {
    nodes: HashMap<String, Arc<Node>>,
    mutated_at: Arc<Mutex<HashMap<String, i64>>>,
}

impl TrassirManager {
    pub fn new(configs: HashMap<String, ServerConfig>) -> Result<Self> {
        Self {
            nodes: HashMap::new(),
            mutated_at: Arc::new(Mutex::new(HashMap::new())),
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
        Ok(Self {
            nodes,
            mutated_at: Arc::clone(&self.mutated_at),
        })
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

    fn node_arc(&self, id: &str) -> Result<Arc<Node>> {
        self.nodes
            .get(id)
            .cloned()
            .ok_or_else(|| anyhow!("unknown TRASSIR server"))
    }

    fn writable_node_arc(&self, id: &str) -> Result<Arc<Node>> {
        let node = self.node_arc(id)?;
        ensure!(
            !node.config.read_only,
            "this server is configured as read-only"
        );
        Ok(node)
    }

    pub async fn was_mutated_since(&self, id: &str, polled_at_ms: i64) -> bool {
        let guard = self.mutated_at.lock().await;
        guard.get(id).is_some_and(|&ts| ts > polled_at_ms)
    }

    pub(crate) async fn invalidate_cache(&self, id: &str, scope: CacheScope) {
        if let Ok(node) = self.node_arc(id) {
            node.invalidate_scope(scope).await;
        }
    }

    async fn mark_mutated(&self, id: &str, scope: CacheScope) {
        {
            let mut guard = self.mutated_at.lock().await;
            guard.insert(id.to_owned(), now_unix_millis());
        }
        self.invalidate_cache(id, scope).await;
    }

    #[cfg(test)]
    pub async fn cache_stats(&self) -> CacheStats {
        let mut total = CacheStats::default();
        for node in self.nodes.values() {
            let s = node.cache_stats().await;
            total.hits += s.hits;
            total.misses += s.misses;
            total.coalesced += s.coalesced;
            total.entries += s.entries;
            total.bytes += s.bytes;
        }
        total
    }

    pub async fn health(&self, id: &str) -> Result<Value> {
        let node = self.node_arc(id)?;
        let n = Arc::clone(&node);
        let (val, _) = node
            .health_inflight
            .get_or_try_load(
                "health",
                Duration::ZERO,
                false,
                estimate_json_bytes,
                move || async move { wire::health(n.fetch(Read::Health).await?.json()?) },
            )
            .await?;
        Ok(val)
    }

    pub async fn health_setting(&self, id: &str, field: HealthSetting) -> Result<Value> {
        let response = self.node(id)?.fetch(Read::HealthSetting(field)).await?;
        field.decode(response.json()?)
    }

    #[cfg(test)]
    pub async fn objects(&self, id: &str) -> Result<Vec<Value>> {
        self.objects_with_fresh(id, false).await
    }

    pub async fn objects_with_fresh(&self, id: &str, fresh: bool) -> Result<Vec<Value>> {
        let node = self.node_arc(id)?;
        let n = Arc::clone(&node);
        let (val, _) = node
            .vec_cache
            .get_or_try_load(
                "objects",
                TTL_OBJECTS,
                fresh,
                |v| estimate_json_vec_bytes(v),
                move || async move { wire::objects(n.fetch(Read::Objects).await?.json()?) },
            )
            .await?;
        Ok(val)
    }

    pub async fn channels(&self, id: &str) -> Result<Vec<Value>> {
        self.channels_with_fresh(id, false).await
    }

    pub async fn channels_with_fresh(&self, id: &str, fresh: bool) -> Result<Vec<Value>> {
        let node = self.node_arc(id)?;
        let n = Arc::clone(&node);
        let (val, _) = node
            .vec_cache
            .get_or_try_load(
                "channels",
                TTL_CHANNELS,
                fresh,
                |v| estimate_json_vec_bytes(v),
                move || async move { wire::channels(n.fetch(Read::Channels).await?.json()?) },
            )
            .await?;
        Ok(val)
    }

    pub async fn channel_get_settings_with_fresh(
        &self,
        id: &str,
        guid: &str,
        fresh: bool,
    ) -> Result<Value> {
        let node = self.node_arc(id)?;
        let n = Arc::clone(&node);
        let guid_owned = guid.to_owned();
        let key = format!("channel_settings:{guid}");
        let (val, _) = node
            .json_cache
            .get_or_try_load(
                key,
                TTL_METADATA,
                fresh,
                estimate_json_bytes,
                move || async move {
                    let response = n.fetch(Read::DetectorSource { guid: &guid_owned }).await?;
                    device_inventory::detector_source(&guid_owned, response.json()?)
                },
            )
            .await?;
        Ok(val)
    }

    pub async fn ip_device_drivers_with_fresh(&self, id: &str, fresh: bool) -> Result<Value> {
        let node = self.node_arc(id)?;
        let n = Arc::clone(&node);
        let (val, _) = node
            .json_cache
            .get_or_try_load(
                "driver_families".to_owned(),
                TTL_STATIC,
                fresh,
                estimate_json_bytes,
                move || async move {
                    let response = n.fetch(Read::DriverFamilies).await?;
                    device_inventory::driver_families(response.json()?)
                },
            )
            .await?;
        Ok(val)
    }

    pub async fn ip_device_get_settings_with_fresh(
        &self,
        id: &str,
        device_guid: &str,
        fresh: bool,
    ) -> Result<Value> {
        let node = self.node_arc(id)?;
        let n = Arc::clone(&node);
        let guid = device_guid.to_owned();
        let key = format!("ip_device:{guid}");
        let (val, _) = node
            .json_cache
            .get_or_try_load(
                key,
                TTL_METADATA,
                fresh,
                estimate_json_bytes,
                move || async move {
                    timeout(
                        OPERATION_TIMEOUT,
                        device_inventory::get_ip_device_settings(&n, &guid),
                    )
                    .await
                    .map_err(|_| anyhow!("TRASSIR IP device settings timed out"))?
                },
            )
            .await?;
        Ok(val)
    }

    pub async fn ip_device_add(&self, id: &str, params: AddIpDeviceParams) -> Result<Value> {
        let node = self.writable_node(id)?;
        let res = timeout(
            OPERATION_TIMEOUT,
            device_inventory::add_ip_device(node, params),
        )
        .await
        .map_err(|_| anyhow!("TRASSIR IP device creation timed out"))?;
        self.mark_mutated(id, CacheScope::Devices).await;
        res
    }

    pub async fn ip_device_update(&self, id: &str, params: UpdateIpDeviceParams) -> Result<Value> {
        let node = self.writable_node(id)?;
        let res = timeout(
            OPERATION_TIMEOUT,
            device_inventory::update_ip_device(node, params),
        )
        .await
        .map_err(|_| anyhow!("TRASSIR IP device update timed out"))?;
        self.mark_mutated(id, CacheScope::Devices).await;
        res
    }

    pub async fn ip_device_delete(&self, id: &str, device_guid: &str) -> Result<Value> {
        let node = self.writable_node(id)?;
        let res = timeout(
            OPERATION_TIMEOUT,
            device_inventory::delete_ip_device(node, device_guid),
        )
        .await
        .map_err(|_| anyhow!("TRASSIR IP device deletion timed out"))?;
        self.mark_mutated(id, CacheScope::Devices).await;
        res
    }

    pub async fn camera_move(&self, id: &str, params: MoveCameraParams) -> Result<Value> {
        let node = self.writable_node(id)?;
        let res = timeout(
            OPERATION_TIMEOUT,
            device_inventory::move_camera(node, params),
        )
        .await
        .map_err(|_| anyhow!("TRASSIR camera move timed out"))?;
        self.mark_mutated(id, CacheScope::Devices).await;
        res
    }

    pub async fn ip_device_migrate(
        &self,
        source_id: &str,
        target_id: &str,
        params: MigrateIpDeviceParams,
    ) -> Result<Value> {
        let source_node = if params.disable_source || params.remove_source {
            self.writable_node(source_id)?
        } else {
            self.node(source_id)?
        };
        let target_node = self.writable_node(target_id)?;
        let mutate_source = params.disable_source || params.remove_source;
        let res = timeout(
            OPERATION_TIMEOUT,
            device_inventory::migrate_ip_device(source_node, target_node, params),
        )
        .await
        .map_err(|_| anyhow!("TRASSIR IP device migration timed out"))?;
        if mutate_source {
            self.mark_mutated(source_id, CacheScope::Devices).await;
        }
        self.mark_mutated(target_id, CacheScope::Devices).await;
        res
    }

    #[cfg(test)]
    pub async fn settings_read(
        &self,
        id: &str,
        path: &str,
        include_values: Option<bool>,
    ) -> Result<Value> {
        self.settings_read_with_fresh(id, path, include_values, false)
            .await
    }

    pub async fn settings_read_with_fresh(
        &self,
        id: &str,
        path: &str,
        include_values: Option<bool>,
        fresh: bool,
    ) -> Result<Value> {
        let node = self.node_arc(id)?;
        let n = Arc::clone(&node);
        let path_owned = path.to_owned();
        let key = format!("settings:{path}:{include_values:?}");
        let (val, _) = node
            .json_cache
            .get_or_try_load(
                key,
                TTL_METADATA,
                fresh,
                estimate_json_bytes,
                move || async move {
                    timeout(
                        OPERATION_TIMEOUT,
                        settings::read_settings(&n, &path_owned, include_values),
                    )
                    .await
                    .map_err(|_| anyhow!("TRASSIR settings read timed out"))?
                },
            )
            .await?;
        Ok(val)
    }

    pub async fn settings_set(&self, id: &str, path: &str, value: Value) -> Result<Value> {
        let node = self.writable_node(id)?;
        let res = timeout(
            OPERATION_TIMEOUT,
            settings::write_setting(node, path, &value),
        )
        .await
        .map_err(|_| anyhow!("TRASSIR settings write timed out"))?;
        self.mark_mutated(id, CacheScope::Settings).await;
        res
    }

    pub async fn settings_batch_set(&self, id: &str, entries: Vec<SettingEntry>) -> Result<Value> {
        let node = self.writable_node(id)?;
        let res = timeout(
            OPERATION_TIMEOUT,
            settings::batch_write_settings(node, &entries),
        )
        .await
        .map_err(|_| anyhow!("TRASSIR batch settings write timed out"))?;
        self.mark_mutated(id, CacheScope::Settings).await;
        res
    }

    pub async fn settings_export(&self, id: &str, params: ExportVmsConfigParams) -> Result<Value> {
        let node = self.node_arc(id)?;
        timeout(
            Duration::from_secs(120),
            config_transfer::export_vms_config(node, params),
        )
        .await
        .map_err(|_| anyhow!("TRASSIR settings export timed out"))?
    }

    pub async fn settings_import(&self, id: &str, params: ImportVmsConfigParams) -> Result<Value> {
        let node = self.writable_node_arc(id)?;
        let dry_run = params.dry_run;
        let res = timeout(
            Duration::from_secs(120),
            config_transfer::import_vms_config(node, params),
        )
        .await
        .map_err(|_| anyhow!("TRASSIR settings import timed out"))?;
        if !dry_run {
            self.mark_mutated(id, CacheScope::All).await;
        }
        res
    }

    pub async fn channel_set_settings(
        &self,
        id: &str,
        channel_guid: &str,
        patch: ChannelSettingsPatch,
    ) -> Result<Value> {
        let node = self.writable_node(id)?;
        let res = timeout(
            OPERATION_TIMEOUT,
            settings::set_channel_settings(node, channel_guid, patch),
        )
        .await
        .map_err(|_| anyhow!("TRASSIR channel settings update timed out"))?;
        self.mark_mutated(id, CacheScope::Channels).await;
        self.invalidate_cache(id, CacheScope::Settings).await;
        res
    }

    pub fn is_read_only(&self, id: &str) -> Result<bool> {
        Ok(self.node(id)?.config.read_only)
    }

    fn writable_node(&self, id: &str) -> Result<&Node> {
        let node = self.node(id)?;
        ensure!(
            !node.config.read_only,
            "this server is configured as read-only"
        );
        Ok(node)
    }

    pub async fn user_list_with_fresh(
        &self,
        id: &str,
        after: Option<&str>,
        limit: usize,
        fresh: bool,
    ) -> Result<Value> {
        let node = self.node_arc(id)?;
        let n = Arc::clone(&node);
        let after_owned = after.map(str::to_owned);
        let key = format!("users:{}:{limit}", after.unwrap_or(""));
        let (val, _) = node
            .json_cache
            .get_or_try_load(
                key,
                TTL_METADATA,
                fresh,
                estimate_json_bytes,
                move || async move {
                    timeout(
                        OPERATION_TIMEOUT,
                        users::list(&n, after_owned.as_deref(), limit),
                    )
                    .await
                    .map_err(|_| anyhow!("TRASSIR user list timed out"))?
                },
            )
            .await?;
        Ok(val)
    }

    pub async fn user_get_details_with_fresh(
        &self,
        id: &str,
        user_id: &str,
        fresh: bool,
    ) -> Result<Value> {
        let node = self.node_arc(id)?;
        let n = Arc::clone(&node);
        let uid = user_id.to_owned();
        let key = format!("user_details:{uid}");
        let (val, _) = node
            .json_cache
            .get_or_try_load(
                key,
                TTL_METADATA,
                fresh,
                estimate_json_bytes,
                move || async move {
                    timeout(OPERATION_TIMEOUT, users::details(&n, &uid))
                        .await
                        .map_err(|_| anyhow!("TRASSIR user details timed out"))?
                },
            )
            .await?;
        Ok(val)
    }

    pub async fn user_create(&self, id: &str, params: CreateUserParams) -> Result<Value> {
        let node = self.writable_node(id)?;
        let res = timeout(OPERATION_TIMEOUT, users::create(node, params))
            .await
            .map_err(|_| anyhow!("TRASSIR user creation timed out"))?;
        self.mark_mutated(id, CacheScope::Users).await;
        res
    }

    pub async fn user_assign_cameras(
        &self,
        id: &str,
        user_id: &str,
        base_rights: Option<u64>,
        cameras: Vec<CameraRight>,
        merge: bool,
    ) -> Result<Value> {
        let node = self.writable_node(id)?;
        let res = timeout(
            OPERATION_TIMEOUT,
            users::assign_cameras(node, user_id, base_rights, &cameras, merge),
        )
        .await
        .map_err(|_| anyhow!("TRASSIR camera assignment timed out"))?;
        self.mark_mutated(id, CacheScope::Users).await;
        res
    }

    pub async fn user_delete(&self, id: &str, user_id: &str) -> Result<Value> {
        let node = self.writable_node(id)?;
        let res = timeout(OPERATION_TIMEOUT, users::delete(node, user_id))
            .await
            .map_err(|_| anyhow!("TRASSIR user deletion timed out"))?;
        self.mark_mutated(id, CacheScope::Users).await;
        res
    }

    #[cfg(test)]
    pub async fn group_list(&self, id: &str, after: Option<&str>, limit: usize) -> Result<Value> {
        self.group_list_with_fresh(id, after, limit, false).await
    }

    pub async fn group_list_with_fresh(
        &self,
        id: &str,
        after: Option<&str>,
        limit: usize,
        fresh: bool,
    ) -> Result<Value> {
        let node = self.node_arc(id)?;
        let n = Arc::clone(&node);
        let after_owned = after.map(str::to_owned);
        let key = format!("groups:{}:{limit}", after.unwrap_or(""));
        let (val, _) = node
            .json_cache
            .get_or_try_load(
                key,
                TTL_METADATA,
                fresh,
                estimate_json_bytes,
                move || async move {
                    timeout(
                        OPERATION_TIMEOUT,
                        users::list_groups(&n, after_owned.as_deref(), limit),
                    )
                    .await
                    .map_err(|_| anyhow!("TRASSIR group list timed out"))?
                },
            )
            .await?;
        Ok(val)
    }

    pub async fn group_create(&self, id: &str, params: CreateGroupParams) -> Result<Value> {
        let node = self.writable_node(id)?;
        let res = timeout(OPERATION_TIMEOUT, users::create_group(node, params))
            .await
            .map_err(|_| anyhow!("TRASSIR group creation timed out"))?;
        self.mark_mutated(id, CacheScope::Users).await;
        res
    }

    pub async fn group_assign_cameras(
        &self,
        id: &str,
        group_id: &str,
        base_rights: Option<u64>,
        cameras: Vec<CameraRight>,
        merge: bool,
    ) -> Result<Value> {
        let node = self.writable_node(id)?;
        let res = timeout(
            OPERATION_TIMEOUT,
            users::assign_group_cameras(node, group_id, base_rights, &cameras, merge),
        )
        .await
        .map_err(|_| anyhow!("TRASSIR group camera assignment timed out"))?;
        self.mark_mutated(id, CacheScope::Users).await;
        res
    }

    pub async fn group_delete(&self, id: &str, group_id: &str) -> Result<Value> {
        let node = self.writable_node(id)?;
        let res = timeout(OPERATION_TIMEOUT, users::delete_group(node, group_id))
            .await
            .map_err(|_| anyhow!("TRASSIR group deletion timed out"))?;
        self.mark_mutated(id, CacheScope::Users).await;
        res
    }

    pub async fn user_set_group(
        &self,
        id: &str,
        user_id: &str,
        group_id: Option<&str>,
    ) -> Result<Value> {
        let node = self.writable_node(id)?;
        let res = timeout(
            OPERATION_TIMEOUT,
            users::set_user_group(node, user_id, group_id),
        )
        .await
        .map_err(|_| anyhow!("TRASSIR user group update timed out"))?;
        self.mark_mutated(id, CacheScope::Users).await;
        res
    }

    pub async fn user_update(&self, id: &str, params: UpdateUserParams) -> Result<Value> {
        let node = self.writable_node(id)?;
        let res = timeout(OPERATION_TIMEOUT, users::update(node, params))
            .await
            .map_err(|_| anyhow!("TRASSIR user update timed out"))?;
        self.mark_mutated(id, CacheScope::Users).await;
        res
    }

    pub async fn user_clone_permissions(
        &self,
        source_id: &str,
        target_id: &str,
        mut params: ClonePermissionsParams,
    ) -> Result<Value> {
        let source_node = self.node(source_id)?;
        let target_node = self.writable_node(target_id)?;
        params.same_server = source_id == target_id;
        let res = timeout(
            OPERATION_TIMEOUT,
            users::clone_permissions(source_node, target_node, params),
        )
        .await
        .map_err(|_| anyhow!("TRASSIR permission clone timed out"))?;
        self.mark_mutated(target_id, CacheScope::Users).await;
        res
    }

    pub async fn channel_stream_url(&self, id: &str, params: StreamUrlParams) -> Result<Value> {
        let node = self.node_arc(id)?;
        timeout(
            OPERATION_TIMEOUT,
            media_archive::channel_stream_url(node, params),
        )
        .await
        .map_err(|_| anyhow!("TRASSIR stream URL request timed out"))?
    }

    pub async fn archive_status(
        &self,
        id: &str,
        channel_guid: &str,
        query_type: &str,
        stream: &str,
    ) -> Result<Value> {
        let node = self.node_arc(id)?;
        timeout(
            OPERATION_TIMEOUT,
            media_archive::archive_status(node, channel_guid, query_type, stream),
        )
        .await
        .map_err(|_| anyhow!("TRASSIR archive status timed out"))?
    }

    pub async fn archive_playback_control(
        &self,
        id: &str,
        params: ArchiveCommandParams,
    ) -> Result<Value> {
        let node = self.node_arc(id)?;
        timeout(
            OPERATION_TIMEOUT,
            media_archive::archive_playback_control(node, params),
        )
        .await
        .map_err(|_| anyhow!("TRASSIR archive playback command timed out"))?
    }

    pub async fn archive_export_local(&self, id: &str, params: LocalExportParams) -> Result<Value> {
        let node = self.writable_node(id)?;
        timeout(
            OPERATION_TIMEOUT,
            media_archive::archive_export_local(node, params),
        )
        .await
        .map_err(|_| anyhow!("TRASSIR local archive export timed out"))?
    }

    pub async fn archive_export_tasks(
        &self,
        id: &str,
        cancel_task_id: Option<&str>,
    ) -> Result<Value> {
        let node = if cancel_task_id.is_some() {
            self.writable_node(id)?
        } else {
            self.node(id)?
        };
        timeout(
            OPERATION_TIMEOUT,
            media_archive::archive_export_tasks(node, cancel_task_id),
        )
        .await
        .map_err(|_| anyhow!("TRASSIR export tasks request timed out"))?
    }

    pub async fn archive_jit_export(&self, id: &str, params: JitExportParams) -> Result<Value> {
        let node = self.node(id)?;
        timeout(
            OPERATION_TIMEOUT,
            media_archive::archive_jit_export(node, params),
        )
        .await
        .map_err(|_| anyhow!("TRASSIR JIT archive export timed out"))?
    }

    pub async fn ptz_execute(&self, id: &str, params: PtzControlParams) -> Result<Value> {
        let node = self.writable_node(id)?;
        timeout(OPERATION_TIMEOUT, media_archive::ptz_execute(node, params))
            .await
            .map_err(|_| anyhow!("TRASSIR PTZ command timed out"))?
    }

    #[cfg(test)]
    pub async fn script_list(&self, id: &str, filter_type: Option<&str>) -> Result<Value> {
        self.script_list_with_fresh(id, filter_type, false).await
    }

    pub async fn script_list_with_fresh(
        &self,
        id: &str,
        filter_type: Option<&str>,
        fresh: bool,
    ) -> Result<Value> {
        let node = self.node_arc(id)?;
        let n = Arc::clone(&node);
        let ft = filter_type.map(str::to_owned);
        let key = format!("scripts:{}", filter_type.unwrap_or(""));
        let (val, _) = node
            .json_cache
            .get_or_try_load(
                key,
                TTL_METADATA,
                fresh,
                estimate_json_bytes,
                move || async move {
                    timeout(
                        OPERATION_TIMEOUT,
                        scripts_objects::script_list(&n, ft.as_deref()),
                    )
                    .await
                    .map_err(|_| anyhow!("TRASSIR script list timed out"))?
                },
            )
            .await?;
        Ok(val)
    }

    #[cfg(test)]
    pub async fn script_inspect(&self, id: &str, script_guid: &str) -> Result<Value> {
        self.script_inspect_with_fresh(id, script_guid, false).await
    }

    pub async fn script_inspect_with_fresh(
        &self,
        id: &str,
        script_guid: &str,
        fresh: bool,
    ) -> Result<Value> {
        let node = self.node_arc(id)?;
        let n = Arc::clone(&node);
        let guid = script_guid.to_owned();
        let key = format!("script_inspect:{guid}");
        let (val, _) = node
            .json_cache
            .get_or_try_load(
                key,
                TTL_METADATA,
                fresh,
                estimate_json_bytes,
                move || async move {
                    timeout(
                        OPERATION_TIMEOUT,
                        scripts_objects::script_inspect(&n, &guid),
                    )
                    .await
                    .map_err(|_| anyhow!("TRASSIR script inspect timed out"))?
                },
            )
            .await?;
        Ok(val)
    }

    pub async fn script_toggle_or_run(
        &self,
        id: &str,
        script_guid: &str,
        enable: Option<bool>,
        force_run: bool,
    ) -> Result<Value> {
        let node = self.writable_node(id)?;
        let res = timeout(
            OPERATION_TIMEOUT,
            scripts_objects::script_toggle_or_run(node, script_guid, enable, force_run),
        )
        .await
        .map_err(|_| anyhow!("TRASSIR script control timed out"))?;
        self.mark_mutated(id, CacheScope::Scripts).await;
        res
    }

    pub async fn script_deploy(&self, id: &str, params: DeployScriptParams) -> Result<Value> {
        let node = self.writable_node(id)?;
        let res = timeout(
            OPERATION_TIMEOUT,
            scripts_objects::script_deploy(node, params),
        )
        .await
        .map_err(|_| anyhow!("TRASSIR script deploy timed out"))?;
        self.mark_mutated(id, CacheScope::Scripts).await;
        res
    }

    pub async fn object_call_method(
        &self,
        id: &str,
        object_guid: &str,
        method: &str,
        params: &serde_json::Map<String, Value>,
    ) -> Result<Value> {
        let node = self.writable_node(id)?;
        let res = timeout(
            OPERATION_TIMEOUT,
            scripts_objects::object_call_method(node, object_guid, method, params),
        )
        .await
        .map_err(|_| anyhow!("TRASSIR object method call timed out"))?;
        self.mark_mutated(id, CacheScope::All).await;
        res
    }

    pub async fn hardware_trigger(
        &self,
        id: &str,
        device_guid: &str,
        output_key: &str,
        value: &Value,
    ) -> Result<Value> {
        let node = self.writable_node(id)?;
        let res = timeout(
            OPERATION_TIMEOUT,
            scripts_objects::hardware_trigger(node, device_guid, output_key, value),
        )
        .await
        .map_err(|_| anyhow!("TRASSIR hardware trigger timed out"))?;
        self.mark_mutated(id, CacheScope::All).await;
        res
    }

    pub async fn script_delete(&self, id: &str, script_guid: &str) -> Result<Value> {
        let node = self.writable_node(id)?;
        let res = timeout(
            OPERATION_TIMEOUT,
            scripts_objects::script_delete(node, script_guid),
        )
        .await
        .map_err(|_| anyhow!("TRASSIR script deletion timed out"))?;
        self.mark_mutated(id, CacheScope::Scripts).await;
        res
    }

    pub async fn user_audit_report(
        &self,
        id: &str,
        after: Option<&str>,
        limit: usize,
        include_collector: bool,
    ) -> Result<Value> {
        let node = self.node(id)?;
        timeout(
            OPERATION_TIMEOUT,
            users::audit_report(node, after, limit, include_collector),
        )
        .await
        .map_err(|_| anyhow!("TRASSIR user audit report timed out"))?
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

    #[cfg(test)]
    pub async fn screenshot(
        &self,
        id: &str,
        channel: &str,
        timestamp: Option<&str>,
    ) -> Result<Vec<u8>> {
        self.screenshot_with_fresh(id, channel, timestamp, false)
            .await
    }

    pub async fn screenshot_with_fresh(
        &self,
        id: &str,
        channel: &str,
        timestamp: Option<&str>,
        fresh: bool,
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
        let node = self.node_arc(id)?;
        let n = Arc::clone(&node);
        let ch = channel.to_owned();
        let ts = timestamp.map(str::to_owned);
        let is_archived = ts.as_deref().is_some_and(|v| v != "0");
        let ttl = if is_archived {
            TTL_ARCHIVE_JPEG
        } else {
            Duration::ZERO
        };
        let key = format!("jpeg:{ch}:{}", ts.as_deref().unwrap_or("live"));
        let (bytes, _) = node
            .jpeg_cache
            .get_or_try_load(key, ttl, fresh, Vec::len, move || async move {
                n.fetch(Read::Screenshot {
                    channel: &ch,
                    timestamp: ts.as_deref(),
                })
                .await?
                .jpeg()
            })
            .await?;
        Ok(bytes)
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
    SettingsRoot,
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
    legacy_tls: Option<legacy_tls::Client>,
    prefer_legacy_tls: AtomicBool,
    sessions: Sessions,
    event_readers: events::Readers,
    next_login: Arc<Mutex<Option<Instant>>>,
    json_cache: TtlCache<String, Value>,
    vec_cache: TtlCache<&'static str, Vec<Value>>,
    jpeg_cache: TtlCache<String, Vec<u8>>,
    health_inflight: TtlCache<&'static str, Value>,
}

impl Node {
    async fn invalidate_scope(&self, scope: CacheScope) {
        match scope {
            CacheScope::Channels => {
                self.vec_cache.invalidate(&"channels").await;
                self.vec_cache.invalidate(&"objects").await;
            }
            CacheScope::Devices => {
                self.vec_cache.invalidate(&"channels").await;
                self.vec_cache.invalidate(&"objects").await;
                self.json_cache
                    .invalidate_where(|k| k.starts_with("ip_device:") || k.starts_with("settings:"))
                    .await;
            }
            CacheScope::Settings => {
                self.json_cache
                    .invalidate_where(|k| {
                        k == "webserver_ports"
                            || k.starts_with("settings:")
                            || k.starts_with("channel_settings:")
                            || k.starts_with("ip_device:")
                    })
                    .await;
            }
            CacheScope::Users => {
                self.json_cache
                    .invalidate_where(|k| {
                        k.starts_with("users:")
                            || k.starts_with("groups:")
                            || k.starts_with("user_details:")
                    })
                    .await;
            }
            CacheScope::Scripts => {
                self.vec_cache.invalidate(&"objects").await;
                self.json_cache
                    .invalidate_where(|k| {
                        k.starts_with("scripts:") || k.starts_with("script_inspect:")
                    })
                    .await;
            }
            CacheScope::All => {
                self.vec_cache.invalidate_where(|_| true).await;
                self.json_cache.invalidate_where(|_| true).await;
            }
        }
    }

    #[cfg(test)]
    async fn cache_stats(&self) -> CacheStats {
        let s1 = self.json_cache.stats().await;
        let s2 = self.vec_cache.stats().await;
        let s3 = self.jpeg_cache.stats().await;
        let s4 = self.health_inflight.stats().await;
        CacheStats {
            hits: s1.hits + s2.hits + s3.hits + s4.hits,
            misses: s1.misses + s2.misses + s3.misses + s4.misses,
            coalesced: s1.coalesced + s2.coalesced + s3.coalesced + s4.coalesced,
            entries: s1.entries + s2.entries + s3.entries + s4.entries,
            bytes: s1.bytes + s2.bytes + s3.bytes + s4.bytes,
        }
    }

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
        let legacy_tls = if let Some(pem) = &config.ca_pem {
            let certificates = reqwest::Certificate::from_pem_bundle(pem.as_bytes())
                .map_err(|_| anyhow!("invalid TRASSIR CA certificate bundle"))?;
            ensure!(
                !certificates.is_empty(),
                "empty TRASSIR CA certificate bundle"
            );
            for certificate in certificates {
                builder = builder.add_root_certificate(certificate);
            }
            Some(legacy_tls::Client::new(&base, pem)?)
        } else {
            None
        };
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
            legacy_tls,
            prefer_legacy_tls: AtomicBool::new(false),
            sessions: Sessions::default(),
            event_readers: events::Readers::default(),
            next_login,
            json_cache: TtlCache::new(512, 24 * 1024 * 1024),
            vec_cache: TtlCache::new(8, 16 * 1024 * 1024),
            jpeg_cache: TtlCache::new(64, 48 * 1024 * 1024),
            health_inflight: TtlCache::new(4, 256 * 1024),
        })
    }

    pub(super) async fn get(
        &self,
        url: Url,
        bearer: Option<&str>,
        limit: usize,
    ) -> Result<wire::Response> {
        self.request(Method::GET, url, bearer, None, limit, false)
            .await
    }

    async fn request(
        &self,
        method: Method,
        url: Url,
        bearer: Option<&str>,
        body_payload: Option<(&str, &str)>,
        limit: usize,
        raw_binary: bool,
    ) -> Result<wire::Response> {
        if !self.prefer_legacy_tls.load(Ordering::Relaxed) {
            let mut request = if method == Method::POST {
                self.client.post(url.clone())
            } else {
                self.client.get(url.clone())
            };
            if let Some(token) = bearer {
                request = request.bearer_auth(token);
            }
            if let Some((content_type, body)) = body_payload {
                request = request
                    .header(CONTENT_TYPE, content_type)
                    .body(body.to_owned());
            }
            match wire::Response::from_reqwest(request, limit, raw_binary).await {
                Ok(response) => return Ok(response),
                Err(wire::RequestError::Other(err)) => return Err(err),
                Err(wire::RequestError::Connect) => {}
            }
        }
        let Some(legacy) = &self.legacy_tls else {
            return Err(anyhow!(
                "TRASSIR TLS or TCP connection failed (CA certificate may be required)"
            ));
        };
        let response = legacy
            .send(legacy_tls::SendRequest {
                method,
                url: &url,
                bearer,
                body_payload,
                limit,
                raw_binary,
                request_timeout: REQUEST_TIMEOUT,
            })
            .await?;
        self.prefer_legacy_tls.store(true, Ordering::Relaxed);
        Ok(response)
    }

    pub(super) async fn user_write_segments(&self, segments: &[&str]) -> Result<Value> {
        ensure!(
            !self.config.read_only,
            "this server is configured as read-only"
        );
        self.send_segments(Identity::User, Method::GET, segments, &[], None, false)
            .await?
            .json()
    }

    pub(super) async fn user_post_segments(
        &self,
        segments: &[&str],
        form_body: &str,
    ) -> Result<Value> {
        ensure!(
            !self.config.read_only,
            "this server is configured as read-only"
        );
        self.send_segments(
            Identity::User,
            Method::POST,
            segments,
            &[],
            Some(("application/x-www-form-urlencoded", form_body)),
            false,
        )
        .await?
        .json()
    }

    pub(super) async fn call_json(
        &self,
        identity: Identity,
        method: Method,
        segments: &[&str],
        query: &[(&str, &str)],
        json_body: Option<&str>,
    ) -> Result<Value> {
        self.send_segments(
            identity,
            method,
            segments,
            query,
            json_body.map(|b| ("application/json", b)),
            false,
        )
        .await?
        .json()
    }

    pub(super) async fn download_binary(
        &self,
        identity: Identity,
        segments: &[&str],
        query: &[(&str, &str)],
    ) -> Result<Vec<u8>> {
        self.send_segments(identity, Method::GET, segments, query, None, true)
            .await?
            .binary()
    }

    pub(super) async fn read_path_segments(&self, segments: &[&str]) -> Result<Value> {
        self.send_segments(Identity::User, Method::GET, segments, &[], None, false)
            .await?
            .json()
    }

    async fn send_segments(
        &self,
        identity: Identity,
        method: Method,
        segments: &[&str],
        query: &[(&str, &str)],
        body_payload: Option<(&str, &str)>,
        export_binary: bool,
    ) -> Result<wire::Response> {
        let limit = if export_binary {
            wire::EXPORT_LIMIT
        } else {
            wire::JSON_LIMIT
        };
        let raw_binary = export_binary;
        let build_url = |sid: &str| -> Result<Url> {
            let mut url = self.base.clone();
            url.path_segments_mut()
                .map_err(|_| anyhow!("invalid TRASSIR server URL"))?
                .clear()
                .extend(segments);
            {
                let mut pairs = url.query_pairs_mut();
                for (k, v) in query {
                    pairs.append_pair(k, v);
                }
                pairs.append_pair("sid", sid);
            }
            Ok(url)
        };
        timeout(OPERATION_TIMEOUT, async {
            let sid = self.session(identity, None).await?;
            match self
                .request(
                    method.clone(),
                    build_url(&sid)?,
                    None,
                    body_payload,
                    limit,
                    raw_binary,
                )
                .await
            {
                Err(error) if error.is::<wire::ExpiredSession>() => {
                    let fresh = self.session(identity, Some(&sid)).await?;
                    self.request(
                        method,
                        build_url(&fresh)?,
                        None,
                        body_payload,
                        limit,
                        raw_binary,
                    )
                    .await
                }
                result => result,
            }
        })
        .await
        .map_err(|_| anyhow!("TRASSIR operation timed out"))?
    }

    pub(super) async fn activate_stream_token(&self, port: u16, token: &str) -> Result<()> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpStream;
        ensure!(port != 0, "invalid TRASSIR videoserver port");
        let host = self
            .base
            .host_str()
            .ok_or_else(|| anyhow!("invalid TRASSIR server URL"))?;
        let host_unbracketed = host.trim_start_matches('[').trim_end_matches(']');
        timeout(Duration::from_secs(4), async {
            let mut tcp = TcpStream::connect((host_unbracketed, port))
                .await
                .map_err(|_| anyhow!("could not connect to TRASSIR stream port"))?;
            let req = format!(
                "GET /{token} HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\n\r\n"
            );
            tcp.write_all(req.as_bytes())
                .await
                .map_err(|_| anyhow!("failed to open TRASSIR stream token"))?;
            let mut buf = [0u8; 256];
            let n = tcp
                .read(&mut buf)
                .await
                .map_err(|_| anyhow!("failed to read TRASSIR stream response"))?;
            ensure!(n > 0, "empty TRASSIR stream activation response");
            Ok::<_, anyhow::Error>(())
        })
        .await
        .map_err(|_| anyhow!("TRASSIR stream activation timed out"))?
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
        let mut url = self.base.join("login")?;
        {
            let mut query = url.query_pairs_mut();
            match identity {
                Identity::User => {
                    query.append_pair("username", &self.config.username);
                    query.append_pair("password", &self.config.password);
                }
                Identity::Sdk => {
                    query.append_pair("password", self.sdk_password()?);
                }
            }
        }
        {
            let mut next = self.next_login.lock().await;
            if let Some(when) = *next {
                sleep_until(when).await;
            }
            *next = Some(Instant::now() + LOGIN_SPACING);
        }
        let value = self.get(url, None, wire::LOGIN_LIMIT).await?.json()?;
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
            let mut url = self.base.join("events")?;
            url.query_pairs_mut()
                .append_pair("password", self.sdk_password()?);
            return self.get(url, None, wire::JSON_LIMIT).await;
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
        let (url, use_bearer) = self.session_request(op, &sid)?;
        match self
            .get(url, use_bearer.then_some(sid.as_str()), limit)
            .await
        {
            Err(error) if error.is::<wire::ExpiredSession>() => {
                let fresh = self.session(identity, Some(&sid)).await?;
                let (url, use_bearer) = self.session_request(op, &fresh)?;
                self.get(url, use_bearer.then_some(fresh.as_str()), limit)
                    .await
            }
            result => result,
        }
    }

    fn session_request(&self, op: Read<'_>, sid: &str) -> Result<(Url, bool)> {
        let detector_path;
        let user_path;
        let path = match op {
            Read::Health => "health",
            Read::HealthSetting(field) => field.path(),
            Read::SettingsRoot => "settings/",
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
                return Ok((url, true));
            }
        }
        url.query_pairs_mut().append_pair("sid", sid);
        Ok((url, false))
    }
}

/// Encodes a form `key=value` pair with RFC 3986 `%20` spaces rather than `+`,
/// because TRASSIR's `/settings/` POST handler percent-decodes `%XX` literally
/// without translating `+` back into spaces.
pub(super) fn encode_form_kv(key: &str, value: &str) -> String {
    let mut url = Url::parse("https://form.invalid/").expect("valid constant url");
    url.query_pairs_mut().append_pair(key, value);
    url.query().unwrap_or_default().replace('+', "%20")
}
