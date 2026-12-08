use crate::{
    analytics::{AnalyticsProfile, EventsQuery},
    inventory,
    openapi::build_mcp_openapi_spec,
    policy::{extract_bearer_token, hash_mcp_token, McpTokenPolicy, Operation, Policy, DENIED},
    registry::{Registry, Snapshot},
    telegram::{extract_safe_action_context, ActionOutcome, McpActionEvent, TelegramNotifier},
    trassir::{
        ip_devices, AddIpDeviceParams, ArchiveCommandParams, CacheScope, CameraRight,
        ChannelSettingsPatch, ClonePermissionsParams, CreateGroupParams, CreateUserParams,
        DeployScriptParams, EventStream, ExportVmsConfigParams, HealthSetting,
        ImportVmsConfigParams, JitExportParams, LocalExportParams, MigrateIpDeviceParams,
        MoveCameraParams, PtzControlParams, SettingEntry, StreamUrlParams, TrassirManager,
        UpdateIpDeviceParams, UpdateUserParams, DEFAULT_CAMERA_USER_BASE_RIGHTS,
    },
};
use base64::{engine::general_purpose::STANDARD, Engine};
use rmcp::{
    handler::server::{router::tool::ToolRouter, tool::ToolCallContext, wrapper::Parameters},
    model::{
        CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, ErrorData,
        ListToolsResult,
    },
    schemars, tool, tool_handler, tool_router, ServerHandler,
};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::time::{Duration, Instant};
use tokio::{task::JoinSet, time::timeout};

tokio::task_local! {
    static ACTIVE_CALLER: CallerContext;
    static ACTIVE_SNAPSHOT: Snapshot;
}

#[derive(Clone, Copy)]
struct CallerContext {
    token_digest: Option<[u8; 32]>,
    transport: &'static str,
    fresh: bool,
}

const REGISTRY_UNAVAILABLE: &str = "Не удалось загрузить актуальный реестр серверов из PostgreSQL.";
const MAX_FLEET_NODES: usize = 32;
const FLEET_PARALLELISM: usize = 4;
const FLEET_NODE_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_SEARCH_RESULTS: usize = 100;
const MAX_SCREENSHOTS: usize = 4;
const MAX_BATCH_IMAGE_BYTES: usize = 8 * 1024 * 1024;
const POLL_CACHE_HEALTH_MAX_AGE_SECS: i64 = 60;
const POLL_CACHE_CHANNELS_MAX_AGE_SECS: i64 = 180;
const POLL_CACHE_OBJECTS_MAX_AGE_SECS: i64 = 180;

#[derive(Clone)]
pub struct TrassirMcpServer {
    registry: Registry,
    notifier: TelegramNotifier,
    stdio_token_digest: Option<[u8; 32]>,
    rest_peer: std::sync::Arc<
        tokio::sync::OnceCell<(
            rmcp::service::Peer<rmcp::RoleServer>,
            tokio::io::DuplexStream,
        )>,
    >,
    tool_router: ToolRouter<Self>,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct ServerInput {
    /// Идентификатор из list_servers.
    server_id: String,
    /// При true принудительно обходит кэш и читает данные напрямую с TRASSIR.
    #[serde(default)]
    fresh: Option<bool>,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct SettingInput {
    server_id: String,
    field: HealthSetting,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct UserListInput {
    server_id: String,
    after: Option<String>,
    limit: Option<usize>,
    #[serde(default)]
    fresh: Option<bool>,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct UserAuditInput {
    server_id: String,
    after: Option<String>,
    limit: Option<usize>,
    /// Читать ли накопленный журнал скрипта "MCP Audit Collector" (если он развёрнут на сервере, по умолчанию true).
    include_collector: Option<bool>,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct UserDetailsInput {
    server_id: String,
    user_id: String,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct UserCreateInput {
    server_id: String,
    /// Имя новой учётной записи VMS.
    username: String,
    /// Пароль новой учётной записи VMS.
    password: String,
    /// Базовые глобальные права (по умолчанию 256: экспорт/скриншоты разрешены только для доступных по ACL камер).
    base_rights: Option<u64>,
    /// Разрешить веб-доступ/мобильное приложение (по умолчанию true).
    enable_web: Option<bool>,
    /// Разрешить удалённое подключение (по умолчанию true).
    enable_remote: Option<bool>,
    /// Разрешить локальный вход (по умолчанию true).
    enable_local: Option<bool>,
    /// Список камер и прав для назначения сразу после создания.
    cameras: Option<Vec<CameraRight>>,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct UserAssignCamerasInput {
    server_id: String,
    user_id: String,
    /// Новая маска base_rights (если не указана, сохраняется текущая).
    base_rights: Option<u64>,
    /// Список локальных камер и прав (по умолчанию заменяет ACL; при merge=true добавляет/обновляет в существующем ACL).
    cameras: Vec<CameraRight>,
    /// Если true — добавить или обновить переданные камеры поверх существующего ACL пользователя (по умолчанию false).
    merge: Option<bool>,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct GroupCreateInput {
    server_id: String,
    /// Название новой группы пользователей VMS.
    name: String,
    /// Базовые глобальные права группы (по умолчанию 256: скриншоты/экспорт разрешены только на назначенные по ACL камеры).
    base_rights: Option<u64>,
    /// Список камер и прав для назначения группе сразу после создания.
    cameras: Option<Vec<CameraRight>>,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct GroupAssignCamerasInput {
    server_id: String,
    group_id: String,
    /// Новая маска base_rights (если не указана, сохраняется текущая).
    base_rights: Option<u64>,
    /// Список локальных камер и прав (по умолчанию заменяет ACL группы; при merge=true добавляет/обновляет в существующем ACL).
    cameras: Vec<CameraRight>,
    /// Если true — добавить или обновить переданные камеры поверх существующего ACL группы (по умолчанию false).
    merge: Option<bool>,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct GroupIdInput {
    server_id: String,
    group_id: String,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct UserSetGroupInput {
    server_id: String,
    user_id: String,
    /// GUID группы из group_list/group_create (null или пустая строка — исключить из группы).
    group_id: Option<String>,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct UserUpdateInput {
    server_id: String,
    user_id: String,
    name: Option<String>,
    password: Option<String>,
    base_rights: Option<u64>,
    enable_web: Option<bool>,
    enable_remote: Option<bool>,
    enable_local: Option<bool>,
    can_change_password: Option<bool>,
    ptz_priority: Option<u64>,
    notes: Option<String>,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct UserClonePermissionsInput {
    source_server_id: String,
    source_user_id: String,
    target_server_id: String,
    target_user_id: String,
    /// Карта соответствия GUID каналов при переносе между серверами: source_channel_guid -> target_channel_guid.
    channel_map: Option<HashMap<String, String>>,
    /// Пропускать каналы источника, которых нет на целевом сервере (по умолчанию false — ошибка при отсутствии канала).
    skip_unmapped: Option<bool>,
    /// Добавить перенесённые права к уже существующему ACL целевого пользователя вместо полной замены (по умолчанию false).
    merge: Option<bool>,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct FleetUserCreateInput {
    /// Без списка пользователь создаётся на первых доступных узлах с правом записи. За раз можно указать до 32.
    server_ids: Option<Vec<String>>,
    username: String,
    password: String,
    base_rights: Option<u64>,
    enable_web: Option<bool>,
    enable_remote: Option<bool>,
    enable_local: Option<bool>,
    /// Карта server_id -> список камер и прав для назначения на конкретном узле.
    cameras_by_server: Option<HashMap<String, Vec<CameraRight>>>,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct ChannelInput {
    server_id: String,
    /// Точное значение guid из list_channels.
    channel_guid: String,
    /// Поле server_guid исходного сервера сетевого канала, если нужно уточнение.
    source_server_guid: Option<String>,
    #[serde(default)]
    fresh: Option<bool>,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct LocalChannelInput {
    server_id: String,
    channel_guid: String,
    #[serde(default)]
    fresh: Option<bool>,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct ScreenshotInput {
    server_id: String,
    channel_guid: String,
    /// Время кадра по правилам TRASSIR. Пример: 2025-04-20T18:30:00.
    timestamp: Option<String>,
    #[serde(default)]
    fresh: Option<bool>,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct EventsInput {
    server_id: String,
    /// Точное значение поля type, например Motion Start.
    event_type: Option<String>,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct PollInput {
    server_id: String,
    cursor: Option<String>,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct TableInput {
    server_id: String,
    table: String,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
enum AnalyticsQueryId {
    EventsByChannel,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct AnalyticsQueryInput {
    server_id: String,
    query_id: AnalyticsQueryId,
    query: EventsQuery,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
enum AnalyticsModule {
    Events,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct AnalyticsSearchInput {
    server_id: String,
    module: AnalyticsModule,
    query: EventsQuery,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct TreeInput {
    server_id: String,
    root_guid: Option<String>,
    class: Option<String>,
    max_depth: Option<usize>,
    #[serde(default)]
    fresh: Option<bool>,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct FleetInput {
    /// Без списка проверяются первые доступные узлы. За раз можно указать до 32.
    server_ids: Option<Vec<String>>,
    #[serde(default)]
    fresh: Option<bool>,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct SearchInput {
    /// Подстрока имени или GUID канала без учёта регистра.
    query: String,
    server_ids: Option<Vec<String>>,
    limit: Option<usize>,
    #[serde(default)]
    fresh: Option<bool>,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct BatchScreenshotInput {
    /// От одного до четырёх запросов. Индекс связывает кадр с его запросом.
    items: Vec<ScreenshotInput>,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct SettingsReadInput {
    server_id: String,
    /// Путь внутри /settings/, например "" (корень), "webserver/", "channels/Fqaug4t7/" или "channels/Fqaug4t7/name".
    path: String,
    /// Читать ли значения ключей при запросе директории (по умолчанию true для непустых директорий).
    include_values: Option<bool>,
    #[serde(default)]
    fresh: Option<bool>,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct SettingsSetInput {
    server_id: String,
    /// Полный путь до ключа настройки, например channels/Fqaug4t7/name или webserver/http_port.
    path: String,
    value: Value,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct SettingsBatchSetInput {
    server_id: String,
    entries: Vec<SettingEntry>,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct SettingsExportInput {
    server_id: String,
    /// Разделы /settings/ для экспорта (если не указаны — стандартный безопасный набор системных разделов).
    sections: Option<Vec<String>>,
    /// Включить настройки локальных каналов (по умолчанию true).
    include_channels: Option<bool>,
    /// Включить безопасные настройки IP-устройств без паролей (по умолчанию true).
    include_ip_devices: Option<bool>,
    /// Включить скрипты/правила TRASSIR без секретных параметров (по умолчанию true).
    include_scripts: Option<bool>,
    /// Включить список групп и пользователей VMS без паролей (по умолчанию false).
    include_users_and_groups: Option<bool>,
    /// Максимальное число локальных каналов в снимке (1..500, по умолчанию 100).
    max_channels: Option<usize>,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct SettingsImportInput {
    server_id: String,
    /// Экспортированный JSON-снимок формата trassir_vms.config.v1 (или объект с полями settings/channels/scripts).
    config: Value,
    /// Если true — только проверить изменения и вернуть план без записи в TRASSIR (по умолчанию false).
    dry_run: Option<bool>,
    /// Ограничить импорт разделов /settings/ указанным списком.
    sections: Option<Vec<String>>,
    /// Применять разделы из config.settings (по умолчанию true).
    apply_settings: Option<bool>,
    /// Применять настройки локальных каналов из config.channels (по умолчанию true).
    apply_channels: Option<bool>,
    /// Сопоставлять канал по имени, если GUID не найден на целевом сервере (по умолчанию false).
    match_channels_by_name: Option<bool>,
    /// Разворачивать скрипты/правила из config.scripts через script_deploy (по умолчанию false).
    apply_scripts: Option<bool>,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct ChannelSetSettingsInput {
    server_id: String,
    channel_guid: String,
    name: Option<String>,
    folder: Option<String>,
    detectors_source_stream: Option<String>,
    record_mode_local: Option<String>,
    record_manual: Option<bool>,
    record_on_sound: Option<bool>,
    archive_storage_days_main: Option<u32>,
    archive_storage_days_sub: Option<u32>,
    flip: Option<String>,
    rotate: Option<u16>,
    aspect_ratio: Option<String>,
    software_md_enable: Option<bool>,
    generate_motion_events: Option<bool>,
    generate_sound_events: Option<bool>,
    health_ignore: Option<bool>,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct IpDeviceIdInput {
    server_id: String,
    device_guid: String,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct IpDeviceAddInput {
    server_id: String,
    /// Семейство драйвера из ip_device_drivers (например ONVIF, RTSP, TRASSIR).
    family: String,
    ip: String,
    port: Option<u16>,
    username: Option<String>,
    password: Option<String>,
    model: Option<String>,
    enabled: Option<bool>,
    economy_mode: Option<bool>,
    name: Option<String>,
    folder: Option<String>,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct IpDeviceUpdateInput {
    server_id: String,
    device_guid: String,
    name: Option<String>,
    channel00_guid: Option<String>,
    folder: Option<String>,
    connection_ip: Option<String>,
    connection_port: Option<u16>,
    connection_username: Option<String>,
    connection_password: Option<String>,
    grabber_enabled: Option<bool>,
    economy_mode: Option<bool>,
    channel00_name: Option<String>,
    channel00_folder: Option<String>,
    channel00_resolution: Option<String>,
    channel00_fps: Option<u32>,
    channel00_video_bitrate: Option<u32>,
    channel00_codec: Option<String>,
    channel00_ext_enabled: Option<bool>,
    channel00_ext_fps: Option<u32>,
    channel00_ext_video_bitrate: Option<u32>,
    channel00_ext_resolution: Option<String>,
    reboot: Option<bool>,
    synchronize_time: Option<bool>,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct CameraMoveInput {
    server_id: String,
    channel_guid: String,
    new_folder: Option<String>,
    new_name: Option<String>,
    new_connection_ip: Option<String>,
    new_connection_port: Option<u16>,
    new_connection_username: Option<String>,
    new_connection_password: Option<String>,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct IpDeviceMigrateInput {
    source_server_id: String,
    target_server_id: String,
    device_guid: String,
    override_ip: Option<String>,
    override_port: Option<u16>,
    override_username: Option<String>,
    override_password: Option<String>,
    new_name: Option<String>,
    new_folder: Option<String>,
    /// Перенести права доступа по этому каналу для совпадающих по имени групп и пользователей с исходного сервера на целевой (по умолчанию false).
    copy_permissions: Option<bool>,
    /// Отключить исходное IP-устройство после создания копии на целевом сервере.
    disable_source: Option<bool>,
    /// Удалить исходное IP-устройство после создания копии на целевом сервере.
    remove_source: Option<bool>,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct StreamUrlInput {
    server_id: String,
    channel_guid: String,
    /// Формат контейнера: rtsp (по умолчанию), hls, mjpeg, flv, jpeg, custom.
    container: Option<String>,
    /// Поток: main (по умолчанию), sub, archive_main, archive_sub.
    stream: Option<String>,
    quality: Option<u8>,
    framerate: Option<u32>,
    hw: Option<bool>,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct ArchiveStatusInput {
    server_id: String,
    channel_guid: String,
    /// Тип запроса: calendar, timeline, state или all (по умолчанию all).
    query_type: Option<String>,
    /// archive_main (по умолчанию) или archive_sub.
    stream: Option<String>,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct ArchivePlaybackInput {
    server_id: String,
    /// Команда: play, stop, seek, next, prev, frame_first, frame_last, frame_next, frame_prev.
    command: String,
    token: Option<String>,
    channel_guid: Option<String>,
    stream: Option<String>,
    start: Option<String>,
    stop: Option<String>,
    speed: Option<u8>,
    timestamp: Option<String>,
    direction: Option<i8>,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct ArchiveExportLocalInput {
    server_id: String,
    channel_guid: String,
    /// Начало интервала, например "2026-12-07 14:30:00".
    start_time: String,
    /// Конец интервала, например "2026-12-07 14:35:00".
    end_time: String,
    /// Базовое имя файла (без слэшей и ".."), например export_gate.avi.
    filename: String,
    options: Option<Value>,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct ArchiveExportTasksInput {
    server_id: String,
    /// Если указано — отменить указанную задачу локального экспорта.
    cancel_task_id: Option<String>,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct ArchiveJitExportInput {
    server_id: String,
    resource_guid: String,
    /// UNIX timestamp в секундах (10 знаков) или микросекундах (16 знаков).
    start_ts: u64,
    /// UNIX timestamp в секундах (10 знаков) или микросекундах (16 знаков). Максимум +30 минут от start_ts.
    end_ts: u64,
    is_hardware: Option<bool>,
    prefer_substream: Option<bool>,
    /// Вернуть MP4 в Base64 (если размер <= 2 МБ). По умолчанию false.
    include_base64: Option<bool>,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct PtzControlInput {
    server_id: String,
    channel_guid: String,
    /// Команда PTZ: turn, zoom, focus, autofocus, iris, autoiris, position_set, stop, menu_*.
    command: String,
    speed: Option<i8>,
    speed_x: Option<i8>,
    speed_y: Option<i8>,
    pan: Option<f64>,
    tilt: Option<f64>,
    zoom: Option<f64>,
    /// Длительность движения в мс (до 2000) перед автоматическим stop.
    hold_ms: Option<u64>,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct PtzPresetInput {
    server_id: String,
    channel_guid: String,
    /// Действие: goto (preset_goto), save (preset_save), delete (preset_delete), patrol_start (preset_patrol_start).
    action: String,
    preset: u32,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct ScriptListInput {
    server_id: String,
    /// Необязательный фильтр по типу элемента (Script, Rule, Schedule, Loop, EmailAccount).
    item_type: Option<String>,
    #[serde(default)]
    fresh: Option<bool>,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct ScriptIdInput {
    server_id: String,
    script_guid: String,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct ScriptToggleRunInput {
    server_id: String,
    script_guid: String,
    enable: Option<bool>,
    force_run: Option<bool>,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct ScriptDeployInput {
    server_id: String,
    /// Если не указан — создаётся новый скрипт.
    script_guid: Option<String>,
    name: Option<String>,
    script: Option<String>,
    language: Option<String>,
    parameters: Option<String>,
    enable: Option<bool>,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct ObjectCallMethodInput {
    server_id: String,
    object_guid: String,
    method: String,
    params: Option<serde_json::Map<String, Value>>,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct HardwareTriggerInput {
    server_id: String,
    device_guid: String,
    /// Ключ выхода grabber'а, например output00_startup, output00_enable, relay00_startup, relay00_enable.
    output_key: String,
    value: Value,
}

impl TrassirMcpServer {
    pub fn new(registry: Registry) -> Self {
        let notifier = TelegramNotifier::spawn(registry.clone());
        Self {
            registry,
            notifier,
            stdio_token_digest: None,
            rest_peer: std::sync::Arc::new(tokio::sync::OnceCell::new()),
            tool_router: Self::tool_router(),
        }
    }

    pub fn with_stdio_token(mut self, token_digest: Option<[u8; 32]>) -> Self {
        self.stdio_token_digest = token_digest;
        self
    }

    fn current_caller(
        &self,
        context: Option<&rmcp::service::RequestContext<rmcp::RoleServer>>,
    ) -> CallerContext {
        if let Ok(ctx) = ACTIVE_CALLER.try_with(|c| *c) {
            return ctx;
        }
        if let Some(req_ctx) = context {
            if let Some(parts) = req_ctx.extensions.get::<axum::http::request::Parts>() {
                let fresh = parts
                    .headers
                    .get(axum::http::header::CACHE_CONTROL)
                    .and_then(|v| v.to_str().ok())
                    .is_some_and(|v| {
                        let lower = v.to_ascii_lowercase();
                        lower.contains("no-cache") || lower.contains("no-store")
                    });
                if let Some(digest) = parts.extensions.get::<McpTokenDigest>() {
                    return CallerContext {
                        token_digest: Some(digest.0),
                        transport: "http",
                        fresh,
                    };
                }
                if let Some(raw_auth) = parts
                    .headers
                    .get(axum::http::header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    .and_then(extract_bearer_token)
                {
                    return CallerContext {
                        token_digest: hash_mcp_token(raw_auth),
                        transport: "http",
                        fresh,
                    };
                }
            }
        }
        CallerContext {
            token_digest: self.stdio_token_digest,
            transport: "stdio",
            fresh: false,
        }
    }

    pub async fn resolve_token(&self, digest: [u8; 32]) -> Result<Option<McpTokenPolicy>, String> {
        let snap = self
            .registry
            .load()
            .await
            .map_err(|_| REGISTRY_UNAVAILABLE.to_owned())?;
        Ok(snap.tokens.get(&digest).cloned())
    }

    async fn raw_snapshot(&self) -> Result<Snapshot, String> {
        if let Ok(snap) = ACTIVE_SNAPSHOT.try_with(Clone::clone) {
            return Ok(snap);
        }
        self.registry
            .load()
            .await
            .map_err(|_| REGISTRY_UNAVAILABLE.to_owned())
    }

    async fn snapshot(&self) -> Result<Snapshot, String> {
        let mut snap = self.raw_snapshot().await?;
        let caller = self.current_caller(None);
        if let Some(digest) = caller.token_digest {
            let Some(tok) = snap.tokens.get(&digest).cloned() else {
                return Err("Токен доступа MCP недействителен, отозван или истёк.".to_owned());
            };
            snap.policy = snap.policy.scoped_for_token(Some(&tok));
        }
        Ok(snap)
    }

    async fn visible_tools_for(
        &self,
        request: Option<rmcp::model::PaginatedRequestParams>,
        token_digest: Option<[u8; 32]>,
    ) -> Result<ListToolsResult, ErrorData> {
        if request.is_some_and(|params| params.cursor.is_some()) {
            return Err(ErrorData::invalid_params("Неизвестный курсор.", None));
        }
        let snap = self
            .raw_snapshot()
            .await
            .map_err(|reason| ErrorData::internal_error(reason, None))?;
        let (policy, has_token) = if let Some(digest) = token_digest {
            let Some(tok) = snap.tokens.get(&digest) else {
                return Err(ErrorData::invalid_request(
                    "Токен доступа MCP недействителен, отозван или истёк.",
                    None,
                ));
            };
            (snap.policy.scoped_for_token(Some(tok)), true)
        } else {
            (snap.policy, false)
        };
        let has_any_server = !policy.server_ids().is_empty();
        let tools = self
            .tool_router
            .list_all()
            .into_iter()
            .filter(|tool| {
                let name: &str = &tool.name;
                if name == "server_reload_config" {
                    return !has_token || has_any_server;
                }
                if !has_token && matches!(name, "list_servers" | "server_list") {
                    return true;
                }
                Operation::for_tool(name).is_some_and(|action| policy.allows_any_node(action))
            })
            .collect();
        Ok(ListToolsResult::with_all_items(tools))
    }

    pub async fn openapi_spec(
        &self,
        token_digest: Option<[u8; 32]>,
        origin: Option<&str>,
    ) -> Result<Value, String> {
        if let Some(digest) = token_digest {
            let snap = self.raw_snapshot().await?;
            let Some(tok) = snap.tokens.get(&digest).cloned() else {
                return Err("Токен доступа MCP недействителен, отозван или истёк.".to_owned());
            };
            let policy = snap.policy.scoped_for_token(Some(&tok));
            let tools = self
                .tool_router
                .list_all()
                .into_iter()
                .filter(|tool| {
                    let name: &str = &tool.name;
                    Operation::for_tool(name).is_some_and(|action| policy.allows_any_node(action))
                })
                .collect();
            let servers = policy.server_ids();
            let label = format!(
                "{} ({}{})",
                tok.name,
                tok.token_prefix,
                if tok.read_only {
                    ", только чтение"
                } else {
                    ""
                }
            );
            Ok(build_mcp_openapi_spec(
                tools,
                origin,
                Some(&servers),
                Some(&label),
            ))
        } else {
            Ok(build_mcp_openapi_spec(
                self.tool_router.list_all(),
                origin,
                None,
                None,
            ))
        }
    }

    pub fn all_tools_openapi_spec(origin: Option<&str>) -> Value {
        build_mcp_openapi_spec(Self::tool_router().list_all(), origin, None, None)
    }

    async fn execute_with_caller(
        &self,
        request: CallToolRequestParams,
        context: rmcp::service::RequestContext<rmcp::RoleServer>,
        caller: CallerContext,
    ) -> Result<CallToolResponse, ErrorData> {
        let tool_name = request.name.to_string();
        let operation = Operation::for_tool(&tool_name);
        let (server_id, target_summary) = extract_safe_action_context(request.arguments.as_ref());

        let raw_snap = self.registry.load().await.ok();
        let (token_id, caller_label) = match caller.token_digest {
            Some(digest) => match raw_snap.as_ref() {
                Some(snap) => match snap.tokens.get(&digest) {
                    Some(tok) => (
                        Some(tok.id.clone()),
                        format!("Токен: {} ({})", tok.name, tok.token_prefix),
                    ),
                    None => (None, "Отозванный/неизвестный токен".to_owned()),
                },
                None => (None, "Токен MCP".to_owned()),
            },
            None => (None, "Локальный stdio".to_owned()),
        };

        let started = Instant::now();
        let outcome_res = ACTIVE_CALLER
            .scope(caller, async move {
                let tcc = ToolCallContext::new(self, request, context);
                if let Some(snap) = raw_snap {
                    ACTIVE_SNAPSHOT
                        .scope(snap, self.tool_router.call(tcc))
                        .await
                } else {
                    self.tool_router.call(tcc).await
                }
            })
            .await;
        let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);

        let (outcome, detail) = match &outcome_res {
            Ok(CallToolResponse::Complete(result)) if !result.is_error.unwrap_or(false) => {
                (ActionOutcome::Ok, String::new())
            }
            Ok(CallToolResponse::Complete(result)) => {
                let msg = first_text_content(result);
                if is_denial_message(&msg) {
                    (ActionOutcome::Denied, msg)
                } else {
                    (ActionOutcome::Error, msg)
                }
            }
            Ok(_) => (ActionOutcome::Ok, String::new()),
            Err(err) => {
                let msg = err.message.to_string();
                if is_denial_message(&msg) {
                    (ActionOutcome::Denied, msg)
                } else {
                    (ActionOutcome::Error, msg)
                }
            }
        };

        self.notifier.notify(McpActionEvent {
            token_id,
            caller_label,
            transport: caller.transport,
            tool_name,
            operation,
            server_id,
            target_summary,
            outcome,
            detail,
            duration_ms,
        });

        outcome_res
    }

    pub async fn call_tool_rest(
        &self,
        tool_name: String,
        arguments: Option<Map<String, Value>>,
        token_digest: [u8; 32],
        fresh: bool,
    ) -> Result<CallToolResult, ErrorData> {
        let caller = CallerContext {
            token_digest: Some(token_digest),
            transport: "openapi-rest",
            fresh,
        };
        let mut req = CallToolRequestParams::new(tool_name);
        if let Some(args) = arguments {
            req = req.with_arguments(args);
        }
        let (peer, _) = self
            .rest_peer
            .get_or_init(|| async {
                let (client_io, server_io) = tokio::io::duplex(64);
                let running = rmcp::service::serve_directly(self.clone(), server_io, None);
                (running.peer().clone(), client_io)
            })
            .await;
        let ctx =
            rmcp::service::RequestContext::new(rmcp::model::RequestId::Number(1), peer.clone());
        match self.execute_with_caller(req, ctx, caller).await? {
            CallToolResponse::Complete(res) => Ok(res),
            _ => Err(ErrorData::internal_error(
                "Unexpected non-complete tool response",
                None,
            )),
        }
    }

    async fn snapshot_for(&self, operation: Operation, server: &str) -> Result<Snapshot, String> {
        let snap = self.snapshot().await?;
        snap.policy.require_node(operation, server)?;
        if operation.is_write() && snap.manager.is_read_only(server).unwrap_or(true) {
            return Err("Узел настроен только для чтения (read_only).".to_owned());
        }
        Ok(snap)
    }

    async fn manager_for(
        &self,
        operation: Operation,
        server: &str,
    ) -> Result<TrassirManager, String> {
        Ok(self.snapshot_for(operation, server).await?.manager)
    }

    async fn analytics_for(
        &self,
        operation: Operation,
        server: &str,
    ) -> Result<AnalyticsProfile, String> {
        let Snapshot {
            policy,
            mut analytics,
            ..
        } = self.snapshot().await?;
        policy.require_node(operation, server)?;
        analytics
            .remove(server)
            .ok_or_else(|| "Нет подтверждённого профиля аналитики для этого узла.".to_owned())
    }

    async fn poll(
        &self,
        operation: Operation,
        stream: EventStream,
        input: PollInput,
    ) -> Result<CallToolResult, String> {
        self.manager_for(operation, &input.server_id)
            .await?
            .poll_events(&input.server_id, stream, input.cursor.as_deref())
            .await
            .map(json_result)
            .map_err(sdk_error)
    }

    async fn visible_tools(
        &self,
        request: Option<rmcp::model::PaginatedRequestParams>,
        context: &rmcp::service::RequestContext<rmcp::RoleServer>,
    ) -> Result<ListToolsResult, ErrorData> {
        let caller = self.current_caller(Some(context));
        self.visible_tools_for(request, caller.token_digest).await
    }
}

#[derive(Clone, Copy)]
pub struct McpTokenDigest(pub [u8; 32]);

#[derive(Clone, Copy)]
pub struct McpCacheBypass(pub bool);

fn caller_wants_fresh(explicit: Option<bool>) -> bool {
    explicit.unwrap_or(false) || ACTIVE_CALLER.try_with(|c| c.fresh).unwrap_or(false)
}

fn first_text_content(res: &CallToolResult) -> String {
    res.content
        .iter()
        .find_map(|block| match block {
            ContentBlock::Text(t) => Some(t.text.clone()),
            _ => None,
        })
        .unwrap_or_default()
}

fn is_denial_message(msg: &str) -> bool {
    msg.contains(DENIED)
        || msg.contains("только для чтения")
        || msg.contains("недействителен, отозван или истёк")
}

// rmcp converts Err(String) to a tool result with isError=true.
fn sdk_error(error: anyhow::Error) -> String {
    error.to_string()
}

fn json_result(value: Value) -> CallToolResult {
    CallToolResult::success(vec![ContentBlock::text(value.to_string())])
}

fn image_content(bytes: &[u8]) -> ContentBlock {
    ContentBlock::image(STANDARD.encode(bytes), "image/jpeg")
}

fn fleet_nodes(
    manager: &TrassirManager,
    policy: &Policy,
    operation: Operation,
    requested: Option<Vec<String>>,
) -> Result<(Vec<String>, bool), String> {
    let Some(mut requested) = requested else {
        let mut nodes: Vec<_> = manager
            .list_servers()
            .into_iter()
            .filter(|node| policy.has_operation(operation, &node.id))
            .take(MAX_FLEET_NODES + 1)
            .map(|node| node.id.clone())
            .collect();
        let truncated = nodes.len() > MAX_FLEET_NODES;
        nodes.truncate(MAX_FLEET_NODES);
        return Ok((nodes, truncated));
    };
    if requested.is_empty() || requested.len() > MAX_FLEET_NODES {
        return Err(format!("Укажите от 1 до {MAX_FLEET_NODES} серверов."));
    }
    // Validate the entire selection before sending SDK requests.
    if requested
        .iter()
        .any(|id| !policy.has_operation(operation, id))
    {
        return Err(DENIED.to_owned());
    }
    requested.sort_unstable();
    requested.dedup();
    Ok((requested, false))
}

async fn read_fleet(
    manager: &TrassirManager,
    nodes: Vec<String>,
    operation: Operation,
) -> Result<Vec<(String, Result<Value, String>)>, String> {
    let mut results = Vec::with_capacity(nodes.len());
    for group in nodes.chunks(FLEET_PARALLELISM) {
        let mut tasks = JoinSet::new();
        for node in group {
            let manager = manager.clone();
            let id = node.clone();
            tasks.spawn(async move {
                let response = timeout(FLEET_NODE_TIMEOUT, async {
                    match operation {
                        Operation::Health => manager.health(&id).await,
                        _ => manager.channels(&id).await.map(Value::Array),
                    }
                })
                .await;
                let result = match response {
                    Ok(result) => result.map_err(sdk_error),
                    Err(_) => Err("Истекло время запроса к серверу.".to_owned()),
                };
                (id, result)
            });
        }
        while let Some(result) = tasks.join_next().await {
            results.push(result.map_err(|_| "Не удалось завершить запрос парка.")?);
        }
    }
    results.sort_unstable_by(|left, right| left.0.cmp(&right.0));
    Ok(results)
}

fn channel_by_guid(
    channels: Vec<Value>,
    guid: &str,
    source_server: Option<&str>,
) -> Result<Value, String> {
    let mut matches = channels.into_iter().filter(|channel| {
        channel.get("guid").and_then(Value::as_str) == Some(guid)
            && source_server.is_none_or(|source| {
                channel.get("server_guid").and_then(Value::as_str) == Some(source)
            })
    });
    let channel = matches
        .next()
        .ok_or("Канал с указанным GUID не найден среди доступных каналов.")?;
    if matches.next().is_some() {
        return Err(
            "Найдено несколько каналов с этим GUID. Сверьте source_server_guid со списком каналов."
                .to_owned(),
        );
    }
    Ok(channel)
}

#[tool_router]
impl TrassirMcpServer {
    async fn channels_for_read(
        &self,
        snap: &Snapshot,
        server_id: &str,
        fresh: bool,
    ) -> Result<Vec<Value>, String> {
        if snap.has_poll_cache && !fresh {
            if let Ok(map) = self.registry.load_poll_cache(&[server_id.to_owned()]).await {
                if let Some(entry) = map.get(server_id) {
                    if entry.channels_is_fresh(POLL_CACHE_CHANNELS_MAX_AGE_SECS) {
                        if let Some(ts) = entry.channels_polled_at_ms {
                            if !snap.manager.was_mutated_since(server_id, ts).await {
                                if let Some(ref channels) = entry.channels {
                                    return Ok(channels.clone());
                                }
                            }
                        }
                    }
                }
            }
        }
        snap.manager
            .channels_with_fresh(server_id, fresh)
            .await
            .map_err(sdk_error)
    }

    async fn objects_for_read(
        &self,
        snap: &Snapshot,
        server_id: &str,
        fresh: bool,
    ) -> Result<Vec<Value>, String> {
        if snap.has_poll_cache && !fresh {
            if let Ok(map) = self.registry.load_poll_cache(&[server_id.to_owned()]).await {
                if let Some(entry) = map.get(server_id) {
                    if entry.objects_is_fresh(POLL_CACHE_OBJECTS_MAX_AGE_SECS) {
                        if let Some(ts) = entry.objects_polled_at_ms {
                            if !snap.manager.was_mutated_since(server_id, ts).await {
                                if let Some(ref objects) = entry.objects {
                                    return Ok(objects.clone());
                                }
                            }
                        }
                    }
                }
            }
        }
        snap.manager
            .objects_with_fresh(server_id, fresh)
            .await
            .map_err(sdk_error)
    }

    async fn require_local_channel(
        &self,
        snap: &Snapshot,
        server_id: &str,
        channel_guid: &str,
        fresh: bool,
    ) -> Result<(), String> {
        let channels = self.channels_for_read(snap, server_id, fresh).await?;
        let channel = channel_by_guid(channels, channel_guid, None)?;
        if channel.get("server_guid").is_some() {
            return Err("Укажите узел, на котором канал виден как локальный.".to_owned());
        }
        Ok(())
    }

    async fn capture_unambiguous(&self, input: &ScreenshotInput) -> Result<Vec<u8>, String> {
        let snap = self.snapshot().await?;
        snap.policy
            .require_node(Operation::Screenshot, &input.server_id)?;
        let fresh = caller_wants_fresh(input.fresh);
        self.require_local_channel(&snap, &input.server_id, &input.channel_guid, fresh)
            .await?;
        let res = snap
            .manager
            .screenshot_with_fresh(
                &input.server_id,
                &input.channel_guid,
                input.timestamp.as_deref(),
                fresh,
            )
            .await
            .map_err(sdk_error);
        if res.is_err() {
            snap.manager
                .invalidate_cache(&input.server_id, CacheScope::Channels)
                .await;
        }
        res
    }

    #[tool(
        description = "Серверы TRASSIR, включённые в реестр PostgreSQL.",
        annotations(read_only_hint = true)
    )]
    async fn list_servers(&self) -> Result<CallToolResult, String> {
        let Snapshot {
            manager, policy, ..
        } = self.snapshot().await?;
        let servers: Vec<_> = manager
            .list_servers()
            .into_iter()
            .filter(|s| policy.has_operation(Operation::ListServers, &s.id))
            .map(|s| json!({ "id": s.id, "name": s.name, "url": s.url, "read_only": s.read_only }))
            .collect();
        Ok(json_result(json!({ "servers": servers })))
    }

    #[tool(
        description = "Получить показатели здоровья выбранного сервера TRASSIR.",
        annotations(read_only_hint = true)
    )]
    async fn check_server_health(
        &self,
        Parameters(input): Parameters<ServerInput>,
    ) -> Result<CallToolResult, String> {
        let fresh = caller_wants_fresh(input.fresh);
        let snap = self.snapshot().await?;
        snap.policy
            .require_node(Operation::Health, &input.server_id)?;
        if snap.has_poll_cache && !fresh {
            if let Ok(map) = self
                .registry
                .load_poll_cache(std::slice::from_ref(&input.server_id))
                .await
            {
                if let Some(entry) = map.get(&input.server_id) {
                    if entry.health_ok == Some(true) && entry.health_is_fresh(45) {
                        if let Some(ts) = entry.health_polled_at_ms {
                            if !snap.manager.was_mutated_since(&input.server_id, ts).await {
                                if let Some(ref health) = entry.health {
                                    return Ok(json_result(health.clone()));
                                }
                            }
                        }
                    }
                }
            }
        }
        let health = snap
            .manager
            .health(&input.server_id)
            .await
            .map_err(sdk_error)?;
        Ok(json_result(health))
    }

    #[tool(
        description = "Прочитать дерево объектов выбранного сервера TRASSIR.",
        annotations(read_only_hint = true)
    )]
    async fn get_objects(
        &self,
        Parameters(input): Parameters<ServerInput>,
    ) -> Result<CallToolResult, String> {
        let fresh = caller_wants_fresh(input.fresh);
        let snap = self.snapshot().await?;
        snap.policy
            .require_node(Operation::Objects, &input.server_id)?;
        let objects = self
            .objects_for_read(&snap, &input.server_id, fresh)
            .await?;
        Ok(json_result(Value::Array(objects)))
    }

    #[tool(
        description = "Список видеоканалов, видимых пользователю TRASSIR.",
        annotations(read_only_hint = true)
    )]
    async fn list_channels(
        &self,
        Parameters(input): Parameters<ServerInput>,
    ) -> Result<CallToolResult, String> {
        let fresh = caller_wants_fresh(input.fresh);
        let snap = self.snapshot().await?;
        snap.policy
            .require_channel_list(Operation::ListChannels, &input.server_id)?;
        let mut channels = self
            .channels_for_read(&snap, &input.server_id, fresh)
            .await?;
        snap.policy
            .filter_channels(Operation::ListChannels, &input.server_id, &mut channels);
        Ok(json_result(
            json!({ "channels": channels, "count": channels.len() }),
        ))
    }

    #[tool(
        description = "Найти одну запись из списка каналов по точному GUID.",
        annotations(read_only_hint = true)
    )]
    async fn get_channel_info(
        &self,
        Parameters(input): Parameters<ChannelInput>,
    ) -> Result<CallToolResult, String> {
        let fresh = caller_wants_fresh(input.fresh);
        let snap = self.snapshot().await?;
        snap.policy.require_channel_lookup(
            &input.server_id,
            &input.channel_guid,
            input.source_server_guid.as_deref(),
        )?;
        let mut channels = self
            .channels_for_read(&snap, &input.server_id, fresh)
            .await?;
        snap.policy
            .filter_channels(Operation::ChannelInfo, &input.server_id, &mut channels);
        channel_by_guid(
            channels,
            &input.channel_guid,
            input.source_server_guid.as_deref(),
        )
        .map(json_result)
    }

    #[tool(
        description = "Получить JPEG-кадр видеоканала по его GUID и необязательному времени.",
        annotations(read_only_hint = true)
    )]
    async fn get_screenshot(
        &self,
        Parameters(input): Parameters<ScreenshotInput>,
    ) -> Result<CallToolResult, String> {
        let bytes = self.capture_unambiguous(&input).await?;
        Ok(CallToolResult::success(vec![image_content(&bytes)]))
    }

    #[tool(
        description = "Последние события TRASSIR (до 100) с необязательным точным фильтром по типу.",
        annotations(read_only_hint = true)
    )]
    async fn get_events(
        &self,
        Parameters(input): Parameters<EventsInput>,
    ) -> Result<CallToolResult, String> {
        let mut events = self
            .manager_for(Operation::Events, &input.server_id)
            .await?
            .recent_events(&input.server_id)
            .await
            .map_err(sdk_error)?;
        if let Some(event_type) = input.event_type {
            events.retain(|event| {
                event.get("type").and_then(Value::as_str) == Some(event_type.as_str())
            });
        }
        Ok(json_result(Value::Array(events)))
    }

    #[tool(
        description = "Следующая страница событий общего журнала узла. Сохраните курсор и проверяйте признак возможного пропуска.",
        annotations(read_only_hint = true)
    )]
    async fn events_poll(
        &self,
        Parameters(input): Parameters<PollInput>,
    ) -> Result<CallToolResult, String> {
        self.poll(Operation::SystemPoll, EventStream::System, input)
            .await
    }

    #[tool(
        description = "Следующая страница событий AutoTRASSIR на узле с включённым профилем.",
        annotations(read_only_hint = true)
    )]
    async fn lpr_events_poll(
        &self,
        Parameters(input): Parameters<PollInput>,
    ) -> Result<CallToolResult, String> {
        self.poll(Operation::LprPoll, EventStream::Lpr, input).await
    }

    #[tool(
        description = "Следующая страница событий ActivePOS на узле с включённым профилем.",
        annotations(read_only_hint = true)
    )]
    async fn pos_events_poll(
        &self,
        Parameters(input): Parameters<PollInput>,
    ) -> Result<CallToolResult, String> {
        self.poll(Operation::PosPoll, EventStream::Pos, input).await
    }

    #[tool(
        description = "Список разрешённых представлений аналитического PostgreSQL.",
        annotations(read_only_hint = true)
    )]
    async fn pg_list_tables(
        &self,
        Parameters(input): Parameters<ServerInput>,
    ) -> Result<CallToolResult, String> {
        self.analytics_for(Operation::ListAnalytics, &input.server_id)
            .await?
            .list_tables()
            .await
            .map(json_result)
    }

    #[tool(
        description = "Проверить колонки согласованного представления аналитики.",
        annotations(read_only_hint = true)
    )]
    async fn pg_describe_table(
        &self,
        Parameters(input): Parameters<TableInput>,
    ) -> Result<CallToolResult, String> {
        self.analytics_for(Operation::DescribeAnalytics, &input.server_id)
            .await?
            .describe_table(&input.table)
            .await
            .map(json_result)
    }

    #[tool(
        description = "Выполнить именованный запрос PostgreSQL с параметрами. Доступен events_by_channel.",
        annotations(read_only_hint = true)
    )]
    async fn pg_query_readonly(
        &self,
        Parameters(input): Parameters<AnalyticsQueryInput>,
    ) -> Result<CallToolResult, String> {
        match input.query_id {
            AnalyticsQueryId::EventsByChannel => self
                .analytics_for(Operation::QueryAnalytics, &input.server_id)
                .await?
                .events(&input.server_id, &input.query)
                .await
                .map(json_result),
        }
    }

    #[tool(
        description = "Найти исторические записи модуля events по камере и диапазону UTC.",
        annotations(read_only_hint = true)
    )]
    async fn pg_search_analytics(
        &self,
        Parameters(input): Parameters<AnalyticsSearchInput>,
    ) -> Result<CallToolResult, String> {
        match input.module {
            AnalyticsModule::Events => self
                .analytics_for(Operation::SearchAnalytics, &input.server_id)
                .await?
                .events(&input.server_id, &input.query)
                .await
                .map(json_result),
        }
    }

    #[tool(
        description = "Список доступных узлов TRASSIR из PostgreSQL.",
        annotations(read_only_hint = true)
    )]
    async fn server_list(&self) -> Result<CallToolResult, String> {
        self.list_servers().await
    }

    #[tool(
        description = "Показатели здоровья одного узла TRASSIR.",
        annotations(read_only_hint = true)
    )]
    async fn server_health(
        &self,
        input: Parameters<ServerInput>,
    ) -> Result<CallToolResult, String> {
        self.check_server_health(input).await
    }

    #[tool(
        description = "Прочитать один разрешённый показатель settings/health на поддерживаемой сборке VMS.",
        annotations(read_only_hint = true)
    )]
    async fn settings_get(
        &self,
        Parameters(input): Parameters<SettingInput>,
    ) -> Result<CallToolResult, String> {
        let value = self
            .manager_for(Operation::Settings, &input.server_id)
            .await?
            .health_setting(&input.server_id, input.field)
            .await
            .map_err(sdk_error)?;
        Ok(json_result(value))
    }

    #[tool(
        description = "Список разрешённых учётных записей VMS, с продолжением по идентификатору.",
        annotations(read_only_hint = true)
    )]
    async fn user_list(
        &self,
        Parameters(input): Parameters<UserListInput>,
    ) -> Result<CallToolResult, String> {
        let fresh = caller_wants_fresh(input.fresh);
        self.manager_for(Operation::ListUsers, &input.server_id)
            .await?
            .user_list_with_fresh(
                &input.server_id,
                input.after.as_deref(),
                input.limit.unwrap_or(10),
                fresh,
            )
            .await
            .map(json_result)
            .map_err(sdk_error)
    }

    #[tool(
        description = "Прочитать отображаемое имя и доступный идентификатор группы учётной записи VMS.",
        annotations(read_only_hint = true)
    )]
    async fn user_get_details(
        &self,
        Parameters(input): Parameters<UserDetailsInput>,
    ) -> Result<CallToolResult, String> {
        let fresh = caller_wants_fresh(None);
        self.manager_for(Operation::UserDetails, &input.server_id)
            .await?
            .user_get_details_with_fresh(&input.server_id, &input.user_id, fresh)
            .await
            .map(json_result)
            .map_err(sdk_error)
    }

    #[tool(
        description = "Создать учётную запись пользователя VMS и при необходимости задать права по камерам.",
        annotations(read_only_hint = false)
    )]
    async fn user_create(
        &self,
        Parameters(input): Parameters<UserCreateInput>,
    ) -> Result<CallToolResult, String> {
        self.manager_for(Operation::CreateUser, &input.server_id)
            .await?
            .user_create(
                &input.server_id,
                CreateUserParams {
                    username: input.username,
                    password: input.password,
                    base_rights: input.base_rights.unwrap_or(DEFAULT_CAMERA_USER_BASE_RIGHTS),
                    enable_web: input.enable_web.unwrap_or(true),
                    enable_remote: input.enable_remote.unwrap_or(true),
                    enable_local: input.enable_local.unwrap_or(true),
                    cameras: input.cameras.unwrap_or_default(),
                },
            )
            .await
            .map(json_result)
            .map_err(sdk_error)
    }

    #[tool(
        description = "Назначить пользователю VMS индивидуальный список камер и прав ACL.",
        annotations(read_only_hint = false)
    )]
    async fn user_assign_cameras(
        &self,
        Parameters(input): Parameters<UserAssignCamerasInput>,
    ) -> Result<CallToolResult, String> {
        self.manager_for(Operation::AssignCameras, &input.server_id)
            .await?
            .user_assign_cameras(
                &input.server_id,
                &input.user_id,
                input.base_rights,
                input.cameras,
                input.merge.unwrap_or(false),
            )
            .await
            .map(json_result)
            .map_err(sdk_error)
    }

    #[tool(
        description = "Удалить учётную запись пользователя VMS (кроме системных Admin и Script).",
        annotations(read_only_hint = false)
    )]
    async fn user_delete(
        &self,
        Parameters(input): Parameters<UserDetailsInput>,
    ) -> Result<CallToolResult, String> {
        self.manager_for(Operation::DeleteUser, &input.server_id)
            .await?
            .user_delete(&input.server_id, &input.user_id)
            .await
            .map(json_result)
            .map_err(sdk_error)
    }

    #[tool(
        description = "Список групп пользователей VMS, с продолжением по идентификатору.",
        annotations(read_only_hint = true)
    )]
    async fn group_list(
        &self,
        Parameters(input): Parameters<UserListInput>,
    ) -> Result<CallToolResult, String> {
        let fresh = caller_wants_fresh(input.fresh);
        self.manager_for(Operation::ListGroups, &input.server_id)
            .await?
            .group_list_with_fresh(
                &input.server_id,
                input.after.as_deref(),
                input.limit.unwrap_or(10),
                fresh,
            )
            .await
            .map(json_result)
            .map_err(sdk_error)
    }

    #[tool(
        description = "Создать группу пользователей VMS и при необходимости задать права по камерам.",
        annotations(read_only_hint = false)
    )]
    async fn group_create(
        &self,
        Parameters(input): Parameters<GroupCreateInput>,
    ) -> Result<CallToolResult, String> {
        self.manager_for(Operation::CreateGroup, &input.server_id)
            .await?
            .group_create(
                &input.server_id,
                CreateGroupParams {
                    name: input.name,
                    base_rights: input.base_rights.unwrap_or(DEFAULT_CAMERA_USER_BASE_RIGHTS),
                    cameras: input.cameras.unwrap_or_default(),
                },
            )
            .await
            .map(json_result)
            .map_err(sdk_error)
    }

    #[tool(
        description = "Назначить группе пользователей VMS список камер и прав ACL.",
        annotations(read_only_hint = false)
    )]
    async fn group_assign_cameras(
        &self,
        Parameters(input): Parameters<GroupAssignCamerasInput>,
    ) -> Result<CallToolResult, String> {
        self.manager_for(Operation::AssignGroupCameras, &input.server_id)
            .await?
            .group_assign_cameras(
                &input.server_id,
                &input.group_id,
                input.base_rights,
                input.cameras,
                input.merge.unwrap_or(false),
            )
            .await
            .map(json_result)
            .map_err(sdk_error)
    }

    #[tool(
        description = "Включить пользователя VMS в группу или исключить из группы.",
        annotations(read_only_hint = false)
    )]
    async fn user_set_group(
        &self,
        Parameters(input): Parameters<UserSetGroupInput>,
    ) -> Result<CallToolResult, String> {
        self.manager_for(Operation::SetUserGroup, &input.server_id)
            .await?
            .user_set_group(&input.server_id, &input.user_id, input.group_id.as_deref())
            .await
            .map(json_result)
            .map_err(sdk_error)
    }

    #[tool(
        description = "Удалить группу пользователей VMS.",
        annotations(read_only_hint = false)
    )]
    async fn group_delete(
        &self,
        Parameters(input): Parameters<GroupIdInput>,
    ) -> Result<CallToolResult, String> {
        self.manager_for(Operation::DeleteGroup, &input.server_id)
            .await?
            .group_delete(&input.server_id, &input.group_id)
            .await
            .map(json_result)
            .map_err(sdk_error)
    }

    #[tool(
        description = "Обновить профиль пользователя VMS: имя, пароль, базовые права, флаги входа, приоритет PTZ или заметки.",
        annotations(read_only_hint = false)
    )]
    async fn user_update(
        &self,
        Parameters(input): Parameters<UserUpdateInput>,
    ) -> Result<CallToolResult, String> {
        self.manager_for(Operation::UpdateUser, &input.server_id)
            .await?
            .user_update(
                &input.server_id,
                UpdateUserParams {
                    user_id: input.user_id,
                    name: input.name,
                    password: input.password,
                    base_rights: input.base_rights,
                    enable_web: input.enable_web,
                    enable_remote: input.enable_remote,
                    enable_local: input.enable_local,
                    can_change_password: input.can_change_password,
                    ptz_priority: input.ptz_priority,
                    notes: input.notes,
                },
            )
            .await
            .map(json_result)
            .map_err(sdk_error)
    }

    #[tool(
        description = "Клонировать права (base_rights, ACL, при совпадении узла — группу) от одного пользователя к другому.",
        annotations(read_only_hint = false)
    )]
    async fn user_clone_permissions(
        &self,
        Parameters(input): Parameters<UserClonePermissionsInput>,
    ) -> Result<CallToolResult, String> {
        let Snapshot {
            manager, policy, ..
        } = self.snapshot().await?;
        policy.require_node(Operation::UserDetails, &input.source_server_id)?;
        policy.require_node(Operation::ClonePermissions, &input.target_server_id)?;
        if manager
            .is_read_only(&input.target_server_id)
            .unwrap_or(true)
        {
            return Err("Целевой узел настроен только для чтения (read_only).".to_owned());
        }
        manager
            .user_clone_permissions(
                &input.source_server_id,
                &input.target_server_id,
                ClonePermissionsParams {
                    source_user_id: input.source_user_id,
                    target_user_id: input.target_user_id,
                    same_server: false,
                    channel_map: input.channel_map.unwrap_or_default(),
                    skip_unmapped: input.skip_unmapped.unwrap_or(false),
                    merge: input.merge.unwrap_or(false),
                },
            )
            .await
            .map(json_result)
            .map_err(sdk_error)
    }

    #[tool(
        description = "Собрать аудит пользователей VMS: последний вход (IP/время), неудачные попытки и блокировки, права по камерам, события авторизации и активные задачи экспорта.",
        annotations(read_only_hint = true)
    )]
    async fn user_audit_report(
        &self,
        Parameters(input): Parameters<UserAuditInput>,
    ) -> Result<CallToolResult, String> {
        self.manager_for(Operation::UserAudit, &input.server_id)
            .await?
            .user_audit_report(
                &input.server_id,
                input.after.as_deref(),
                input.limit.unwrap_or(20),
                input.include_collector.unwrap_or(true),
            )
            .await
            .map(json_result)
            .map_err(sdk_error)
    }

    #[tool(
        description = "Создать пользователя с одинаковым профилем сразу на нескольких серверах парка.",
        annotations(read_only_hint = false)
    )]
    async fn fleet_user_create(
        &self,
        Parameters(input): Parameters<FleetUserCreateInput>,
    ) -> Result<CallToolResult, String> {
        let Snapshot {
            manager, policy, ..
        } = self.snapshot().await?;
        let auto_selected = input.server_ids.is_none();
        let (mut nodes, mut truncated) =
            fleet_nodes(&manager, &policy, Operation::CreateUser, input.server_ids)?;
        if auto_selected {
            nodes.retain(|id| matches!(manager.is_read_only(id), Ok(false)));
            truncated = false;
        }
        let base_rights = input.base_rights.unwrap_or(DEFAULT_CAMERA_USER_BASE_RIGHTS);
        let enable_web = input.enable_web.unwrap_or(true);
        let enable_remote = input.enable_remote.unwrap_or(true);
        let enable_local = input.enable_local.unwrap_or(true);
        let cameras_by_server = input.cameras_by_server.unwrap_or_default();
        let mut servers = Vec::with_capacity(nodes.len());
        let mut created = 0usize;
        for id in nodes {
            let cameras = cameras_by_server.get(&id).cloned().unwrap_or_default();
            let result = if manager.is_read_only(&id).unwrap_or(true) {
                Err("Узел настроен только для чтения (read_only).".to_owned())
            } else {
                manager
                    .user_create(
                        &id,
                        CreateUserParams {
                            username: input.username.clone(),
                            password: input.password.clone(),
                            base_rights,
                            enable_web,
                            enable_remote,
                            enable_local,
                            cameras,
                        },
                    )
                    .await
                    .map_err(sdk_error)
            };
            match result {
                Ok(value) => {
                    created += 1;
                    servers.push(json!({"server_id": id, "status": "ok", "user": value}));
                }
                Err(error) => {
                    servers.push(json!({"server_id": id, "status": "error", "error": error}));
                }
            }
        }
        let failed = servers.len() - created;
        Ok(json_result(json!({
            "servers": servers,
            "created": created,
            "failed": failed,
            "truncated_nodes": truncated,
        })))
    }

    #[tool(
        description = "Перечитать настройки PostgreSQL и вернуть применённую ревизию.",
        annotations(read_only_hint = true)
    )]
    async fn server_reload_config(&self) -> Result<CallToolResult, String> {
        let mut snap = self
            .registry
            .reload_forced()
            .await
            .map_err(|_| REGISTRY_UNAVAILABLE.to_owned())?;
        let caller = self.current_caller(None);
        if let Some(digest) = caller.token_digest {
            let Some(tok) = snap.tokens.get(&digest).cloned() else {
                return Err("Токен доступа MCP недействителен, отозван или истёк.".to_owned());
            };
            snap.policy = snap.policy.scoped_for_token(Some(&tok));
        }
        Ok(json_result(json!({"revision": snap.policy.revision})))
    }

    #[tool(
        description = "Локальные и сетевые каналы, доступные вызывающему.",
        annotations(read_only_hint = true)
    )]
    async fn channel_list(&self, input: Parameters<ServerInput>) -> Result<CallToolResult, String> {
        self.list_channels(input).await
    }

    #[tool(
        description = "Прочитать настройку выбора потока детектора у однозначного локального канала.",
        annotations(read_only_hint = true)
    )]
    async fn channel_get_settings(
        &self,
        Parameters(input): Parameters<LocalChannelInput>,
    ) -> Result<CallToolResult, String> {
        let fresh = caller_wants_fresh(input.fresh);
        let snap = self.snapshot().await?;
        snap.policy
            .require_node(Operation::ChannelSettings, &input.server_id)?;
        self.require_local_channel(&snap, &input.server_id, &input.channel_guid, fresh)
            .await?;
        snap.manager
            .channel_get_settings_with_fresh(&input.server_id, &input.channel_guid, fresh)
            .await
            .map(json_result)
            .map_err(sdk_error)
    }

    #[tool(
        description = "Список объектов IP Device и связанных каналов из дерева SDK.",
        annotations(read_only_hint = true)
    )]
    async fn ip_device_list(
        &self,
        Parameters(input): Parameters<ServerInput>,
    ) -> Result<CallToolResult, String> {
        let fresh = caller_wants_fresh(input.fresh);
        let snap = self.snapshot().await?;
        snap.policy
            .require_node(Operation::DeviceList, &input.server_id)?;
        let objects = self
            .objects_for_read(&snap, &input.server_id, fresh)
            .await?;
        ip_devices(objects).map(json_result).map_err(sdk_error)
    }

    #[tool(
        description = "Семейства подключения IP-устройств, которые показывает VMS.",
        annotations(read_only_hint = true)
    )]
    async fn ip_device_drivers(
        &self,
        Parameters(input): Parameters<ServerInput>,
    ) -> Result<CallToolResult, String> {
        let fresh = caller_wants_fresh(input.fresh);
        self.manager_for(Operation::DeviceDrivers, &input.server_id)
            .await?
            .ip_device_drivers_with_fresh(&input.server_id, fresh)
            .await
            .map(json_result)
            .map_err(sdk_error)
    }

    #[tool(
        description = "Дерево объектов SDK с фильтром корня, класса и глубины.",
        annotations(read_only_hint = true)
    )]
    async fn object_tree(
        &self,
        Parameters(input): Parameters<TreeInput>,
    ) -> Result<CallToolResult, String> {
        let fresh = caller_wants_fresh(input.fresh);
        let snap = self.snapshot().await?;
        snap.policy
            .require_node(Operation::Objects, &input.server_id)?;
        let objects = self
            .objects_for_read(&snap, &input.server_id, fresh)
            .await?;
        inventory::object_tree(
            objects,
            input.root_guid.as_deref(),
            input.class.as_deref(),
            input.max_depth,
        )
        .map(json_result)
    }

    #[tool(
        description = "JPEG-кадр по GUID. Укажите узел, на котором GUID адресуется однозначно.",
        annotations(read_only_hint = true)
    )]
    async fn channel_screenshot(
        &self,
        input: Parameters<ScreenshotInput>,
    ) -> Result<CallToolResult, String> {
        self.get_screenshot(input).await
    }

    #[tool(
        description = "Получить до четырёх JPEG либо отдельные причины отказа.",
        annotations(read_only_hint = true)
    )]
    async fn channel_batch_screenshots(
        &self,
        Parameters(input): Parameters<BatchScreenshotInput>,
    ) -> Result<CallToolResult, String> {
        if !(1..=MAX_SCREENSHOTS).contains(&input.items.len()) {
            return Err(format!("Укажите от 1 до {MAX_SCREENSHOTS} кадров."));
        }
        let mut contents = Vec::new();
        let mut outcomes = Vec::new();
        let mut used_bytes = 0;
        for (index, item) in input.items.iter().enumerate() {
            let result = match timeout(FLEET_NODE_TIMEOUT, self.capture_unambiguous(item)).await {
                Ok(result) => result,
                Err(_) => Err("Истекло время запроса кадра.".to_owned()),
            };
            match result {
                Ok(bytes) if used_bytes + bytes.len() <= MAX_BATCH_IMAGE_BYTES => {
                    used_bytes += bytes.len();
                    contents.push(image_content(&bytes));
                    outcomes.push(
                        json!({"item": index, "status":"ok", "content_index":contents.len()}),
                    );
                }
                Ok(_) => outcomes.push(
                    json!({"item": index, "status":"error", "error":"Превышен размер пакета."}),
                ),
                Err(error) => {
                    outcomes.push(json!({"item": index, "status":"error", "error":error}))
                }
            }
        }
        contents.insert(0, ContentBlock::text(json!({"items":outcomes}).to_string()));
        Ok(CallToolResult::success(contents))
    }

    #[tool(
        description = "Сводка здоровья парка с отдельным результатом для каждого узла.",
        annotations(read_only_hint = true)
    )]
    async fn fleet_health_summary(
        &self,
        Parameters(input): Parameters<FleetInput>,
    ) -> Result<CallToolResult, String> {
        let fresh = caller_wants_fresh(input.fresh);
        let snap = self.snapshot().await?;
        let (nodes, truncated) = fleet_nodes(
            &snap.manager,
            &snap.policy,
            Operation::Health,
            input.server_ids,
        )?;

        let mut results: Vec<(String, Result<Value, String>)> = Vec::with_capacity(nodes.len());
        let mut live_nodes = Vec::new();

        if snap.has_poll_cache && !fresh {
            let poll_map = self
                .registry
                .load_poll_cache(&nodes)
                .await
                .unwrap_or_default();
            for id in nodes {
                let mut used_cache = false;
                if let Some(entry) = poll_map.get(&id) {
                    if entry.health_is_fresh(POLL_CACHE_HEALTH_MAX_AGE_SECS) {
                        if let Some(ts) = entry.health_polled_at_ms {
                            if !snap.manager.was_mutated_since(&id, ts).await {
                                match entry.health_ok {
                                    Some(true) if entry.health.is_some() => {
                                        results
                                            .push((id.clone(), Ok(entry.health.clone().unwrap())));
                                        used_cache = true;
                                    }
                                    Some(false) => {
                                        let msg = entry.health_error.clone().unwrap_or_else(|| {
                                            "Сервер недоступен (по данным последнего опроса)."
                                                .to_owned()
                                        });
                                        results.push((id.clone(), Err(msg)));
                                        used_cache = true;
                                    }
                                    _ => {}
                                }
                            }
                        }
                    }
                }
                if !used_cache {
                    live_nodes.push(id);
                }
            }
        } else {
            live_nodes = nodes;
        }

        if !live_nodes.is_empty() {
            let live_results = read_fleet(&snap.manager, live_nodes, Operation::Health).await?;
            results.extend(live_results);
        }
        results.sort_unstable_by(|left, right| left.0.cmp(&right.0));

        let reachable = results.iter().filter(|(_, result)| result.is_ok()).count();
        let unavailable = results.len() - reachable;
        let servers: Vec<_> = results
            .into_iter()
            .map(|(id, result)| match result {
                Ok(health) => json!({"server_id": id, "status": "ok", "health": health}),
                Err(error) => json!({"server_id":id,"status":"error","error":error}),
            })
            .collect();
        Ok(json_result(json!({
            "servers":servers,"reachable":reachable,"unavailable":unavailable,
            "truncated_nodes":truncated
        })))
    }

    #[tool(
        description = "Поиск доступных камер в парке по имени или GUID.",
        annotations(read_only_hint = true)
    )]
    async fn fleet_search(
        &self,
        Parameters(input): Parameters<SearchInput>,
    ) -> Result<CallToolResult, String> {
        let query = input.query.trim();
        let limit = input.limit.unwrap_or(MAX_SEARCH_RESULTS);
        if query.is_empty() || query.len() > 256 || !(1..=MAX_SEARCH_RESULTS).contains(&limit) {
            return Err(format!(
                "Введите строку поиска и предел от 1 до {MAX_SEARCH_RESULTS}."
            ));
        }
        let query = query.to_lowercase();
        let fresh = caller_wants_fresh(input.fresh);
        let snap = self.snapshot().await?;
        let (nodes, truncated_nodes) = fleet_nodes(
            &snap.manager,
            &snap.policy,
            Operation::ListChannels,
            input.server_ids,
        )?;

        let mut results: Vec<(String, Result<Value, String>)> = Vec::with_capacity(nodes.len());
        let mut live_nodes = Vec::new();

        if snap.has_poll_cache && !fresh {
            let poll_map = self
                .registry
                .load_poll_cache(&nodes)
                .await
                .unwrap_or_default();
            for id in nodes {
                let mut used_cache = false;
                if let Some(entry) = poll_map.get(&id) {
                    if entry.channels_is_fresh(POLL_CACHE_CHANNELS_MAX_AGE_SECS) {
                        if let Some(ts) = entry.channels_polled_at_ms {
                            if !snap.manager.was_mutated_since(&id, ts).await {
                                if let Some(ref chs) = entry.channels {
                                    results.push((id.clone(), Ok(Value::Array(chs.clone()))));
                                    used_cache = true;
                                }
                            }
                        }
                    }
                }
                if !used_cache {
                    live_nodes.push(id);
                }
            }
        } else {
            live_nodes = nodes;
        }

        if !live_nodes.is_empty() {
            let live_results =
                read_fleet(&snap.manager, live_nodes, Operation::ListChannels).await?;
            results.extend(live_results);
        }
        results.sort_unstable_by(|left, right| left.0.cmp(&right.0));

        let mut matches = Vec::new();
        let mut errors = Vec::new();
        let mut truncated_results = false;
        for (id, result) in results {
            let mut channels = match result {
                Ok(Value::Array(channels)) => channels,
                Err(error) => {
                    errors.push(json!({"server_id": id, "error":error}));
                    continue;
                }
                Ok(_) => return Err("Получен некорректный список каналов.".to_owned()),
            };
            snap.policy
                .filter_channels(Operation::ListChannels, &id, &mut channels);
            for channel in channels {
                let found = ["guid", "name"].iter().any(|key| {
                    channel
                        .get(key)
                        .and_then(Value::as_str)
                        .is_some_and(|value| value.to_lowercase().contains(&query))
                });
                if found {
                    if matches.len() >= limit {
                        truncated_results = true;
                        break;
                    }
                    matches.push(json!({"server_id":id,"channel":channel}));
                }
            }
        }
        Ok(json_result(json!({
            "matches":matches,"errors":errors,"truncated_nodes":truncated_nodes,
            "truncated_results":truncated_results
        })))
    }

    #[tool(
        description = "Безопасно прочитать дерево или ключ настроек TRASSIR (/settings/...), со скрытием паролей и токенов.",
        annotations(read_only_hint = true)
    )]
    async fn settings_read(
        &self,
        Parameters(input): Parameters<SettingsReadInput>,
    ) -> Result<CallToolResult, String> {
        let fresh = caller_wants_fresh(input.fresh);
        self.manager_for(Operation::SettingsRead, &input.server_id)
            .await?
            .settings_read_with_fresh(&input.server_id, &input.path, input.include_values, fresh)
            .await
            .map(json_result)
            .map_err(sdk_error)
    }

    #[tool(
        description = "Записать значение настройки TRASSIR (/settings/<dir>/<key>) с подтверждением прочитанным значением.",
        annotations(read_only_hint = false)
    )]
    async fn settings_set(
        &self,
        Parameters(input): Parameters<SettingsSetInput>,
    ) -> Result<CallToolResult, String> {
        self.manager_for(Operation::SettingsSet, &input.server_id)
            .await?
            .settings_set(&input.server_id, &input.path, input.value)
            .await
            .map(json_result)
            .map_err(sdk_error)
    }

    #[tool(
        description = "Пакетно изменить несколько настроек TRASSIR с предварительной проверкой всех путей.",
        annotations(read_only_hint = false)
    )]
    async fn settings_batch_set(
        &self,
        Parameters(input): Parameters<SettingsBatchSetInput>,
    ) -> Result<CallToolResult, String> {
        self.manager_for(Operation::SettingsBatchSet, &input.server_id)
            .await?
            .settings_batch_set(&input.server_id, input.entries)
            .await
            .map(json_result)
            .map_err(sdk_error)
    }

    #[tool(
        description = "Экспортировать конфигурацию сервера TRASSIR (разделы настроек, каналы, IP-устройства, скрипты и сводку лицензии) в JSON без паролей.",
        annotations(read_only_hint = true)
    )]
    async fn settings_export(
        &self,
        Parameters(input): Parameters<SettingsExportInput>,
    ) -> Result<CallToolResult, String> {
        self.manager_for(Operation::SettingsExport, &input.server_id)
            .await?
            .settings_export(
                &input.server_id,
                ExportVmsConfigParams {
                    sections: input.sections,
                    include_channels: input.include_channels.unwrap_or(true),
                    include_ip_devices: input.include_ip_devices.unwrap_or(true),
                    include_scripts: input.include_scripts.unwrap_or(true),
                    include_users_and_groups: input.include_users_and_groups.unwrap_or(false),
                    max_channels: input.max_channels.unwrap_or(100),
                },
            )
            .await
            .map(json_result)
            .map_err(sdk_error)
    }

    #[tool(
        description = "Импортировать (применить) экспортированный JSON-снимок настроек, каналов и скриптов на сервер TRASSIR с поддержкой dry_run.",
        annotations(read_only_hint = false)
    )]
    async fn settings_import(
        &self,
        Parameters(input): Parameters<SettingsImportInput>,
    ) -> Result<CallToolResult, String> {
        self.manager_for(Operation::SettingsImport, &input.server_id)
            .await?
            .settings_import(
                &input.server_id,
                ImportVmsConfigParams {
                    config: input.config,
                    dry_run: input.dry_run.unwrap_or(false),
                    sections: input.sections,
                    apply_settings: input.apply_settings.unwrap_or(true),
                    apply_channels: input.apply_channels.unwrap_or(true),
                    match_channels_by_name: input.match_channels_by_name.unwrap_or(false),
                    apply_scripts: input.apply_scripts.unwrap_or(false),
                },
            )
            .await
            .map(json_result)
            .map_err(sdk_error)
    }

    #[tool(
        description = "Настроить параметры локального канала (имя, папка, запись, сроки архива, детекторы, поворот).",
        annotations(read_only_hint = false)
    )]
    async fn channel_set_settings(
        &self,
        Parameters(input): Parameters<ChannelSetSettingsInput>,
    ) -> Result<CallToolResult, String> {
        let snap = self
            .snapshot_for(Operation::ChannelSetSettings, &input.server_id)
            .await?;
        self.require_local_channel(&snap, &input.server_id, &input.channel_guid, false)
            .await?;
        snap.manager
            .channel_set_settings(
                &input.server_id,
                &input.channel_guid,
                ChannelSettingsPatch {
                    name: input.name,
                    folder: input.folder,
                    detectors_source_stream: input.detectors_source_stream,
                    record_mode_local: input.record_mode_local,
                    record_manual: input.record_manual,
                    record_on_sound: input.record_on_sound,
                    archive_storage_days_main: input.archive_storage_days_main,
                    archive_storage_days_sub: input.archive_storage_days_sub,
                    flip: input.flip,
                    rotate: input.rotate,
                    aspect_ratio: input.aspect_ratio,
                    software_md_enable: input.software_md_enable,
                    generate_motion_events: input.generate_motion_events,
                    generate_sound_events: input.generate_sound_events,
                    health_ignore: input.health_ignore,
                },
            )
            .await
            .map(json_result)
            .map_err(sdk_error)
    }

    #[tool(
        description = "Прочитать настройки IP-устройства (grabber) без паролей.",
        annotations(read_only_hint = true)
    )]
    async fn ip_device_get_settings(
        &self,
        Parameters(input): Parameters<IpDeviceIdInput>,
    ) -> Result<CallToolResult, String> {
        let fresh = caller_wants_fresh(None);
        self.manager_for(Operation::DeviceSettings, &input.server_id)
            .await?
            .ip_device_get_settings_with_fresh(&input.server_id, &input.device_guid, fresh)
            .await
            .map(json_result)
            .map_err(sdk_error)
    }

    #[tool(
        description = "Добавить новое IP-устройство (камеру/регистратор) на сервер TRASSIR.",
        annotations(read_only_hint = false)
    )]
    async fn ip_device_add(
        &self,
        Parameters(input): Parameters<IpDeviceAddInput>,
    ) -> Result<CallToolResult, String> {
        self.manager_for(Operation::DeviceAdd, &input.server_id)
            .await?
            .ip_device_add(
                &input.server_id,
                AddIpDeviceParams {
                    family: input.family,
                    ip: input.ip,
                    port: input.port,
                    username: input.username,
                    password: input.password,
                    model: input.model,
                    enabled: input.enabled.unwrap_or(true),
                    economy_mode: input.economy_mode,
                    name: input.name,
                    folder: input.folder,
                },
            )
            .await
            .map(json_result)
            .map_err(sdk_error)
    }

    #[tool(
        description = "Обновить настройки IP-устройства: адрес, учётные данные, потоки channel00, перезагрузка или синхронизация времени.",
        annotations(read_only_hint = false)
    )]
    async fn ip_device_update(
        &self,
        Parameters(input): Parameters<IpDeviceUpdateInput>,
    ) -> Result<CallToolResult, String> {
        self.manager_for(Operation::DeviceUpdate, &input.server_id)
            .await?
            .ip_device_update(
                &input.server_id,
                UpdateIpDeviceParams {
                    device_guid: input.device_guid,
                    name: input.name,
                    channel00_guid: input.channel00_guid,
                    folder: input.folder,
                    connection_ip: input.connection_ip,
                    connection_port: input.connection_port,
                    connection_username: input.connection_username,
                    connection_password: input.connection_password,
                    grabber_enabled: input.grabber_enabled,
                    economy_mode: input.economy_mode,
                    channel00_name: input.channel00_name,
                    channel00_folder: input.channel00_folder,
                    channel00_resolution: input.channel00_resolution,
                    channel00_fps: input.channel00_fps,
                    channel00_video_bitrate: input.channel00_video_bitrate,
                    channel00_codec: input.channel00_codec,
                    channel00_ext_enabled: input.channel00_ext_enabled,
                    channel00_ext_fps: input.channel00_ext_fps,
                    channel00_ext_video_bitrate: input.channel00_ext_video_bitrate,
                    channel00_ext_resolution: input.channel00_ext_resolution,
                    reboot: input.reboot,
                    synchronize_time: input.synchronize_time,
                },
            )
            .await
            .map(json_result)
            .map_err(sdk_error)
    }

    #[tool(
        description = "Удалить IP-устройство (grabber) с сервера TRASSIR.",
        annotations(read_only_hint = false)
    )]
    async fn ip_device_delete(
        &self,
        Parameters(input): Parameters<IpDeviceIdInput>,
    ) -> Result<CallToolResult, String> {
        self.manager_for(Operation::DeviceDelete, &input.server_id)
            .await?
            .ip_device_delete(&input.server_id, &input.device_guid)
            .await
            .map(json_result)
            .map_err(sdk_error)
    }

    #[tool(
        description = "Переместить камеру/канал в другую папку, переименовать или обновить параметры IP-подключения связанного устройства.",
        annotations(read_only_hint = false)
    )]
    async fn camera_move(
        &self,
        Parameters(input): Parameters<CameraMoveInput>,
    ) -> Result<CallToolResult, String> {
        let snap = self
            .snapshot_for(Operation::CameraMove, &input.server_id)
            .await?;
        self.require_local_channel(&snap, &input.server_id, &input.channel_guid, false)
            .await?;
        snap.manager
            .camera_move(
                &input.server_id,
                MoveCameraParams {
                    channel_guid: input.channel_guid,
                    new_folder: input.new_folder,
                    new_name: input.new_name,
                    new_connection_ip: input.new_connection_ip,
                    new_connection_port: input.new_connection_port,
                    new_connection_username: input.new_connection_username,
                    new_connection_password: input.new_connection_password,
                },
            )
            .await
            .map(json_result)
            .map_err(sdk_error)
    }

    #[tool(
        description = "Перенести IP-камеру и настройки её канала с одного сервера TRASSIR на другой (с опциональным отключением или удалением источника).",
        annotations(read_only_hint = false)
    )]
    async fn ip_device_migrate(
        &self,
        Parameters(input): Parameters<IpDeviceMigrateInput>,
    ) -> Result<CallToolResult, String> {
        let disable_source = input.disable_source.unwrap_or(false);
        let remove_source = input.remove_source.unwrap_or(false);
        let Snapshot {
            manager, policy, ..
        } = self.snapshot().await?;
        policy.require_node(Operation::DeviceSettings, &input.source_server_id)?;
        policy.require_node(Operation::DeviceMigrate, &input.target_server_id)?;
        if manager
            .is_read_only(&input.target_server_id)
            .unwrap_or(true)
        {
            return Err("Целевой узел настроен только для чтения (read_only).".to_owned());
        }
        if disable_source {
            policy.require_node(Operation::DeviceUpdate, &input.source_server_id)?;
        }
        if remove_source {
            policy.require_node(Operation::DeviceDelete, &input.source_server_id)?;
        }
        if (disable_source || remove_source)
            && manager
                .is_read_only(&input.source_server_id)
                .unwrap_or(true)
        {
            return Err("Исходный узел настроен только для чтения (read_only).".to_owned());
        }
        manager
            .ip_device_migrate(
                &input.source_server_id,
                &input.target_server_id,
                MigrateIpDeviceParams {
                    device_guid: input.device_guid,
                    override_ip: input.override_ip,
                    override_port: input.override_port,
                    override_username: input.override_username,
                    override_password: input.override_password,
                    new_name: input.new_name,
                    new_folder: input.new_folder,
                    copy_permissions: input.copy_permissions.unwrap_or(false),
                    disable_source,
                    remove_source,
                },
            )
            .await
            .map(json_result)
            .map_err(sdk_error)
    }

    #[tool(
        description = "Получить токен и URL видео/аудиопотока (RTSP, HLS, MJPEG, FLV, JPEG, custom) для канала без раскрытия пароля.",
        annotations(read_only_hint = true)
    )]
    async fn channel_stream_url(
        &self,
        Parameters(input): Parameters<StreamUrlInput>,
    ) -> Result<CallToolResult, String> {
        let snap = self
            .snapshot_for(Operation::ChannelStreamUrl, &input.server_id)
            .await?;
        self.require_local_channel(&snap, &input.server_id, &input.channel_guid, false)
            .await?;
        snap.manager
            .channel_stream_url(
                &input.server_id,
                StreamUrlParams {
                    channel_guid: input.channel_guid,
                    container: input.container.unwrap_or_else(|| "rtsp".to_owned()),
                    stream: input.stream.unwrap_or_else(|| "main".to_owned()),
                    quality: input.quality,
                    framerate: input.framerate,
                    hw: input.hw,
                },
            )
            .await
            .map(json_result)
            .map_err(sdk_error)
    }

    #[tool(
        description = "Проверить календарь, шкалу времени и состояние видеоархива канала.",
        annotations(read_only_hint = true)
    )]
    async fn archive_status(
        &self,
        Parameters(input): Parameters<ArchiveStatusInput>,
    ) -> Result<CallToolResult, String> {
        let snap = self
            .snapshot_for(Operation::ArchiveStatus, &input.server_id)
            .await?;
        self.require_local_channel(&snap, &input.server_id, &input.channel_guid, false)
            .await?;
        snap.manager
            .archive_status(
                &input.server_id,
                &input.channel_guid,
                input.query_type.as_deref().unwrap_or("all"),
                input.stream.as_deref().unwrap_or("archive_main"),
            )
            .await
            .map(json_result)
            .map_err(sdk_error)
    }

    #[tool(
        description = "Управлять воспроизведением активного архивного потока (/archive_command).",
        annotations(read_only_hint = true)
    )]
    async fn archive_playback_control(
        &self,
        Parameters(input): Parameters<ArchivePlaybackInput>,
    ) -> Result<CallToolResult, String> {
        let snap = self
            .snapshot_for(Operation::ArchivePlaybackControl, &input.server_id)
            .await?;
        if let Some(ref ch) = input.channel_guid {
            self.require_local_channel(&snap, &input.server_id, ch, false)
                .await?;
        }
        snap.manager
            .archive_playback_control(
                &input.server_id,
                ArchiveCommandParams {
                    channel_guid: input.channel_guid,
                    token: input.token,
                    stream: input.stream.unwrap_or_else(|| "archive_main".to_owned()),
                    command: input.command,
                    start: input.start,
                    stop: input.stop,
                    speed: input.speed,
                    timestamp: input.timestamp,
                    direction: input.direction,
                },
            )
            .await
            .map(json_result)
            .map_err(sdk_error)
    }

    #[tool(
        description = "Запустить локальный экспорт фрагмента архива в папку скриншотов/экспорта на сервере TRASSIR.",
        annotations(read_only_hint = false)
    )]
    async fn archive_export_local(
        &self,
        Parameters(input): Parameters<ArchiveExportLocalInput>,
    ) -> Result<CallToolResult, String> {
        let snap = self
            .snapshot_for(Operation::ArchiveExportLocal, &input.server_id)
            .await?;
        self.require_local_channel(&snap, &input.server_id, &input.channel_guid, false)
            .await?;
        snap.manager
            .archive_export_local(
                &input.server_id,
                LocalExportParams {
                    channel_guid: input.channel_guid,
                    start_time: input.start_time,
                    end_time: input.end_time,
                    filename: input.filename,
                    options: input.options,
                },
            )
            .await
            .map(json_result)
            .map_err(sdk_error)
    }

    #[tool(
        description = "Получить список задач локального экспорта архива или отменить задачу по task_id.",
        annotations(read_only_hint = false)
    )]
    async fn archive_export_tasks(
        &self,
        Parameters(input): Parameters<ArchiveExportTasksInput>,
    ) -> Result<CallToolResult, String> {
        let manager = self
            .manager_for(Operation::ArchiveExportTasks, &input.server_id)
            .await?;
        if input.cancel_task_id.is_some() && manager.is_read_only(&input.server_id).unwrap_or(true)
        {
            return Err("Узел настроен только для чтения (read_only).".to_owned());
        }
        manager
            .archive_export_tasks(&input.server_id, input.cancel_task_id.as_deref())
            .await
            .map(json_result)
            .map_err(sdk_error)
    }

    #[tool(
        description = "Удалённо выгрузить фрагмент архива в MP4 через JIT-экспорт (до 30 минут), вернуть размер, SHA-256 и опционально Base64.",
        annotations(read_only_hint = true)
    )]
    async fn archive_jit_export(
        &self,
        Parameters(input): Parameters<ArchiveJitExportInput>,
    ) -> Result<CallToolResult, String> {
        let snap = self
            .snapshot_for(Operation::ArchiveJitExport, &input.server_id)
            .await?;
        self.require_local_channel(&snap, &input.server_id, &input.resource_guid, false)
            .await?;
        snap.manager
            .archive_jit_export(
                &input.server_id,
                JitExportParams {
                    resource_guid: input.resource_guid,
                    start_ts: input.start_ts,
                    end_ts: input.end_ts,
                    is_hardware: input.is_hardware.unwrap_or(false),
                    prefer_substream: input.prefer_substream.unwrap_or(false),
                    include_base64: input.include_base64.unwrap_or(false),
                },
            )
            .await
            .map(json_result)
            .map_err(sdk_error)
    }

    #[tool(
        description = "Управлять PTZ-камерой (поворот, зум, фокус, диафрагма, координаты, меню OSD).",
        annotations(read_only_hint = false)
    )]
    async fn ptz_control(
        &self,
        Parameters(input): Parameters<PtzControlInput>,
    ) -> Result<CallToolResult, String> {
        let snap = self
            .snapshot_for(Operation::PtzControl, &input.server_id)
            .await?;
        self.require_local_channel(&snap, &input.server_id, &input.channel_guid, false)
            .await?;
        snap.manager
            .ptz_execute(
                &input.server_id,
                PtzControlParams {
                    channel_guid: input.channel_guid,
                    command: input.command,
                    speed: input.speed,
                    speed_x: input.speed_x,
                    speed_y: input.speed_y,
                    pan: input.pan,
                    tilt: input.tilt,
                    zoom: input.zoom,
                    preset: None,
                    hold_ms: input.hold_ms,
                },
            )
            .await
            .map(json_result)
            .map_err(sdk_error)
    }

    #[tool(
        description = "Вызвать, сохранить, удалить пресет PTZ или запустить патрулирование.",
        annotations(read_only_hint = false)
    )]
    async fn ptz_preset(
        &self,
        Parameters(input): Parameters<PtzPresetInput>,
    ) -> Result<CallToolResult, String> {
        let snap = self
            .snapshot_for(Operation::PtzPreset, &input.server_id)
            .await?;
        self.require_local_channel(&snap, &input.server_id, &input.channel_guid, false)
            .await?;
        let command = match input.action.as_str() {
            "goto" | "preset_goto" => "preset_goto",
            "save" | "preset_save" => "preset_save",
            "delete" | "preset_delete" => "preset_delete",
            "patrol_start" | "preset_patrol_start" => "preset_patrol_start",
            _ => return Err("Укажите действие: goto, save, delete или patrol_start.".to_owned()),
        }
        .to_owned();
        snap.manager
            .ptz_execute(
                &input.server_id,
                PtzControlParams {
                    channel_guid: input.channel_guid,
                    command,
                    speed: None,
                    speed_x: None,
                    speed_y: None,
                    pan: None,
                    tilt: None,
                    zoom: None,
                    preset: Some(input.preset),
                    hold_ms: None,
                },
            )
            .await
            .map(json_result)
            .map_err(sdk_error)
    }

    #[tool(
        description = "Список скриптов, правил, циклов и расписаний TRASSIR в /settings/scripts/.",
        annotations(read_only_hint = true)
    )]
    async fn script_list(
        &self,
        Parameters(input): Parameters<ScriptListInput>,
    ) -> Result<CallToolResult, String> {
        let fresh = caller_wants_fresh(input.fresh);
        self.manager_for(Operation::ScriptList, &input.server_id)
            .await?
            .script_list_with_fresh(&input.server_id, input.item_type.as_deref(), fresh)
            .await
            .map(json_result)
            .map_err(sdk_error)
    }

    #[tool(
        description = "Прочитать код, язык и несекретные параметры скрипта TRASSIR по его GUID.",
        annotations(read_only_hint = true)
    )]
    async fn script_inspect(
        &self,
        Parameters(input): Parameters<ScriptIdInput>,
    ) -> Result<CallToolResult, String> {
        let fresh = caller_wants_fresh(None);
        self.manager_for(Operation::ScriptInspect, &input.server_id)
            .await?
            .script_inspect_with_fresh(&input.server_id, &input.script_guid, fresh)
            .await
            .map(json_result)
            .map_err(sdk_error)
    }

    #[tool(
        description = "Включить/выключить скрипт или правило TRASSIR либо выполнить принудительный запуск (force_run).",
        annotations(read_only_hint = false)
    )]
    async fn script_toggle_or_run(
        &self,
        Parameters(input): Parameters<ScriptToggleRunInput>,
    ) -> Result<CallToolResult, String> {
        self.manager_for(Operation::ScriptControl, &input.server_id)
            .await?
            .script_toggle_or_run(
                &input.server_id,
                &input.script_guid,
                input.enable,
                input.force_run.unwrap_or(false),
            )
            .await
            .map(json_result)
            .map_err(sdk_error)
    }

    #[tool(
        description = "Создать или обновить код и параметры Python/TRASSIR-скрипта на сервере.",
        annotations(read_only_hint = false)
    )]
    async fn script_deploy(
        &self,
        Parameters(input): Parameters<ScriptDeployInput>,
    ) -> Result<CallToolResult, String> {
        self.manager_for(Operation::ScriptDeploy, &input.server_id)
            .await?
            .script_deploy(
                &input.server_id,
                DeployScriptParams {
                    script_guid: input.script_guid,
                    name: input.name,
                    script: input.script,
                    language: input.language,
                    parameters: input.parameters,
                    enable: input.enable,
                },
            )
            .await
            .map(json_result)
            .map_err(sdk_error)
    }

    #[tool(
        description = "Удалить скрипт TRASSIR из /settings/scripts/ по script_guid.",
        annotations(read_only_hint = false)
    )]
    async fn script_delete(
        &self,
        Parameters(input): Parameters<ScriptIdInput>,
    ) -> Result<CallToolResult, String> {
        self.manager_for(Operation::ScriptDelete, &input.server_id)
            .await?
            .script_delete(&input.server_id, &input.script_guid)
            .await
            .map(json_result)
            .map_err(sdk_error)
    }

    #[tool(
        description = "Вызвать метод SDK у объекта TRASSIR (/objects/<guid>/<method>).",
        annotations(read_only_hint = false)
    )]
    async fn object_call_method(
        &self,
        Parameters(input): Parameters<ObjectCallMethodInput>,
    ) -> Result<CallToolResult, String> {
        let params = input.params.unwrap_or_default();
        self.manager_for(Operation::ObjectCallMethod, &input.server_id)
            .await?
            .object_call_method(&input.server_id, &input.object_guid, &input.method, &params)
            .await
            .map(json_result)
            .map_err(sdk_error)
    }

    #[tool(
        description = "Активировать или настроить аппаратный тревожный выход/реле IP-устройства (outputNN_startup / relayNN_startup).",
        annotations(read_only_hint = false)
    )]
    async fn hardware_trigger(
        &self,
        Parameters(input): Parameters<HardwareTriggerInput>,
    ) -> Result<CallToolResult, String> {
        self.manager_for(Operation::HardwareTrigger, &input.server_id)
            .await?
            .hardware_trigger(
                &input.server_id,
                &input.device_guid,
                &input.output_key,
                &input.value,
            )
            .await
            .map(json_result)
            .map_err(sdk_error)
    }
}

#[tool_handler(router = self.tool_router)]
impl ServerHandler for TrassirMcpServer {
    fn get_info(&self) -> rmcp::model::ServerConfig {
        let capabilities = rmcp::model::ServerCapabilities::builder()
            .enable_tools()
            .enable_resources()
            .enable_prompts()
            .build();
        rmcp::model::ServerConfig::new(capabilities).with_instructions(
            "Получите server_id через list_servers. Справочники и сценарии доступны через ресурсы и подсказки MCP.",
        )
    }

    async fn list_tools(
        &self,
        request: Option<rmcp::model::PaginatedRequestParams>,
        context: rmcp::service::RequestContext<rmcp::RoleServer>,
    ) -> Result<rmcp::model::ListToolsResult, rmcp::ErrorData> {
        self.visible_tools(request, &context).await
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: rmcp::service::RequestContext<rmcp::RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        let caller = self.current_caller(Some(&context));
        self.execute_with_caller(request, context, caller).await
    }

    async fn list_resources(
        &self,
        request: Option<rmcp::model::PaginatedRequestParams>,
        _context: rmcp::service::RequestContext<rmcp::RoleServer>,
    ) -> Result<rmcp::model::ListResourcesResult, rmcp::ErrorData> {
        crate::reference::resources(request)
    }

    async fn read_resource(
        &self,
        request: rmcp::model::ReadResourceRequestParams,
        _context: rmcp::service::RequestContext<rmcp::RoleServer>,
    ) -> Result<rmcp::model::ReadResourceResponse, rmcp::ErrorData> {
        crate::reference::read(&request.uri)
    }

    async fn list_prompts(
        &self,
        request: Option<rmcp::model::PaginatedRequestParams>,
        _context: rmcp::service::RequestContext<rmcp::RoleServer>,
    ) -> Result<rmcp::model::ListPromptsResult, rmcp::ErrorData> {
        crate::reference::prompts(request)
    }

    async fn get_prompt(
        &self,
        request: rmcp::model::GetPromptRequestParams,
        _context: rmcp::service::RequestContext<rmcp::RoleServer>,
    ) -> Result<rmcp::model::GetPromptResponse, rmcp::ErrorData> {
        crate::reference::prompt(request)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn channel_lookup_requires_unambiguous_guid() {
        let channels = vec![
            json!({ "guid": "camera", "name": "Касса" }),
            json!({ "guid": "camera", "name": "Вход", "server_guid": "remote" }),
        ];
        assert!(channel_by_guid(channels.clone(), "camera", None).is_err());
        assert!(channel_by_guid(channels.clone(), "Касса", None).is_err());
        assert!(channel_by_guid(channels.clone(), "camera", Some("absent")).is_err());
        let remote = channel_by_guid(channels, "camera", Some("remote")).unwrap();
        assert_eq!(remote["name"], "Вход");
    }
}
