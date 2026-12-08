use anyhow::{ensure, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};

pub const MCP_TOKEN_PREFIX: &str = "tmcp_";
const RAW_TOKEN_BYTES: usize = 32;

pub fn generate_mcp_token() -> Result<(String, String, [u8; 32])> {
    let mut raw = [0u8; RAW_TOKEN_BYTES];
    getrandom::fill(&mut raw).map_err(|_| anyhow::anyhow!("Could not generate random token"))?;
    let encoded = URL_SAFE_NO_PAD.encode(raw);
    let full = format!("{MCP_TOKEN_PREFIX}{encoded}");
    let digest: [u8; 32] = Sha256::digest(full.as_bytes()).into();
    let hint_tail: String = encoded.chars().take(5).collect();
    let prefix_hint = format!("{MCP_TOKEN_PREFIX}{hint_tail}...");
    Ok((full, prefix_hint, digest))
}

pub fn hash_mcp_token(raw: &str) -> Option<[u8; 32]> {
    let trimmed = raw.trim();
    if !trimmed.starts_with(MCP_TOKEN_PREFIX) || trimmed.len() != MCP_TOKEN_PREFIX.len() + 43 {
        return None;
    }
    let b64 = &trimmed[MCP_TOKEN_PREFIX.len()..];
    let decoded = URL_SAFE_NO_PAD.decode(b64).ok()?;
    if decoded.len() != RAW_TOKEN_BYTES {
        return None;
    }
    Some(Sha256::digest(trimmed.as_bytes()).into())
}

pub fn extract_bearer_token(header_val: &str) -> Option<&str> {
    let (scheme, token) = header_val.split_once(' ')?;
    if scheme.eq_ignore_ascii_case("Bearer") {
        Some(token.trim())
    } else {
        None
    }
}

pub const DENIED: &str = "Операция недоступна для указанного сервера или ресурса.";

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Operation {
    ListServers,
    Health,
    Objects,
    ListChannels,
    ChannelInfo,
    Screenshot,
    Events,
    Settings,
    SystemPoll,
    LprPoll,
    PosPoll,
    ListAnalytics,
    DescribeAnalytics,
    QueryAnalytics,
    SearchAnalytics,
    ChannelSettings,
    DeviceList,
    DeviceDrivers,
    ListUsers,
    UserDetails,
    CreateUser,
    AssignCameras,
    DeleteUser,
    ListGroups,
    CreateGroup,
    AssignGroupCameras,
    DeleteGroup,
    SetUserGroup,
    UpdateUser,
    ClonePermissions,
    SettingsRead,
    SettingsSet,
    SettingsBatchSet,
    SettingsExport,
    SettingsImport,
    ChannelSetSettings,
    DeviceSettings,
    DeviceAdd,
    DeviceUpdate,
    DeviceDelete,
    CameraMove,
    DeviceMigrate,
    ChannelStreamUrl,
    ArchiveStatus,
    ArchivePlaybackControl,
    ArchiveExportLocal,
    ArchiveExportTasks,
    ArchiveJitExport,
    PtzControl,
    PtzPreset,
    ScriptList,
    ScriptInspect,
    ScriptControl,
    ScriptDeploy,
    ScriptDelete,
    ObjectCallMethod,
    HardwareTrigger,
    UserAudit,
}

impl Operation {
    pub fn from_grant(name: &str) -> Option<Self> {
        match name {
            "list_servers" => Some(Self::ListServers),
            "check_server_health" => Some(Self::Health),
            "get_objects" => Some(Self::Objects),
            "list_channels" => Some(Self::ListChannels),
            "get_channel_info" => Some(Self::ChannelInfo),
            "get_screenshot" => Some(Self::Screenshot),
            "get_events" => Some(Self::Events),
            "settings_get" => Some(Self::Settings),
            "events_poll" => Some(Self::SystemPoll),
            "lpr_events_poll" => Some(Self::LprPoll),
            "pos_events_poll" => Some(Self::PosPoll),
            "pg_list_tables" => Some(Self::ListAnalytics),
            "pg_describe_table" => Some(Self::DescribeAnalytics),
            "pg_query_readonly" => Some(Self::QueryAnalytics),
            "pg_search_analytics" => Some(Self::SearchAnalytics),
            "channel_get_settings" => Some(Self::ChannelSettings),
            "ip_device_list" => Some(Self::DeviceList),
            "ip_device_drivers" => Some(Self::DeviceDrivers),
            "user_list" => Some(Self::ListUsers),
            "user_get_details" => Some(Self::UserDetails),
            "user_create" => Some(Self::CreateUser),
            "user_assign_cameras" => Some(Self::AssignCameras),
            "user_delete" => Some(Self::DeleteUser),
            "group_list" => Some(Self::ListGroups),
            "group_create" => Some(Self::CreateGroup),
            "group_assign_cameras" => Some(Self::AssignGroupCameras),
            "group_delete" => Some(Self::DeleteGroup),
            "user_set_group" => Some(Self::SetUserGroup),
            "user_update" => Some(Self::UpdateUser),
            "user_clone_permissions" => Some(Self::ClonePermissions),
            "settings_read" => Some(Self::SettingsRead),
            "settings_set" => Some(Self::SettingsSet),
            "settings_batch_set" => Some(Self::SettingsBatchSet),
            "settings_export" => Some(Self::SettingsExport),
            "settings_import" => Some(Self::SettingsImport),
            "channel_set_settings" => Some(Self::ChannelSetSettings),
            "ip_device_get_settings" => Some(Self::DeviceSettings),
            "ip_device_add" => Some(Self::DeviceAdd),
            "ip_device_update" => Some(Self::DeviceUpdate),
            "ip_device_delete" => Some(Self::DeviceDelete),
            "camera_move" => Some(Self::CameraMove),
            "ip_device_migrate" => Some(Self::DeviceMigrate),
            "channel_stream_url" => Some(Self::ChannelStreamUrl),
            "archive_status" => Some(Self::ArchiveStatus),
            "archive_playback_control" => Some(Self::ArchivePlaybackControl),
            "archive_export_local" => Some(Self::ArchiveExportLocal),
            "archive_export_tasks" => Some(Self::ArchiveExportTasks),
            "archive_jit_export" => Some(Self::ArchiveJitExport),
            "ptz_control" => Some(Self::PtzControl),
            "ptz_preset" => Some(Self::PtzPreset),
            "script_list" => Some(Self::ScriptList),
            "script_inspect" => Some(Self::ScriptInspect),
            "script_toggle_or_run" => Some(Self::ScriptControl),
            "script_deploy" => Some(Self::ScriptDeploy),
            "script_delete" => Some(Self::ScriptDelete),
            "object_call_method" => Some(Self::ObjectCallMethod),
            "hardware_trigger" => Some(Self::HardwareTrigger),
            "user_audit_report" => Some(Self::UserAudit),
            _ => None,
        }
    }

    pub fn is_write(self) -> bool {
        matches!(
            self,
            Self::CreateUser
                | Self::AssignCameras
                | Self::DeleteUser
                | Self::CreateGroup
                | Self::AssignGroupCameras
                | Self::DeleteGroup
                | Self::SetUserGroup
                | Self::UpdateUser
                | Self::ClonePermissions
                | Self::SettingsSet
                | Self::SettingsBatchSet
                | Self::SettingsImport
                | Self::ChannelSetSettings
                | Self::DeviceAdd
                | Self::DeviceUpdate
                | Self::DeviceDelete
                | Self::CameraMove
                | Self::DeviceMigrate
                | Self::ArchiveExportLocal
                | Self::PtzControl
                | Self::PtzPreset
                | Self::ScriptControl
                | Self::ScriptDeploy
                | Self::ScriptDelete
                | Self::ObjectCallMethod
                | Self::HardwareTrigger
        )
    }

    pub fn for_tool(name: &str) -> Option<Self> {
        match name {
            "server_list" => Some(Self::ListServers),
            "server_health" | "fleet_health_summary" => Some(Self::Health),
            "object_tree" => Some(Self::Objects),
            "channel_list" | "fleet_search" => Some(Self::ListChannels),
            "channel_screenshot" | "channel_batch_screenshots" => Some(Self::Screenshot),
            "fleet_user_create" => Some(Self::CreateUser),
            _ => Self::from_grant(name),
        }
    }

    fn accepts_channel(self) -> bool {
        matches!(self, Self::ListChannels | Self::ChannelInfo)
    }

    pub fn grant_name(self) -> &'static str {
        self.meta().operation
    }

    pub fn meta(self) -> &'static OperationMeta {
        let name = match self {
            Self::ListServers => "list_servers",
            Self::Health => "check_server_health",
            Self::Objects => "get_objects",
            Self::ListChannels => "list_channels",
            Self::ChannelInfo => "get_channel_info",
            Self::Screenshot => "get_screenshot",
            Self::Events => "get_events",
            Self::Settings => "settings_get",
            Self::SystemPoll => "events_poll",
            Self::LprPoll => "lpr_events_poll",
            Self::PosPoll => "pos_events_poll",
            Self::ListAnalytics => "pg_list_tables",
            Self::DescribeAnalytics => "pg_describe_table",
            Self::QueryAnalytics => "pg_query_readonly",
            Self::SearchAnalytics => "pg_search_analytics",
            Self::ChannelSettings => "channel_get_settings",
            Self::DeviceList => "ip_device_list",
            Self::DeviceDrivers => "ip_device_drivers",
            Self::ListUsers => "user_list",
            Self::UserDetails => "user_get_details",
            Self::CreateUser => "user_create",
            Self::AssignCameras => "user_assign_cameras",
            Self::DeleteUser => "user_delete",
            Self::ListGroups => "group_list",
            Self::CreateGroup => "group_create",
            Self::AssignGroupCameras => "group_assign_cameras",
            Self::DeleteGroup => "group_delete",
            Self::SetUserGroup => "user_set_group",
            Self::UpdateUser => "user_update",
            Self::ClonePermissions => "user_clone_permissions",
            Self::SettingsRead => "settings_read",
            Self::SettingsSet => "settings_set",
            Self::SettingsBatchSet => "settings_batch_set",
            Self::SettingsExport => "settings_export",
            Self::SettingsImport => "settings_import",
            Self::ChannelSetSettings => "channel_set_settings",
            Self::DeviceSettings => "ip_device_get_settings",
            Self::DeviceAdd => "ip_device_add",
            Self::DeviceUpdate => "ip_device_update",
            Self::DeviceDelete => "ip_device_delete",
            Self::CameraMove => "camera_move",
            Self::DeviceMigrate => "ip_device_migrate",
            Self::ChannelStreamUrl => "channel_stream_url",
            Self::ArchiveStatus => "archive_status",
            Self::ArchivePlaybackControl => "archive_playback_control",
            Self::ArchiveExportLocal => "archive_export_local",
            Self::ArchiveExportTasks => "archive_export_tasks",
            Self::ArchiveJitExport => "archive_jit_export",
            Self::PtzControl => "ptz_control",
            Self::PtzPreset => "ptz_preset",
            Self::ScriptList => "script_list",
            Self::ScriptInspect => "script_inspect",
            Self::ScriptControl => "script_toggle_or_run",
            Self::ScriptDeploy => "script_deploy",
            Self::ScriptDelete => "script_delete",
            Self::ObjectCallMethod => "object_call_method",
            Self::HardwareTrigger => "hardware_trigger",
            Self::UserAudit => "user_audit_report",
        };
        ALL_OPERATION_META
            .iter()
            .find(|m| m.operation == name)
            .expect("every Operation variant has metadata")
    }

    pub fn all_metadata() -> &'static [OperationMeta] {
        ALL_OPERATION_META
    }
}

#[derive(Clone, Copy, Debug)]
pub struct OperationMeta {
    pub operation: &'static str,
    pub title_ru: &'static str,
    pub category: &'static str,
    pub category_ru: &'static str,
    pub description_ru: &'static str,
    pub is_write: bool,
}

const ALL_OPERATION_META: &[OperationMeta] = &[
    OperationMeta {
        operation: "list_servers",
        title_ru: "Список серверов",
        category: "servers",
        category_ru: "Серверы и мониторинг",
        description_ru: "Возвращает список доступных серверов TRASSIR VMS и их режим доступа.",
        is_write: false,
    },
    OperationMeta {
        operation: "check_server_health",
        title_ru: "Состояние сервера (health)",
        category: "servers",
        category_ru: "Серверы и мониторинг",
        description_ru: "Проверяет статус дисков, базы данных, каналов и аптайм узла TRASSIR.",
        is_write: false,
    },
    OperationMeta {
        operation: "get_objects",
        title_ru: "Дерево объектов",
        category: "servers",
        category_ru: "Серверы и мониторинг",
        description_ru: "Читает иерархию объектов TRASSIR (каналы, IP-устройства, папки, скрипты).",
        is_write: false,
    },
    OperationMeta {
        operation: "settings_get",
        title_ru: "Параметры health из настроек",
        category: "servers",
        category_ru: "Серверы и мониторинг",
        description_ru: "Читает диагностические ключи каталога /settings/health/ узла TRASSIR.",
        is_write: false,
    },
    OperationMeta {
        operation: "list_channels",
        title_ru: "Список каналов и поиск",
        category: "channels",
        category_ru: "Каналы и скриншоты",
        description_ru: "Возвращает список камер/каналов с фильтрацией и поиском по всему парку серверов.",
        is_write: false,
    },
    OperationMeta {
        operation: "get_channel_info",
        title_ru: "Сведения о канале",
        category: "channels",
        category_ru: "Каналы и скриншоты",
        description_ru: "Показывает детальную информацию и права выбранного канала TRASSIR.",
        is_write: false,
    },
    OperationMeta {
        operation: "get_screenshot",
        title_ru: "Скриншоты камер",
        category: "channels",
        category_ru: "Каналы и скриншоты",
        description_ru: "Снимает текущий или архивный JPEG-кадр с одной или нескольких камер.",
        is_write: false,
    },
    OperationMeta {
        operation: "channel_get_settings",
        title_ru: "Настройки канала (чтение)",
        category: "channels",
        category_ru: "Каналы и скриншоты",
        description_ru: "Читает параметры кодека, детекторов и записи для выбранного канала.",
        is_write: false,
    },
    OperationMeta {
        operation: "channel_set_settings",
        title_ru: "Настройки канала (запись)",
        category: "channels",
        category_ru: "Каналы и скриншоты",
        description_ru: "Изменяет имя, режим детекторов или поток записи канала.",
        is_write: true,
    },
    OperationMeta {
        operation: "get_events",
        title_ru: "Буфер последних событий",
        category: "events",
        category_ru: "События и журналы",
        description_ru: "Читает текущий кольцевой буфер последних событий /events (до 100 записей).",
        is_write: false,
    },
    OperationMeta {
        operation: "events_poll",
        title_ru: "Поток системных событий",
        category: "events",
        category_ru: "События и журналы",
        description_ru: "Читает системные события TRASSIR с продвижением курсора.",
        is_write: false,
    },
    OperationMeta {
        operation: "lpr_events_poll",
        title_ru: "События автономеров (LPR)",
        category: "events",
        category_ru: "События и журналы",
        description_ru: "Читает события распознавания автомобильных номеров с курсором.",
        is_write: false,
    },
    OperationMeta {
        operation: "pos_events_poll",
        title_ru: "Кассовые события (POS)",
        category: "events",
        category_ru: "События и журналы",
        description_ru: "Читает события кассового контроля (POS) с курсором.",
        is_write: false,
    },
    OperationMeta {
        operation: "pg_list_tables",
        title_ru: "Таблицы аналитики PG",
        category: "analytics",
        category_ru: "Аналитика PostgreSQL",
        description_ru: "Показывает список доступных таблиц внешней базы аналитики событий.",
        is_write: false,
    },
    OperationMeta {
        operation: "pg_describe_table",
        title_ru: "Схема таблицы аналитики",
        category: "analytics",
        category_ru: "Аналитика PostgreSQL",
        description_ru: "Описывает колонки и типы таблицы в базе аналитики.",
        is_write: false,
    },
    OperationMeta {
        operation: "pg_query_readonly",
        title_ru: "Read-only выборка аналитики",
        category: "analytics",
        category_ru: "Аналитика PostgreSQL",
        description_ru: "Выполняет ограниченный параметризованный запрос к событиям аналитики.",
        is_write: false,
    },
    OperationMeta {
        operation: "pg_search_analytics",
        title_ru: "Поиск по аналитике",
        category: "analytics",
        category_ru: "Аналитика PostgreSQL",
        description_ru: "Выполняет полнотекстовый/фильтруемый поиск по истории событий аналитики.",
        is_write: false,
    },
    OperationMeta {
        operation: "ip_device_list",
        title_ru: "Список IP-устройств",
        category: "devices",
        category_ru: "IP-устройства и камеры",
        description_ru: "Перечисляет IP-камеры и видеосерверы (grabbers), их IP и модели.",
        is_write: false,
    },
    OperationMeta {
        operation: "ip_device_drivers",
        title_ru: "Драйверы IP-устройств",
        category: "devices",
        category_ru: "IP-устройства и камеры",
        description_ru: "Показывает поддерживаемые драйверы/бренды камер для добавления на сервер.",
        is_write: false,
    },
    OperationMeta {
        operation: "ip_device_get_settings",
        title_ru: "Настройки IP-устройства (чтение)",
        category: "devices",
        category_ru: "IP-устройства и камеры",
        description_ru: "Читает безопасные настройки IP-устройства (имя, модель, IP, порты, канал; секреты скрыты).",
        is_write: false,
    },
    OperationMeta {
        operation: "ip_device_add",
        title_ru: "Добавление IP-устройства",
        category: "devices",
        category_ru: "IP-устройства и камеры",
        description_ru: "Создаёт новое IP-устройство (камеру/ONVIF/RTSP) на сервере TRASSIR.",
        is_write: true,
    },
    OperationMeta {
        operation: "ip_device_update",
        title_ru: "Обновление IP-устройства",
        category: "devices",
        category_ru: "IP-устройства и камеры",
        description_ru: "Меняет имя, IP, порт, модель, статус или привязанный канал IP-устройства.",
        is_write: true,
    },
    OperationMeta {
        operation: "ip_device_delete",
        title_ru: "Удаление IP-устройства",
        category: "devices",
        category_ru: "IP-устройства и камеры",
        description_ru: "Удаляет IP-устройство из конфигурации сервера TRASSIR.",
        is_write: true,
    },
    OperationMeta {
        operation: "camera_move",
        title_ru: "Перенос камеры на одном сервере",
        category: "devices",
        category_ru: "IP-устройства и камеры",
        description_ru: "Пересоздаёт камеру на другой IP/порт или драйвер на том же сервере с переносом настроек.",
        is_write: true,
    },
    OperationMeta {
        operation: "ip_device_migrate",
        title_ru: "Миграция камеры между серверами",
        category: "devices",
        category_ru: "IP-устройства и камеры",
        description_ru: "Переносит IP-камеру с сервера А на сервер Б с копированием имени, настроек и ACL прав.",
        is_write: true,
    },
    OperationMeta {
        operation: "channel_stream_url",
        title_ru: "URL видеопотока канала",
        category: "archive",
        category_ru: "Архив и видеопотоки",
        description_ru: "Получает RTSP/HLS/MJPEG/WebRTC ссылки видеопотока канала.",
        is_write: false,
    },
    OperationMeta {
        operation: "archive_status",
        title_ru: "Статус и календарь архива",
        category: "archive",
        category_ru: "Архив и видеопотоки",
        description_ru: "Проверяет глубину архива, наличие записи по датам и события в архиве.",
        is_write: false,
    },
    OperationMeta {
        operation: "archive_playback_control",
        title_ru: "Управление плеером архива",
        category: "archive",
        category_ru: "Архив и видеопотоки",
        description_ru: "Создаёт/перемещает/останавливает сессию воспроизведения архива TRASSIR.",
        is_write: false,
    },
    OperationMeta {
        operation: "archive_export_local",
        title_ru: "Локальный экспорт архива",
        category: "archive",
        category_ru: "Архив и видеопотоки",
        description_ru: "Запускает сохранение фрагмента архива на диск сервера TRASSIR.",
        is_write: true,
    },
    OperationMeta {
        operation: "archive_export_tasks",
        title_ru: "Очередь задач экспорта",
        category: "archive",
        category_ru: "Архив и видеопотоки",
        description_ru: "Показывает активные локальные задачи экспорта архива (и позволяет отменить задачу).",
        is_write: false,
    },
    OperationMeta {
        operation: "archive_jit_export",
        title_ru: "JIT-экспорт фрагмента MP4",
        category: "archive",
        category_ru: "Архив и видеопотоки",
        description_ru: "Выгружает короткий фрагмент архива в MP4 напрямую через SDK (до 30 минут).",
        is_write: false,
    },
    OperationMeta {
        operation: "ptz_control",
        title_ru: "Управление PTZ (поворот/зум)",
        category: "ptz",
        category_ru: "Управление PTZ",
        description_ru: "Отправляет команды поворота, зума, фокуса и автоостановки на PTZ-камеру.",
        is_write: true,
    },
    OperationMeta {
        operation: "ptz_preset",
        title_ru: "Пресеты и патрули PTZ",
        category: "ptz",
        category_ru: "Управление PTZ",
        description_ru: "Переключает, сохраняет, удаляет пресеты и запускает патруль PTZ.",
        is_write: true,
    },
    OperationMeta {
        operation: "user_list",
        title_ru: "Список пользователей VMS",
        category: "users",
        category_ru: "Пользователи и группы VMS",
        description_ru: "Показывает учётные записи пользователей TRASSIR с пагинацией.",
        is_write: false,
    },
    OperationMeta {
        operation: "user_get_details",
        title_ru: "Профиль пользователя VMS",
        category: "users",
        category_ru: "Пользователи и группы VMS",
        description_ru: "Читает права, группу, ACL и параметры конкретного пользователя TRASSIR.",
        is_write: false,
    },
    OperationMeta {
        operation: "user_create",
        title_ru: "Создание пользователя VMS",
        category: "users",
        category_ru: "Пользователи и группы VMS",
        description_ru: "Создаёт пользователя TRASSIR (в том числе на парке серверов) с заданными правами.",
        is_write: true,
    },
    OperationMeta {
        operation: "user_update",
        title_ru: "Обновление пользователя VMS",
        category: "users",
        category_ru: "Пользователи и группы VMS",
        description_ru: "Меняет имя, пароль, права или режимы входа пользователя TRASSIR.",
        is_write: true,
    },
    OperationMeta {
        operation: "user_assign_cameras",
        title_ru: "Назначение камер пользователю",
        category: "users",
        category_ru: "Пользователи и группы VMS",
        description_ru: "Выдаёт или обновляет ACL-права доступа пользователя к выбранным камерам.",
        is_write: true,
    },
    OperationMeta {
        operation: "user_delete",
        title_ru: "Удаление пользователя VMS",
        category: "users",
        category_ru: "Пользователи и группы VMS",
        description_ru: "Удаляет учётную запись пользователя на сервере TRASSIR.",
        is_write: true,
    },
    OperationMeta {
        operation: "group_list",
        title_ru: "Список групп пользователей",
        category: "users",
        category_ru: "Пользователи и группы VMS",
        description_ru: "Показывает группы пользователей TRASSIR и их настройки.",
        is_write: false,
    },
    OperationMeta {
        operation: "group_create",
        title_ru: "Создание группы пользователей",
        category: "users",
        category_ru: "Пользователи и группы VMS",
        description_ru: "Создаёт новую группу прав пользователей в TRASSIR.",
        is_write: true,
    },
    OperationMeta {
        operation: "group_assign_cameras",
        title_ru: "Назначение камер группе",
        category: "users",
        category_ru: "Пользователи и группы VMS",
        description_ru: "Задаёт или добавляет права доступа к камерам для группы пользователей.",
        is_write: true,
    },
    OperationMeta {
        operation: "group_delete",
        title_ru: "Удаление группы пользователей",
        category: "users",
        category_ru: "Пользователи и группы VMS",
        description_ru: "Удаляет группу пользователей TRASSIR.",
        is_write: true,
    },
    OperationMeta {
        operation: "user_set_group",
        title_ru: "Назначение группы пользователю",
        category: "users",
        category_ru: "Пользователи и группы VMS",
        description_ru: "Перемещает пользователя TRASSIR в указанную группу.",
        is_write: true,
    },
    OperationMeta {
        operation: "user_clone_permissions",
        title_ru: "Копирование прав пользователя",
        category: "users",
        category_ru: "Пользователи и группы VMS",
        description_ru: "Копирует ACL-права от одного пользователя другому внутри сервера или между серверами.",
        is_write: true,
    },
    OperationMeta {
        operation: "user_audit_report",
        title_ru: "Аудит пользователей VMS",
        category: "audit",
        category_ru: "Аудит и безопасность",
        description_ru: "Собирает отчёт: последний вход IP/время, попытки входа, ACL, /events и журнал коллектора.",
        is_write: false,
    },
    OperationMeta {
        operation: "settings_read",
        title_ru: "Чтение дерева настроек",
        category: "settings",
        category_ru: "Настройки TRASSIR",
        description_ru: "Читает любой несекретный раздел или ключ /settings/ TRASSIR с маскировкой паролей.",
        is_write: false,
    },
    OperationMeta {
        operation: "settings_set",
        title_ru: "Запись настройки TRASSIR",
        category: "settings",
        category_ru: "Настройки TRASSIR",
        description_ru: "Записывает одно значение в /settings/<path> (пароли и токены заблокированы).",
        is_write: true,
    },
    OperationMeta {
        operation: "settings_batch_set",
        title_ru: "Пакетная запись настроек",
        category: "settings",
        category_ru: "Настройки TRASSIR",
        description_ru: "Пакетно обновляет до 32 ключей настроек TRASSIR за один вызов.",
        is_write: true,
    },
    OperationMeta {
        operation: "settings_export",
        title_ru: "Экспорт настроек TRASSIR",
        category: "settings",
        category_ru: "Настройки TRASSIR",
        description_ru: "Выгружает снимок конфигурации TRASSIR (настройки, каналы, IP-устройства, скрипты, лицензии) в JSON без паролей.",
        is_write: false,
    },
    OperationMeta {
        operation: "settings_import",
        title_ru: "Импорт настроек TRASSIR",
        category: "settings",
        category_ru: "Настройки TRASSIR",
        description_ru: "Применяет экспортированный JSON-снимок настроек, каналов и скриптов на сервер TRASSIR (поддерживает dry_run).",
        is_write: true,
    },
    OperationMeta {
        operation: "script_list",
        title_ru: "Список скриптов TRASSIR",
        category: "scripts",
        category_ru: "Скрипты и автоматизация",
        description_ru: "Показывает Python-скрипты, правила, циклы и расписания TRASSIR.",
        is_write: false,
    },
    OperationMeta {
        operation: "script_inspect",
        title_ru: "Чтение кода и параметров скрипта",
        category: "scripts",
        category_ru: "Скрипты и автоматизация",
        description_ru: "Читает исходный код, теги и несекретные параметры скрипта TRASSIR.",
        is_write: false,
    },
    OperationMeta {
        operation: "script_toggle_or_run",
        title_ru: "Запуск/переключение скрипта",
        category: "scripts",
        category_ru: "Скрипты и автоматизация",
        description_ru: "Включает/выключает скрипт или правило либо запускает принудительно (force_run).",
        is_write: true,
    },
    OperationMeta {
        operation: "script_deploy",
        title_ru: "Создание/обновление скрипта",
        category: "scripts",
        category_ru: "Скрипты и автоматизация",
        description_ru: "Разворачивает или обновляет код и параметры Python-скрипта в TRASSIR.",
        is_write: true,
    },
    OperationMeta {
        operation: "script_delete",
        title_ru: "Удаление скрипта TRASSIR",
        category: "scripts",
        category_ru: "Скрипты и автоматизация",
        description_ru: "Удаляет скрипт TRASSIR из /settings/scripts/ по GUID.",
        is_write: true,
    },
    OperationMeta {
        operation: "object_call_method",
        title_ru: "Вызов метода объекта SDK",
        category: "scripts",
        category_ru: "Скрипты и автоматизация",
        description_ru: "Вызывает безопасный метод на объекте TRASSIR (/objects/<guid>/<method>).",
        is_write: true,
    },
    OperationMeta {
        operation: "hardware_trigger",
        title_ru: "Управление тревожным выходом/реле",
        category: "scripts",
        category_ru: "Скрипты и автоматизация",
        description_ru: "Активирует или настраивает выход/реле IP-устройства (outputNN / relayNN).",
        is_write: true,
    },
];

#[derive(Clone, Default)]
struct Scope {
    entire_node: bool,
    local_channels: HashSet<String>,
    remote_channels: HashMap<String, HashSet<String>>,
}

impl Scope {
    fn allows_channel(&self, guid: &str, source: Option<&str>) -> bool {
        self.entire_node
            || match source {
                Some(source) => self
                    .remote_channels
                    .get(source)
                    .is_some_and(|guids| guids.contains(guid)),
                None => self.local_channels.contains(guid),
            }
    }
}

#[derive(Clone)]
pub struct Policy {
    pub revision: i64,
    grants: HashMap<String, HashMap<Operation, Scope>>,
}

#[derive(Clone, PartialEq, Eq)]
pub struct McpTokenPolicy {
    pub id: String,
    pub name: String,
    pub token_prefix: String,
    pub token_digest: [u8; 32],
    pub read_only: bool,
    pub all_servers: bool,
    pub allowed_servers: HashSet<String>,
    pub all_operations: bool,
    pub allowed_operations: HashSet<Operation>,
}

impl std::fmt::Debug for McpTokenPolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("McpTokenPolicy")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("token_prefix", &self.token_prefix)
            .field("read_only", &self.read_only)
            .field("all_servers", &self.all_servers)
            .field("all_operations", &self.all_operations)
            .finish()
    }
}

impl Policy {
    pub fn new(revision: i64) -> Self {
        Self {
            revision,
            grants: HashMap::new(),
        }
    }

    pub fn grant(
        &mut self,
        server: String,
        operation: Operation,
        source: Option<String>,
        resource: Option<String>,
    ) -> Result<()> {
        ensure!(
            (operation.accepts_channel() || resource.is_none())
                && (resource.is_some() || source.is_none()),
            "Invalid registry policy scope"
        );
        let scope = self
            .grants
            .entry(server)
            .or_default()
            .entry(operation)
            .or_default();
        match (resource, source) {
            (Some(guid), Some(source)) => {
                scope
                    .remote_channels
                    .entry(source)
                    .or_default()
                    .insert(guid);
            }
            (Some(guid), None) => {
                scope.local_channels.insert(guid);
            }
            _ => scope.entire_node = true,
        }
        Ok(())
    }

    fn scope(&self, operation: Operation, server: &str) -> Option<&Scope> {
        self.grants.get(server)?.get(&operation)
    }

    pub fn has_operation(&self, operation: Operation, server: &str) -> bool {
        self.scope(operation, server).is_some()
    }

    pub fn allows_any_node(&self, operation: Operation) -> bool {
        self.grants
            .values()
            .any(|grants| grants.contains_key(&operation))
    }

    pub fn scoped_for_token(&self, token: Option<&McpTokenPolicy>) -> Self {
        let Some(tok) = token else {
            return self.clone();
        };
        let mut scoped_grants = HashMap::new();
        for (server, ops) in &self.grants {
            if !tok.all_servers && !tok.allowed_servers.contains(server) {
                continue;
            }
            let filtered_ops: HashMap<Operation, Scope> = ops
                .iter()
                .filter(|(op, _)| {
                    (!tok.read_only || !op.is_write())
                        && (tok.all_operations || tok.allowed_operations.contains(op))
                })
                .map(|(op, scope)| (*op, scope.clone()))
                .collect();
            if !filtered_ops.is_empty() {
                scoped_grants.insert(server.clone(), filtered_ops);
            }
        }
        Self {
            revision: self.revision,
            grants: scoped_grants,
        }
    }

    pub fn server_ids(&self) -> Vec<String> {
        let mut ids: Vec<String> = self.grants.keys().cloned().collect();
        ids.sort();
        ids
    }

    pub fn require_node(&self, operation: Operation, server: &str) -> Result<(), &'static str> {
        self.scope(operation, server)
            .filter(|scope| scope.entire_node)
            .map(|_| ())
            .ok_or(DENIED)
    }

    pub fn require_channel_list(
        &self,
        operation: Operation,
        server: &str,
    ) -> Result<(), &'static str> {
        self.has_operation(operation, server)
            .then_some(())
            .ok_or(DENIED)
    }

    pub fn require_channel_lookup(
        &self,
        server: &str,
        guid: &str,
        source: Option<&str>,
    ) -> Result<(), &'static str> {
        self.scope(Operation::ChannelInfo, server)
            .filter(|scope| {
                scope.allows_channel(guid, source)
                    || (source.is_none()
                        && scope
                            .remote_channels
                            .values()
                            .any(|guids| guids.contains(guid)))
            })
            .map(|_| ())
            .ok_or(DENIED)
    }

    pub fn filter_channels(&self, operation: Operation, server: &str, channels: &mut Vec<Value>) {
        let Some(scope) = self.scope(operation, server) else {
            channels.clear();
            return;
        };
        if scope.entire_node {
            return;
        }
        channels.retain(|entry| {
            let Some(guid) = entry.get("guid").and_then(Value::as_str) else {
                return false;
            };
            let source = entry.get("server_guid").and_then(Value::as_str);
            scope.allows_channel(guid, source)
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn scoped_channel_grant_keeps_exact_remote_identity() {
        let mut policy = Policy::new(1);
        for operation in [Operation::ListChannels, Operation::ChannelInfo] {
            policy
                .grant(
                    "vms".into(),
                    operation,
                    Some("other".into()),
                    Some("cam".into()),
                )
                .unwrap();
        }
        assert!(policy
            .require_channel_lookup("vms", "cam", Some("elsewhere"))
            .is_err());
        assert!(policy.require_channel_lookup("vms", "cam", None).is_ok());
        assert!(policy.require_node(Operation::Screenshot, "vms").is_err());
        let mut rows = vec![
            json!({"guid":"cam"}),
            json!({"guid":"cam","server_guid":"other"}),
        ];
        policy.filter_channels(Operation::ListChannels, "vms", &mut rows);
        assert_eq!(rows, vec![json!({"guid":"cam","server_guid":"other"})]);
    }

    #[test]
    fn token_generation_and_scoping_intersect_servers_ops_and_readonly() {
        let (tok, hint, digest) = generate_mcp_token().unwrap();
        assert!(tok.starts_with(MCP_TOKEN_PREFIX));
        assert!(hint.starts_with(MCP_TOKEN_PREFIX));
        assert_eq!(hash_mcp_token(&tok), Some(digest));
        assert_eq!(hash_mcp_token("tmcp_invalid"), None);

        let mut base = Policy::new(7);
        base.grant("s1".into(), Operation::ListServers, None, None)
            .unwrap();
        base.grant("s1".into(), Operation::CreateUser, None, None)
            .unwrap();
        base.grant("s2".into(), Operation::Health, None, None)
            .unwrap();

        let token_ro = McpTokenPolicy {
            id: "t1".into(),
            name: "Viewer".into(),
            token_prefix: hint,
            token_digest: digest,
            read_only: true,
            all_servers: false,
            allowed_servers: HashSet::from(["s1".into()]),
            all_operations: true,
            allowed_operations: HashSet::new(),
        };
        let scoped = base.scoped_for_token(Some(&token_ro));
        assert!(scoped.has_operation(Operation::ListServers, "s1"));
        assert!(!scoped.has_operation(Operation::CreateUser, "s1"));
        assert!(!scoped.has_operation(Operation::Health, "s2"));

        let mut map = HashSet::new();
        for op_meta in Operation::all_metadata() {
            let op = Operation::from_grant(op_meta.operation).unwrap();
            assert_eq!(op.is_write(), op_meta.is_write);
            map.insert(op);
        }
        assert_eq!(map.len(), Operation::all_metadata().len());
    }
}
