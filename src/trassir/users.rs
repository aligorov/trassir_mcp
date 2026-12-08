//! TRASSIR v1 settings directories and the documented public identity fields.
//! <https://www.dssl.ru/files/trassir/manual/ru/sdk-settings-users.html> (tables 221–222).
//! Directory responses list field names; a leaf response has directory, name, type, value.
//! <https://www.dssl.ru/files/trassir/manual/ru/sdk-examples-settings.html>

use super::{scripts_objects, wire, Identity, Node, Read};
use anyhow::{anyhow, bail, ensure, Result};
use hyper::http::Method;
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashSet};

const MAX_PAGE: usize = 20;
const MAX_CHILDREN: usize = 32_768;
const MAX_CAMERAS_ACL: usize = 256;
const MAX_BASE_RIGHTS: u64 = 1_048_575;
pub(crate) const DEFAULT_CAMERA_USER_BASE_RIGHTS: u64 = 256;

fn default_true() -> bool {
    true
}

#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CameraRight {
    /// GUID локального канала из list_channels.
    pub channel_guid: String,
    /// Разрешить просмотр живого видео (бит 0, +1).
    #[serde(default = "default_true")]
    pub view: bool,
    /// Разрешить просмотр архива (бит 1, +2).
    #[serde(default)]
    pub archive: bool,
    /// Разрешить управление каналом (бит 2, +4).
    #[serde(default)]
    pub control: bool,
    /// Разрешить настройку канала (бит 3, +8).
    #[serde(default)]
    pub setup: bool,
    /// Разрешить PTZ (бит 9, +512).
    #[serde(default)]
    pub ptz: bool,
    /// Разрешить прослушивание звука (бит 10, +1024).
    #[serde(default)]
    pub audio: bool,
}

impl CameraRight {
    fn acl_mask(&self, base_rights: u64) -> u64 {
        let flags = [
            (self.view, 1u64, 1u64 << 32),
            (self.archive, 2, 1u64 << 33),
            (self.control, 4, 1u64 << 34),
            (self.setup, 8, 1u64 << 35),
            (self.ptz, 512, 1u64 << 41),
            (self.audio, 1024, 1u64 << 42),
        ];
        let mut mask = 0u64;
        for (allowed, allow_bit, deny_bit) in flags {
            if allowed {
                mask |= allow_bit;
            } else if (base_rights & allow_bit) != 0 {
                mask |= deny_bit;
            }
        }
        mask
    }
}

pub struct CreateUserParams {
    pub username: String,
    pub password: String,
    pub base_rights: u64,
    pub enable_web: bool,
    pub enable_remote: bool,
    pub enable_local: bool,
    pub cameras: Vec<CameraRight>,
}

pub struct CreateGroupParams {
    pub name: String,
    pub base_rights: u64,
    pub cameras: Vec<CameraRight>,
}

pub struct UpdateUserParams {
    pub user_id: String,
    pub name: Option<String>,
    pub password: Option<String>,
    pub base_rights: Option<u64>,
    pub enable_web: Option<bool>,
    pub enable_remote: Option<bool>,
    pub enable_local: Option<bool>,
    pub can_change_password: Option<bool>,
    pub ptz_priority: Option<u64>,
    pub notes: Option<String>,
}

pub struct ClonePermissionsParams {
    pub source_user_id: String,
    pub target_user_id: String,
    pub same_server: bool,
    pub channel_map: std::collections::HashMap<String, String>,
    pub skip_unmapped: bool,
    pub merge: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AccountKind {
    User,
    Group,
}

impl AccountKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::User => "User",
            Self::Group => "Group",
        }
    }

    fn id_key(self) -> &'static str {
        match self {
            Self::User => "user_id",
            Self::Group => "group_id",
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct UserId<'a>(&'a str);

impl<'a> UserId<'a> {
    fn parse(id: &'a str) -> Result<Self> {
        ensure!(
            !id.is_empty()
                && id.len() <= 128
                && !id.eq_ignore_ascii_case("user_add")
                && id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')),
            "invalid TRASSIR account identifier"
        );
        Ok(Self(id))
    }
}

#[derive(Clone, Copy)]
pub(super) enum Field {
    Name,
    Group,
}

impl Field {
    fn name(self) -> &'static str {
        match self {
            Self::Name => "name",
            Self::Group => "group",
        }
    }
}

#[derive(Clone, Copy)]
pub(super) enum Route<'a> {
    Root,
    AddNewUserId,
    Account(UserId<'a>),
    Leaf(UserId<'a>, Field),
    AccountField(UserId<'a>, &'a str),
}

impl Route<'_> {
    pub(super) fn path(self) -> String {
        match self {
            Self::Root => "settings/users/".to_owned(),
            Self::AddNewUserId => "settings/users/user_add/new_user_id".to_owned(),
            Self::Account(id) => format!("settings/users/{}/", id.0),
            Self::Leaf(id, field) => format!("settings/users/{}/{}", id.0, field.name()),
            Self::AccountField(id, field) => format!("settings/users/{}/{field}", id.0),
        }
    }
}

fn root_ids(body: &Value) -> Result<Vec<&str>> {
    ensure!(
        body.get("name").and_then(Value::as_str) == Some("users")
            && body.get("type").and_then(Value::as_str) == Some("UsersFolder"),
        "unexpected TRASSIR users directory"
    );
    let dirs = body
        .get("subdirs")
        .and_then(Value::as_array)
        .ok_or_else(|| anyhow!("missing TRASSIR user directory entries"))?;
    ensure!(
        dirs.len() <= MAX_CHILDREN,
        "TRASSIR users directory exceeds size limit"
    );
    let mut ids = BTreeSet::new();
    for dir in dirs {
        let child = dir
            .as_str()
            .ok_or_else(|| anyhow!("invalid TRASSIR user directory entry"))?;
        if child.eq_ignore_ascii_case("user_add") {
            continue;
        }
        ensure!(
            ids.insert(UserId::parse(child)?.0),
            "duplicate TRASSIR user directory entry"
        );
    }
    Ok(ids.into_iter().collect())
}

struct Profile<'a> {
    kind: &'static str,
    fields: &'a [Value],
}

fn profile<'a>(id: UserId<'_>, body: &'a Value) -> Result<Option<Profile<'a>>> {
    ensure!(
        body.get("name").and_then(Value::as_str) == Some(id.0),
        "unexpected TRASSIR user directory identity"
    );
    let kind = match body.get("type").and_then(Value::as_str) {
        Some("User") => "User",
        Some("Group") => "Group",
        Some(_) => return Ok(None),
        None => return Err(anyhow!("missing TRASSIR user directory type")),
    };
    let fields = body
        .get("values")
        .and_then(Value::as_array)
        .ok_or_else(|| anyhow!("missing TRASSIR account field list"))?;
    ensure!(
        fields.iter().all(Value::is_string),
        "invalid TRASSIR account field list"
    );
    Ok(Some(Profile { kind, fields }))
}

fn scalar(id: UserId<'_>, field: Field, body: Value) -> Result<Value> {
    ensure!(
        body.get("directory").and_then(Value::as_str) == Some(format!("users/{}/", id.0).as_str())
            && body.get("name").and_then(Value::as_str) == Some(field.name())
            && body.get("type").and_then(Value::as_str) == Some("string"),
        "unexpected TRASSIR account field response"
    );
    let value = body
        .get("value")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("invalid TRASSIR account field value"))?;
    match field {
        Field::Name => ensure!(
            !value.trim().is_empty() && value.len() <= 1024 && !value.chars().any(char::is_control),
            "invalid TRASSIR account name"
        ),
        Field::Group => {
            if !value.is_empty() {
                UserId::parse(value)?;
            }
        }
    }
    Ok(json!(value))
}

fn page<'a>(
    ids: &'a [&'a str],
    after: Option<&str>,
    limit: usize,
) -> (&'a [&'a str], Option<&'a str>) {
    let begin = after.map_or(0, |after| ids.partition_point(|&id| id <= after));
    let remaining = &ids[begin..];
    let selected = &remaining[..limit.min(remaining.len())];
    let next = if remaining.len() > selected.len() {
        selected.last().copied()
    } else {
        None
    };
    (selected, next)
}

pub(super) async fn list(node: &Node, after: Option<&str>, limit: usize) -> Result<Value> {
    ensure!(
        (1..=MAX_PAGE).contains(&limit),
        "TRASSIR user page size must be between 1 and 20"
    );
    if let Some(after) = after {
        UserId::parse(after)?;
    }
    let root = node.fetch(Read::Users(Route::Root)).await?.json()?;
    let ids = root_ids(&root)?;
    let (selected, next) = page(&ids, after, limit);
    let mut users = Vec::with_capacity(selected.len());
    for raw in selected {
        let id = UserId(raw);
        let body = node.fetch(Read::Users(Route::Account(id))).await?.json()?;
        if profile(id, &body)?.is_some_and(|profile| profile.kind == "User") {
            users.push(json!({"user_id":raw,"kind":"User"}));
        }
    }
    Ok(json!({"users":users,"next_after":next}))
}

pub(super) async fn details(node: &Node, raw: &str) -> Result<Value> {
    let id = UserId::parse(raw)?;
    let body = node.fetch(Read::Users(Route::Account(id))).await?.json()?;
    let profile =
        profile(id, &body)?.ok_or_else(|| anyhow!("unsupported TRASSIR account directory"))?;
    let advertises = |name: &str| {
        profile
            .fields
            .iter()
            .any(|field| field.as_str() == Some(name))
    };
    ensure!(
        advertises("name"),
        "TRASSIR account does not advertise a name"
    );
    let name = node
        .fetch(Read::Users(Route::Leaf(id, Field::Name)))
        .await?
        .json()?;
    let mut result = json!({"user_id":raw,"kind":profile.kind,"name":scalar(id,Field::Name,name)?});
    if profile.kind == "User" && advertises("group") {
        let group = node
            .fetch(Read::Users(Route::Leaf(id, Field::Group)))
            .await?
            .json()?;
        result["group"] = scalar(id, Field::Group, group)?;
    }
    Ok(result)
}

fn validate_safe_text(value: &str, max_len: usize, field_name: &str) -> Result<()> {
    ensure!(
        !value.is_empty()
            && value.len() <= max_len
            && !value
                .chars()
                .any(|c| c.is_control() || matches!(c, '/' | '\\' | '?' | '#' | '&' | '=')),
        "invalid TRASSIR {field_name}"
    );
    Ok(())
}

fn validate_channel_id(guid: &str) -> Result<()> {
    ensure!(
        !guid.is_empty()
            && guid.len() <= 128
            && guid
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')),
        "invalid TRASSIR channel identifier"
    );
    Ok(())
}

fn build_acl_string(server_guid: &str, base_rights: u64, cameras: &[CameraRight]) -> String {
    cameras
        .iter()
        .map(|cam| {
            format!(
                "/{server_guid}/channels/{},{}",
                cam.channel_guid,
                cam.acl_mask(base_rights)
            )
        })
        .collect::<Vec<_>>()
        .join(",")
}

fn parse_acl_pairs(acl: &str) -> Result<Vec<(String, u64)>> {
    let trimmed = acl.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let tokens: Vec<&str> = trimmed.split(',').collect();
    ensure!(
        tokens.len().is_multiple_of(2),
        "unexpected TRASSIR ACL format"
    );
    let mut pairs = Vec::with_capacity(tokens.len() / 2);
    for [path, mask_str] in tokens.as_chunks::<2>().0 {
        ensure!(
            !path.is_empty()
                && !mask_str.is_empty()
                && mask_str.bytes().all(|b| b.is_ascii_digit()),
            "unexpected TRASSIR ACL entry"
        );
        let mask = mask_str
            .parse::<u64>()
            .map_err(|_| anyhow!("invalid TRASSIR ACL mask integer"))?;
        pairs.push(((*path).to_owned(), mask));
    }
    Ok(pairs)
}

fn format_acl_pairs(pairs: &[(String, u64)]) -> String {
    pairs
        .iter()
        .map(|(path, mask)| format!("{path},{mask}"))
        .collect::<Vec<_>>()
        .join(",")
}

fn upsert_acl_entries(existing_acl: &str, updates: Vec<(String, u64)>) -> Result<String> {
    let mut merged = parse_acl_pairs(existing_acl)?;
    for (path, mask) in updates {
        if let Some(slot) = merged.iter_mut().find(|(p, _)| p == &path) {
            slot.1 = mask;
        } else {
            ensure!(
                merged.len() < MAX_CAMERAS_ACL,
                "merged camera ACL exceeds {MAX_CAMERAS_ACL} entries"
            );
            merged.push((path, mask));
        }
    }
    Ok(format_acl_pairs(&merged))
}

async fn validate_local_cameras(node: &Node, cameras: &[CameraRight]) -> Result<()> {
    ensure!(
        cameras.len() <= MAX_CAMERAS_ACL,
        "too many camera ACL entries"
    );
    let mut seen = HashSet::with_capacity(cameras.len());
    for cam in cameras {
        validate_channel_id(&cam.channel_guid)?;
        ensure!(
            seen.insert(cam.channel_guid.as_str()),
            "duplicate channel_guid in camera permissions"
        );
    }
    if cameras.is_empty() {
        return Ok(());
    }
    let channels = wire::channels(node.fetch(Read::Channels).await?.json()?)?;
    let local_guids: HashSet<&str> = channels
        .iter()
        .filter(|ch| ch.get("server_guid").is_none())
        .filter_map(|ch| ch.get("guid").and_then(Value::as_str))
        .collect();
    for cam in cameras {
        ensure!(
            local_guids.contains(cam.channel_guid.as_str()),
            "unknown local channel_guid in camera permissions"
        );
    }
    Ok(())
}

async fn server_guid(node: &Node) -> Result<String> {
    let root = node.fetch(Read::SettingsRoot).await?.json()?;
    ensure!(
        root.get("type").and_then(Value::as_str) == Some("LocalServer"),
        "unexpected TRASSIR root settings type"
    );
    let guid = root
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("missing TRASSIR local server GUID"))?;
    UserId::parse(guid)?;
    Ok(guid.to_owned())
}

fn scalar_string_value(id: UserId<'_>, field: &str, body: &Value) -> Result<String> {
    ensure!(
        body.get("directory").and_then(Value::as_str) == Some(format!("users/{}/", id.0).as_str())
            && body.get("name").and_then(Value::as_str) == Some(field)
            && body.get("type").and_then(Value::as_str) == Some("string"),
        "unexpected TRASSIR account field response"
    );
    body.get("value")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| anyhow!("invalid TRASSIR account field value"))
}

fn scalar_int_value(id: UserId<'_>, field: &str, body: &Value) -> Result<u64> {
    ensure!(
        body.get("directory").and_then(Value::as_str) == Some(format!("users/{}/", id.0).as_str())
            && body.get("name").and_then(Value::as_str) == Some(field)
            && body.get("type").and_then(Value::as_str) == Some("integer"),
        "unexpected TRASSIR account integer response"
    );
    let val = body
        .get("value")
        .ok_or_else(|| anyhow!("missing TRASSIR account integer value"))?;
    if let Some(n) = val.as_u64() {
        return Ok(n);
    }
    if let Some(s) = val.as_str() {
        return s
            .parse::<u64>()
            .map_err(|_| anyhow!("invalid TRASSIR account integer value"));
    }
    bail!("invalid TRASSIR account integer value")
}

async fn apply_acl(
    node: &Node,
    user_id: UserId<'_>,
    server_guid: &str,
    base_rights: u64,
    cameras: &[CameraRight],
) -> Result<(String, Vec<Value>)> {
    let acl = build_acl_string(server_guid, base_rights, cameras);
    let form = super::encode_form_kv("acl", &acl);
    node.user_post_segments(&["settings", "users", user_id.0, ""], &form)
        .await?;
    let confirmed_body = node
        .fetch(Read::Users(Route::AccountField(user_id, "acl")))
        .await?
        .json()?;
    let confirmed_acl = scalar_string_value(user_id, "acl", &confirmed_body)?;
    let summary: Vec<Value> = cameras
        .iter()
        .map(|c| {
            json!({
                "channel_guid": c.channel_guid,
                "mask": c.acl_mask(base_rights),
                "view": c.view,
                "archive": c.archive,
                "control": c.control,
                "setup": c.setup,
                "ptz": c.ptz,
                "audio": c.audio,
            })
        })
        .collect();
    Ok((confirmed_acl, summary))
}

async fn ensure_unique_name(
    node: &Node,
    before_ids: &[String],
    kind: AccountKind,
    target_name: &str,
) -> Result<()> {
    for existing in before_ids {
        let id = UserId(existing);
        let acct = node.fetch(Read::Users(Route::Account(id))).await?.json()?;
        if profile(id, &acct)?.is_some_and(|p| p.kind == kind.as_str()) {
            let name_json = node
                .fetch(Read::Users(Route::Leaf(id, Field::Name)))
                .await?
                .json()?;
            if scalar(id, Field::Name, name_json)?.as_str() == Some(target_name) {
                bail!("TRASSIR {} with this name already exists", kind.as_str());
            }
        }
    }
    Ok(())
}

async fn read_candidate_id(node: &Node) -> Result<Option<String>> {
    let next_id_body = node.fetch(Read::Users(Route::AddNewUserId)).await?.json()?;
    Ok(next_id_body
        .get("value")
        .and_then(Value::as_str)
        .filter(|s| UserId::parse(s).is_ok())
        .map(str::to_owned))
}

async fn resolve_created_id(
    node: &Node,
    before_ids: &[String],
    candidate_id: Option<String>,
    expected_name: &str,
) -> Result<String> {
    let after_root = node.fetch(Read::Users(Route::Root)).await?.json()?;
    let after_ids: Vec<String> = root_ids(&after_root)?
        .into_iter()
        .map(str::to_owned)
        .collect();
    let before_set: HashSet<&str> = before_ids.iter().map(String::as_str).collect();
    let new_ids: Vec<&String> = after_ids
        .iter()
        .filter(|id| !before_set.contains(id.as_str()))
        .collect();

    let created_id = match candidate_id {
        Some(ref candidate) if new_ids.contains(&candidate) => candidate.clone(),
        _ if new_ids.len() == 1 => new_ids[0].clone(),
        _ => bail!("could not determine newly created TRASSIR account ID"),
    };

    let id = UserId::parse(&created_id)?;
    let created_name_json = node
        .fetch(Read::Users(Route::Leaf(id, Field::Name)))
        .await?
        .json()?;
    let created_name = scalar_string_value(id, "name", &created_name_json)?;
    ensure!(
        created_name == expected_name,
        "created TRASSIR account name did not match request"
    );
    Ok(created_id)
}

pub(super) async fn create(node: &Node, params: CreateUserParams) -> Result<Value> {
    let username = params.username.trim();
    validate_safe_text(username, 64, "username")?;
    validate_safe_text(&params.password, 128, "password")?;
    ensure!(
        params.base_rights <= MAX_BASE_RIGHTS,
        "base_rights exceeds supported bitmask"
    );
    validate_local_cameras(node, &params.cameras).await?;
    let srv_guid = if params.cameras.is_empty() {
        None
    } else {
        Some(server_guid(node).await?)
    };

    let root = node.fetch(Read::Users(Route::Root)).await?.json()?;
    let before_ids: Vec<String> = root_ids(&root)?.into_iter().map(str::to_owned).collect();
    ensure_unique_name(node, &before_ids, AccountKind::User, username).await?;
    let candidate_id = read_candidate_id(node).await?;

    let name_arg = format!("new_user_name={username}");
    let pass_arg = format!("new_user_password={}", params.password);
    node.user_write_segments(&["settings", "users", "user_add", &name_arg])
        .await?;
    node.user_write_segments(&["settings", "users", "user_add", &pass_arg])
        .await?;
    node.user_write_segments(&["settings", "users", "user_add", "create_now=1"])
        .await?;

    let created_id = resolve_created_id(node, &before_ids, candidate_id, username).await?;
    let uid = UserId::parse(&created_id)?;

    let base_arg = format!("base_rights={}", params.base_rights);
    let remote_arg = format!("enable_remote={}", i32::from(params.enable_remote));
    let web_arg = format!("enable_web={}", i32::from(params.enable_web));
    let local_arg = format!("enable_local={}", i32::from(params.enable_local));
    node.user_write_segments(&["settings", "users", uid.0, &base_arg])
        .await?;
    node.user_write_segments(&["settings", "users", uid.0, &remote_arg])
        .await?;
    node.user_write_segments(&["settings", "users", uid.0, &web_arg])
        .await?;
    node.user_write_segments(&["settings", "users", uid.0, &local_arg])
        .await?;

    let (acl, cameras_summary) = if let Some(srv) = srv_guid {
        apply_acl(node, uid, &srv, params.base_rights, &params.cameras).await?
    } else {
        (String::new(), Vec::new())
    };

    Ok(json!({
        "user_id": created_id,
        "name": username,
        "base_rights": params.base_rights,
        "enable_web": params.enable_web,
        "enable_remote": params.enable_remote,
        "enable_local": params.enable_local,
        "acl": acl,
        "cameras": cameras_summary,
    }))
}

pub(super) async fn create_group(node: &Node, params: CreateGroupParams) -> Result<Value> {
    let name = params.name.trim();
    validate_safe_text(name, 64, "group name")?;
    ensure!(
        params.base_rights <= MAX_BASE_RIGHTS,
        "base_rights exceeds supported bitmask"
    );
    validate_local_cameras(node, &params.cameras).await?;
    let srv_guid = if params.cameras.is_empty() {
        None
    } else {
        Some(server_guid(node).await?)
    };

    let root = node.fetch(Read::Users(Route::Root)).await?.json()?;
    let before_ids: Vec<String> = root_ids(&root)?.into_iter().map(str::to_owned).collect();
    ensure_unique_name(node, &before_ids, AccountKind::Group, name).await?;
    let candidate_id = read_candidate_id(node).await?;

    let name_arg = format!("new_group_name={name}");
    node.user_write_segments(&["settings", "users", "user_add", &name_arg])
        .await?;
    node.user_write_segments(&["settings", "users", "user_add", "create_group_now=1"])
        .await?;

    let created_id = resolve_created_id(node, &before_ids, candidate_id, name).await?;
    let gid = UserId::parse(&created_id)?;

    let base_arg = format!("base_rights={}", params.base_rights);
    node.user_write_segments(&["settings", "users", gid.0, &base_arg])
        .await?;

    let (acl, cameras_summary) = if let Some(srv) = srv_guid {
        apply_acl(node, gid, &srv, params.base_rights, &params.cameras).await?
    } else {
        (String::new(), Vec::new())
    };

    Ok(json!({
        "group_id": created_id,
        "name": name,
        "base_rights": params.base_rights,
        "acl": acl,
        "cameras": cameras_summary,
    }))
}

pub(super) async fn list_groups(node: &Node, after: Option<&str>, limit: usize) -> Result<Value> {
    ensure!(
        (1..=MAX_PAGE).contains(&limit),
        "TRASSIR group page size must be between 1 and 20"
    );
    if let Some(after) = after {
        UserId::parse(after)?;
    }
    let root = node.fetch(Read::Users(Route::Root)).await?.json()?;
    let ids = root_ids(&root)?;
    let (selected, next) = page(&ids, after, limit);
    let mut groups = Vec::with_capacity(selected.len());
    for raw in selected {
        let id = UserId(raw);
        let body = node.fetch(Read::Users(Route::Account(id))).await?.json()?;
        if profile(id, &body)?.is_some_and(|profile| profile.kind == "Group") {
            let name_json = node
                .fetch(Read::Users(Route::Leaf(id, Field::Name)))
                .await?
                .json()?;
            let name = scalar(id, Field::Name, name_json)?;
            groups.push(json!({"group_id": raw, "kind": "Group", "name": name}));
        }
    }
    Ok(json!({"groups": groups, "next_after": next}))
}

pub(super) async fn assign_cameras(
    node: &Node,
    raw_user_id: &str,
    base_rights: Option<u64>,
    cameras: &[CameraRight],
    merge: bool,
) -> Result<Value> {
    assign_cameras_for(
        node,
        AccountKind::User,
        raw_user_id,
        base_rights,
        cameras,
        merge,
    )
    .await
}

pub(super) async fn assign_group_cameras(
    node: &Node,
    raw_group_id: &str,
    base_rights: Option<u64>,
    cameras: &[CameraRight],
    merge: bool,
) -> Result<Value> {
    assign_cameras_for(
        node,
        AccountKind::Group,
        raw_group_id,
        base_rights,
        cameras,
        merge,
    )
    .await
}

async fn assign_cameras_for(
    node: &Node,
    kind: AccountKind,
    raw_id: &str,
    base_rights: Option<u64>,
    cameras: &[CameraRight],
    merge: bool,
) -> Result<Value> {
    let id = UserId::parse(raw_id)?;
    ensure!(
        !matches!(id.0, "Admin" | "Script"),
        "cannot modify built-in system account permissions"
    );
    let acct = node.fetch(Read::Users(Route::Account(id))).await?.json()?;
    let prof =
        profile(id, &acct)?.ok_or_else(|| anyhow!("unsupported TRASSIR account directory"))?;
    ensure!(
        prof.kind == kind.as_str(),
        "target directory is not a {}",
        kind.as_str()
    );

    validate_local_cameras(node, cameras).await?;
    let srv_guid = server_guid(node).await?;

    let existing_acl = if merge {
        let cur_json = node
            .fetch(Read::Users(Route::AccountField(id, "acl")))
            .await?
            .json()?;
        Some(scalar_string_value(id, "acl", &cur_json)?)
    } else {
        None
    };

    let effective_base_rights = match base_rights {
        Some(br) => {
            ensure!(
                br <= MAX_BASE_RIGHTS,
                "base_rights exceeds supported bitmask"
            );
            let arg = format!("base_rights={br}");
            node.user_write_segments(&["settings", "users", id.0, &arg])
                .await?;
            br
        }
        None => {
            let br_json = node
                .fetch(Read::Users(Route::AccountField(id, "base_rights")))
                .await?
                .json()?;
            scalar_int_value(id, "base_rights", &br_json)?
        }
    };

    let (confirmed_acl, cameras_summary) = if let Some(ref existing) = existing_acl {
        let updates: Vec<(String, u64)> = cameras
            .iter()
            .map(|c| {
                (
                    format!("/{srv_guid}/channels/{}", c.channel_guid),
                    c.acl_mask(effective_base_rights),
                )
            })
            .collect();
        let next_acl = upsert_acl_entries(existing, updates)?;
        let form = super::encode_form_kv("acl", &next_acl);
        node.user_post_segments(&["settings", "users", id.0, ""], &form)
            .await?;
        let confirmed_body = node
            .fetch(Read::Users(Route::AccountField(id, "acl")))
            .await?
            .json()?;
        let confirmed = scalar_string_value(id, "acl", &confirmed_body)?;
        let summary: Vec<Value> = cameras
            .iter()
            .map(|c| {
                json!({
                    "channel_guid": c.channel_guid,
                    "mask": c.acl_mask(effective_base_rights),
                    "view": c.view,
                    "archive": c.archive,
                    "control": c.control,
                    "setup": c.setup,
                    "ptz": c.ptz,
                    "audio": c.audio,
                })
            })
            .collect();
        (confirmed, summary)
    } else {
        apply_acl(node, id, &srv_guid, effective_base_rights, cameras).await?
    };

    Ok(json!({
        kind.id_key(): id.0,
        "base_rights": effective_base_rights,
        "acl": confirmed_acl,
        "cameras": cameras_summary,
        "merged": merge,
    }))
}

pub(super) async fn set_user_group(
    node: &Node,
    raw_user_id: &str,
    raw_group_id: Option<&str>,
) -> Result<Value> {
    let uid = UserId::parse(raw_user_id)?;
    ensure!(
        !matches!(uid.0, "Admin" | "Script"),
        "cannot modify built-in system account group"
    );
    let acct = node.fetch(Read::Users(Route::Account(uid))).await?.json()?;
    let prof =
        profile(uid, &acct)?.ok_or_else(|| anyhow!("unsupported TRASSIR account directory"))?;
    ensure!(prof.kind == "User", "target directory is not a User");

    let target_group = match raw_group_id.map(str::trim).filter(|s| !s.is_empty()) {
        Some(gid_raw) => {
            let gid = UserId::parse(gid_raw)?;
            let gacct = node.fetch(Read::Users(Route::Account(gid))).await?.json()?;
            let gprof = profile(gid, &gacct)?
                .ok_or_else(|| anyhow!("unsupported TRASSIR group directory"))?;
            ensure!(gprof.kind == "Group", "target group_id is not a Group");
            gid.0.to_owned()
        }
        None => String::new(),
    };

    let arg = format!("group={target_group}");
    node.user_write_segments(&["settings", "users", uid.0, &arg])
        .await?;
    let confirmed_json = node
        .fetch(Read::Users(Route::Leaf(uid, Field::Group)))
        .await?
        .json()?;
    let confirmed = scalar(uid, Field::Group, confirmed_json)?;
    ensure!(
        confirmed.as_str() == Some(target_group.as_str()),
        "TRASSIR user group did not update as requested"
    );

    Ok(json!({
        "user_id": uid.0,
        "group_id": confirmed,
    }))
}

pub(super) async fn update(node: &Node, params: UpdateUserParams) -> Result<Value> {
    let uid = UserId::parse(&params.user_id)?;
    ensure!(
        !matches!(uid.0, "Admin" | "Script"),
        "cannot modify built-in system account via user_update"
    );
    let acct = node.fetch(Read::Users(Route::Account(uid))).await?.json()?;
    let prof =
        profile(uid, &acct)?.ok_or_else(|| anyhow!("unsupported TRASSIR account directory"))?;
    ensure!(prof.kind == "User", "target directory is not a User");

    let mut updated_fields = Vec::new();
    if let Some(ref raw_name) = params.name {
        let name = raw_name.trim();
        validate_safe_text(name, 64, "username")?;
        let root = node.fetch(Read::Users(Route::Root)).await?.json()?;
        let ids: Vec<String> = root_ids(&root)?
            .into_iter()
            .filter(|id| *id != uid.0)
            .map(str::to_owned)
            .collect();
        ensure_unique_name(node, &ids, AccountKind::User, name).await?;
        let arg = format!("name={name}");
        node.user_write_segments(&["settings", "users", uid.0, &arg])
            .await?;
        updated_fields.push("name");
    }
    if let Some(ref password) = params.password {
        validate_safe_text(password, 128, "password")?;
        let arg = format!("password={password}");
        node.user_write_segments(&["settings", "users", uid.0, &arg])
            .await?;
        updated_fields.push("password");
    }
    if let Some(br) = params.base_rights {
        ensure!(
            br <= MAX_BASE_RIGHTS,
            "base_rights exceeds supported bitmask"
        );
        let arg = format!("base_rights={br}");
        node.user_write_segments(&["settings", "users", uid.0, &arg])
            .await?;
        updated_fields.push("base_rights");
    }
    for (flag, key) in [
        (params.enable_web, "enable_web"),
        (params.enable_remote, "enable_remote"),
        (params.enable_local, "enable_local"),
        (params.can_change_password, "can_change_password"),
    ] {
        if let Some(v) = flag {
            let arg = format!("{key}={}", i32::from(v));
            node.user_write_segments(&["settings", "users", uid.0, &arg])
                .await?;
            updated_fields.push(key);
        }
    }
    if let Some(prio) = params.ptz_priority {
        ensure!(prio <= 100, "ptz_priority must be between 0 and 100");
        let arg = format!("ptz_priority={prio}");
        node.user_write_segments(&["settings", "users", uid.0, &arg])
            .await?;
        updated_fields.push("ptz_priority");
    }
    if let Some(ref notes) = params.notes {
        ensure!(
            notes.len() <= 512
                && !notes
                    .chars()
                    .any(|c| c.is_control() || matches!(c, '/' | '\\' | '?' | '#' | '&')),
            "invalid TRASSIR notes"
        );
        let arg = format!("notes={notes}");
        node.user_write_segments(&["settings", "users", uid.0, &arg])
            .await?;
        updated_fields.push("notes");
    }
    ensure!(
        !updated_fields.is_empty(),
        "specify at least one field to update"
    );

    Ok(json!({
        "user_id": uid.0,
        "updated_fields": updated_fields,
    }))
}

pub(super) async fn clone_permissions(
    source_node: &Node,
    target_node: &Node,
    params: ClonePermissionsParams,
) -> Result<Value> {
    let src_uid = UserId::parse(&params.source_user_id)?;
    let dst_uid = UserId::parse(&params.target_user_id)?;
    ensure!(
        !matches!(dst_uid.0, "Admin" | "Script"),
        "cannot overwrite built-in system account permissions"
    );

    let src_acct = source_node
        .fetch(Read::Users(Route::Account(src_uid)))
        .await?
        .json()?;
    let src_prof = profile(src_uid, &src_acct)?
        .ok_or_else(|| anyhow!("unsupported source TRASSIR account"))?;
    ensure!(src_prof.kind == "User", "source account is not a User");

    let dst_acct = target_node
        .fetch(Read::Users(Route::Account(dst_uid)))
        .await?
        .json()?;
    let dst_prof = profile(dst_uid, &dst_acct)?
        .ok_or_else(|| anyhow!("unsupported target TRASSIR account"))?;
    ensure!(dst_prof.kind == "User", "target account is not a User");

    let src_br_json = source_node
        .fetch(Read::Users(Route::AccountField(src_uid, "base_rights")))
        .await?
        .json()?;
    let base_rights = scalar_int_value(src_uid, "base_rights", &src_br_json)?;

    let src_acl_json = source_node
        .fetch(Read::Users(Route::AccountField(src_uid, "acl")))
        .await?
        .json()?;
    let src_acl = scalar_string_value(src_uid, "acl", &src_acl_json)?;

    let existing_dst_acl = if params.merge {
        let dst_acl_json = target_node
            .fetch(Read::Users(Route::AccountField(dst_uid, "acl")))
            .await?
            .json()?;
        Some(scalar_string_value(dst_uid, "acl", &dst_acl_json)?)
    } else {
        None
    };

    let mut copied_group = String::new();
    if params.same_server {
        let src_grp_json = source_node
            .fetch(Read::Users(Route::Leaf(src_uid, Field::Group)))
            .await?
            .json()?;
        copied_group = scalar(src_uid, Field::Group, src_grp_json)?
            .as_str()
            .unwrap_or_default()
            .to_owned();
        if !copied_group.is_empty() {
            let arg = format!("group={copied_group}");
            target_node
                .user_write_segments(&["settings", "users", dst_uid.0, &arg])
                .await?;
        }
    }

    let mut skipped_channels = Vec::new();
    let mapped_pairs: Vec<(String, u64)> = if src_acl.is_empty() {
        Vec::new()
    } else {
        let src_srv = server_guid(source_node).await?;
        let dst_srv = if params.same_server {
            src_srv.clone()
        } else {
            server_guid(target_node).await?
        };
        let dst_channels = wire::channels(target_node.fetch(Read::Channels).await?.json()?)?;
        let dst_local_guids: HashSet<&str> = dst_channels
            .iter()
            .filter(|c| c.get("server_guid").is_none())
            .filter_map(|c| c.get("guid").and_then(Value::as_str))
            .collect();

        let src_pairs = parse_acl_pairs(&src_acl)?;
        let mut pairs = Vec::with_capacity(src_pairs.len());
        let ch_prefix = format!("/{src_srv}/channels/");
        for (path, mask) in src_pairs {
            if let Some(src_ch) = path.strip_prefix(&ch_prefix) {
                let target_ch = params
                    .channel_map
                    .get(src_ch)
                    .map(String::as_str)
                    .unwrap_or(src_ch);
                if dst_local_guids.contains(target_ch) {
                    pairs.push((format!("/{dst_srv}/channels/{target_ch}"), mask));
                } else if params.skip_unmapped {
                    skipped_channels.push(src_ch.to_owned());
                } else {
                    bail!("target server lacks mapped channel for ACL clone");
                }
            } else if params.same_server {
                pairs.push((path, mask));
            } else if params.skip_unmapped {
                skipped_channels.push(path);
            } else {
                bail!("cross-server ACL clone requires channel_map for non-local object paths");
            }
        }
        pairs
    };

    let remapped_acl = if let Some(ref existing) = existing_dst_acl {
        upsert_acl_entries(existing, mapped_pairs)?
    } else {
        format_acl_pairs(&mapped_pairs)
    };

    if !params.merge {
        let br_arg = format!("base_rights={base_rights}");
        target_node
            .user_write_segments(&["settings", "users", dst_uid.0, &br_arg])
            .await?;
    }
    let form = super::encode_form_kv("acl", &remapped_acl);
    target_node
        .user_post_segments(&["settings", "users", dst_uid.0, ""], &form)
        .await?;
    let confirmed_json = target_node
        .fetch(Read::Users(Route::AccountField(dst_uid, "acl")))
        .await?
        .json()?;
    let confirmed_acl = scalar_string_value(dst_uid, "acl", &confirmed_json)?;

    Ok(json!({
        "source_user_id": src_uid.0,
        "target_user_id": dst_uid.0,
        "base_rights": base_rights,
        "group_id": copied_group,
        "acl": confirmed_acl,
        "skipped_channels": skipped_channels,
        "merged": params.merge,
    }))
}

pub(super) async fn migrate_channel_permissions(
    source_node: &Node,
    source_channel_guid: &str,
    target_node: &Node,
    target_channel_guid: &str,
) -> Result<Value> {
    let src_srv = server_guid(source_node).await?;
    let dst_srv = server_guid(target_node).await?;
    let src_path = format!("/{src_srv}/channels/{source_channel_guid}");
    let dst_path = format!("/{dst_srv}/channels/{target_channel_guid}");

    let src_root = source_node.fetch(Read::Users(Route::Root)).await?.json()?;
    let mut source_matches: Vec<(String, String, u64)> = Vec::new();
    for raw_id in root_ids(&src_root)? {
        if matches!(raw_id, "Admin" | "Script") {
            continue;
        }
        let Ok(id) = UserId::parse(raw_id) else {
            continue;
        };
        let Ok(acct) = source_node.fetch(Read::Users(Route::Account(id))).await else {
            continue;
        };
        let Ok(acct_json) = acct.json() else {
            continue;
        };
        let Some(prof) = profile(id, &acct_json)? else {
            continue;
        };
        let Ok(acl_resp) = source_node
            .fetch(Read::Users(Route::AccountField(id, "acl")))
            .await
        else {
            continue;
        };
        let Ok(acl_json) = acl_resp.json() else {
            continue;
        };
        let Ok(acl_str) = scalar_string_value(id, "acl", &acl_json) else {
            continue;
        };
        let Ok(pairs) = parse_acl_pairs(&acl_str) else {
            continue;
        };
        if let Some((_, mask)) = pairs.into_iter().find(|(p, _)| p == &src_path) {
            let Ok(name_resp) = source_node
                .fetch(Read::Users(Route::Leaf(id, Field::Name)))
                .await
            else {
                continue;
            };
            let Ok(name_json) = name_resp.json() else {
                continue;
            };
            if let Some(name) = scalar(id, Field::Name, name_json)?.as_str() {
                source_matches.push((prof.kind.to_owned(), name.to_owned(), mask));
            }
        }
    }

    if source_matches.is_empty() {
        return Ok(json!({
            "copied_permissions": [],
            "unmatched_source_accounts": [],
        }));
    }

    let dst_root = target_node.fetch(Read::Users(Route::Root)).await?.json()?;
    let mut dst_by_name: std::collections::HashMap<(String, String), String> =
        std::collections::HashMap::new();
    for raw_id in root_ids(&dst_root)? {
        if matches!(raw_id, "Admin" | "Script") {
            continue;
        }
        let Ok(id) = UserId::parse(raw_id) else {
            continue;
        };
        let Ok(acct) = target_node.fetch(Read::Users(Route::Account(id))).await else {
            continue;
        };
        let Ok(acct_json) = acct.json() else {
            continue;
        };
        let Some(prof) = profile(id, &acct_json)? else {
            continue;
        };
        if let Ok(name_resp) = target_node
            .fetch(Read::Users(Route::Leaf(id, Field::Name)))
            .await
        {
            if let Ok(name_json) = name_resp.json() {
                if let Some(name) = scalar(id, Field::Name, name_json)?.as_str() {
                    dst_by_name.insert((prof.kind.to_owned(), name.to_owned()), raw_id.to_owned());
                }
            }
        }
    }

    // Apply Groups first so member ACL adjustments are not later overwritten by group writes.
    source_matches.sort_by_key(|(kind, _, _)| if kind == "Group" { 0u8 } else { 1u8 });

    let mut copied = Vec::new();
    let mut unmatched = Vec::new();
    for (kind, name, mask) in source_matches {
        if let Some(target_id) = dst_by_name.get(&(kind.clone(), name.clone())) {
            let tid = UserId::parse(target_id)?;
            let cur_acl_json = target_node
                .fetch(Read::Users(Route::AccountField(tid, "acl")))
                .await?
                .json()?;
            let cur_acl = scalar_string_value(tid, "acl", &cur_acl_json)?;
            let next_acl = upsert_acl_entries(&cur_acl, vec![(dst_path.clone(), mask)])?;
            let form = super::encode_form_kv("acl", &next_acl);
            target_node
                .user_post_segments(&["settings", "users", tid.0, ""], &form)
                .await?;
            copied.push(json!({
                "kind": kind,
                "name": name,
                "target_id": target_id,
                "mask": mask,
            }));
        } else {
            unmatched.push(json!({
                "kind": kind,
                "name": name,
                "mask": mask,
            }));
        }
    }

    Ok(json!({
        "copied_permissions": copied,
        "unmatched_source_accounts": unmatched,
    }))
}

pub(super) async fn delete(node: &Node, raw_user_id: &str) -> Result<Value> {
    delete_for(node, AccountKind::User, raw_user_id).await
}

pub(super) async fn delete_group(node: &Node, raw_group_id: &str) -> Result<Value> {
    delete_for(node, AccountKind::Group, raw_group_id).await
}

async fn delete_for(node: &Node, kind: AccountKind, raw_id: &str) -> Result<Value> {
    let id = UserId::parse(raw_id)?;
    ensure!(
        !matches!(id.0, "Admin" | "Script"),
        "cannot delete built-in system account"
    );
    let acct = node.fetch(Read::Users(Route::Account(id))).await?.json()?;
    let prof =
        profile(id, &acct)?.ok_or_else(|| anyhow!("unsupported TRASSIR account directory"))?;
    ensure!(
        prof.kind == kind.as_str(),
        "target directory is not a {}",
        kind.as_str()
    );

    let arg = format!("delete_user_id={}", id.0);
    node.user_write_segments(&["settings", "users", "user_add", &arg])
        .await?;

    let after_root = node.fetch(Read::Users(Route::Root)).await?.json()?;
    let after_ids = root_ids(&after_root)?;
    ensure!(
        !after_ids.contains(&id.0),
        "TRASSIR {} still exists after delete request",
        kind.as_str()
    );

    Ok(json!({
        kind.id_key(): id.0,
        "deleted": true,
    }))
}

fn format_trassir_us_timestamp(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let us: u64 = trimmed.parse().ok()?;
    let secs = (us / 1_000_000) as i64;
    if secs <= 0 {
        return None;
    }
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y_base = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = y_base + if m <= 2 { 1 } else { 0 };
    Some(format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02}",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    ))
}

async fn read_audit_field(node: &Node, uid: UserId<'_>, key: &str) -> Option<Value> {
    node.fetch(Read::Users(Route::AccountField(uid, key)))
        .await
        .ok()
        .and_then(|resp| resp.json().ok())
        .and_then(|json| json.get("value").cloned())
}

fn is_audit_event_type(ev_type: &str) -> bool {
    let lower = ev_type.to_ascii_lowercase();
    [
        "login", "logout", "auth", "user", "password", "archive", "export", "audit", "script",
        "setting",
    ]
    .iter()
    .any(|kw| lower.contains(kw))
}

pub(super) async fn audit_report(
    node: &Node,
    after: Option<&str>,
    limit: usize,
    include_collector: bool,
) -> Result<Value> {
    ensure!(
        (1..=MAX_PAGE).contains(&limit),
        "TRASSIR audit user page size must be between 1 and {MAX_PAGE}"
    );
    let after = match after {
        Some(raw) => Some(UserId::parse(raw)?),
        None => None,
    };

    let root = node.fetch(Read::Users(Route::Root)).await?.json()?;
    let ids = root_ids(&root)?;
    let (slice, next) = page(&ids, after.map(|id| id.0), limit);

    let allowed_fields = [
        "name",
        "group",
        "base_rights",
        "enable_local",
        "enable_remote",
        "enable_web",
        "can_change_password",
        "ptz_priority",
        "last_login_address",
        "last_login_time",
        "local_login_attempts_count",
        "network_login_attempts_count",
        "sdk_login_attempts_count",
        "local_login_suspended_until",
        "network_login_suspended_until",
        "sdk_login_suspended_until",
        "acl",
    ];

    let mut accounts = Vec::new();
    for raw in slice {
        let id = UserId::parse(raw)?;
        let acct = node.fetch(Read::Users(Route::Account(id))).await?.json()?;
        let Some(prof) = profile(id, &acct)? else {
            continue;
        };
        let available: HashSet<&str> = prof.fields.iter().filter_map(Value::as_str).collect();
        let mut entry = serde_json::Map::new();
        entry.insert("account_id".to_owned(), json!(raw));
        entry.insert("kind".to_owned(), json!(prof.kind));

        for field in allowed_fields {
            if !available.contains(field) {
                continue;
            }
            if let Some(val) = read_audit_field(node, id, field).await {
                if field == "last_login_time" {
                    let formatted = val
                        .as_str()
                        .and_then(format_trassir_us_timestamp)
                        .map(Value::String)
                        .unwrap_or(Value::Null);
                    entry.insert("last_login_server_time".to_owned(), formatted);
                } else if field == "acl" {
                    if let Some(acl_str) = val.as_str() {
                        if let Ok(pairs) = parse_acl_pairs(acl_str) {
                            let parsed: Vec<Value> = pairs
                                .into_iter()
                                .map(|(path, mask)| json!({"path": path, "mask": mask}))
                                .collect();
                            entry.insert("acl_entries".to_owned(), Value::Array(parsed));
                        }
                    }
                }
                entry.insert(field.to_owned(), val);
            }
        }
        accounts.push(Value::Object(entry));
    }

    let mut out = json!({
        "accounts": accounts,
        "next_after": next,
    });

    if after.is_none() {
        match node.fetch(Read::RecentEvents).await {
            Ok(resp) => match wire::events(resp.json()?) {
                Ok(events) => {
                    let buffered_total = events.len();
                    let mut filtered: Vec<Value> = events
                        .into_iter()
                        .filter(|ev| {
                            ev.get("type")
                                .and_then(Value::as_str)
                                .is_some_and(is_audit_event_type)
                        })
                        .collect();
                    if filtered.len() > 50 {
                        filtered.drain(0..(filtered.len() - 50));
                    }
                    out["buffered_events_total"] = json!(buffered_total);
                    out["auth_and_audit_events"] = Value::Array(filtered);
                }
                Err(e) => {
                    out["events_error"] = json!(e.to_string());
                }
            },
            Err(e) => {
                out["events_error"] = json!(e.to_string());
            }
        }

        match node
            .call_json(Identity::User, Method::GET, &["export_tasks"], &[], None)
            .await
        {
            Ok(tasks) => {
                out["active_export_tasks"] = tasks;
            }
            Err(e) => {
                out["export_tasks_error"] = json!(e.to_string());
            }
        }

        if include_collector {
            if let Some(collector) =
                scripts_objects::read_collector_log(node, "MCP Audit Collector").await
            {
                out["audit_collector"] = collector;
            }
        }
    }

    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn root_accepts_only_account_ids_and_returns_sorted_unique_entries() {
        let root = json!({"name":"users","type":"UsersFolder","subdirs":["z","user_add","Admin","Script"],"values":["local_operator_logout"]});
        assert_eq!(root_ids(&root).unwrap(), ["Admin", "Script", "z"]);
        for subdirs in [
            json!(["../eskuel"]),
            json!(["id9", "id9"]),
            json!([{"private":"secret"}]),
        ] {
            let mut broken = root.clone();
            broken["subdirs"] = subdirs;
            assert!(root_ids(&broken).is_err());
        }
        assert!(root_ids(&json!({"name":"unrelated","type":"UsersFolder","subdirs":[]})).is_err());
    }

    #[test]
    fn pagination_is_exclusive_and_bounded_even_for_unreturned_child_types() {
        let ids = ["Admin", "Group01", "Group02", "Script", "U001"];
        let (first, next) = page(&ids, None, 2);
        assert_eq!(first, &["Admin", "Group01"]);
        assert_eq!(next, Some("Group01"));
        let (second, next) = page(&ids, next, 2);
        assert_eq!(second, &["Group02", "Script"]);
        assert_eq!(next, Some("Script"));
        assert_eq!(page(&ids, next, 2), (&["U001"][..], None));
        assert_eq!(page(&ids, Some("zz"), 20), (&[][..], None));
        assert_eq!(page(&[], None, 20), (&[][..], None));
    }

    #[test]
    fn directory_ids_cannot_be_paths_or_create_operations() {
        for raw in [
            "",
            "user_add",
            "User_Add",
            "../",
            "hello?sid=leak",
            "id%2F",
            "a=b",
            "x#",
            "x/y",
        ] {
            assert!(UserId::parse(raw).is_err());
        }
        let id = UserId::parse("XZoJlPC2").unwrap();
        assert_eq!(Route::Root.path(), "settings/users/");
        assert_eq!(Route::Account(id).path(), "settings/users/XZoJlPC2/");
        assert_eq!(
            Route::Leaf(id, Field::Group).path(),
            "settings/users/XZoJlPC2/group"
        );
    }

    #[test]
    fn classify_exact_verified_directory_and_preserve_scalar_identity() {
        let id = UserId::parse("XZoJlPC2").unwrap();
        let user = json!({"name":id.0,"type":"User","subdirs":[],"values":["name","acl","password","group"]});
        assert_eq!(profile(id, &user).unwrap().unwrap().kind, "User");
        assert!(profile(UserId("different"), &user).is_err());
        let unknown = json!({"name":id.0,"type":"CustomFolder","values":["secret"]});
        assert!(profile(id, &unknown).unwrap().is_none());
        let leaf = json!({"directory":"users/XZoJlPC2/","name":"name","type":"string","value":"Мария Иванова","extra":{"private":"x"}});
        assert_eq!(
            scalar(id, Field::Name, leaf.clone()).unwrap(),
            "Мария Иванова"
        );
        for (key, value) in [
            ("directory", json!("users/other/")),
            ("name", json!("password")),
            ("type", json!("integer")),
            ("value", json!({})),
        ] {
            let mut invalid = leaf.clone();
            invalid[key] = value;
            assert!(scalar(id, Field::Name, invalid).is_err());
        }
    }

    #[test]
    fn acl_masks_and_form_encoding_handle_allow_and_deny_bits() {
        let cam_view_archive = CameraRight {
            channel_guid: "Fqaug4t7".into(),
            view: true,
            archive: true,
            control: false,
            setup: false,
            ptz: false,
            audio: true,
        };
        assert_eq!(cam_view_archive.acl_mask(256), 1 + 2 + 1024);

        let cam_deny_view = CameraRight {
            channel_guid: "O2SRzSaU".into(),
            view: false,
            archive: false,
            control: false,
            setup: false,
            ptz: false,
            audio: false,
        };
        assert_eq!(cam_deny_view.acl_mask(257), 1u64 << 32);

        let acl = build_acl_string("hoXEYyRV", 256, &[cam_view_archive]);
        assert_eq!(acl, "/hoXEYyRV/channels/Fqaug4t7,1027");
        assert_eq!(
            crate::trassir::encode_form_kv("acl", &acl),
            "acl=%2FhoXEYyRV%2Fchannels%2FFqaug4t7%2C1027"
        );
    }

    #[test]
    fn user_text_and_channel_id_validation_rejects_injections() {
        for bad in ["", "a/b", "a?sid=x", "a=b", "a&b", "a#b", "line\nbreak"] {
            assert!(validate_safe_text(bad, 64, "username").is_err());
        }
        assert!(validate_safe_text("operator_01", 64, "username").is_ok());
        assert!(validate_channel_id("Fqaug4t7").is_ok());
        assert!(validate_channel_id("../bad").is_err());
    }

    #[test]
    fn microsecond_timestamp_formats_consistently() {
        assert_eq!(format_trassir_us_timestamp(""), None);
        assert_eq!(format_trassir_us_timestamp("0"), None);
        assert_eq!(
            format_trassir_us_timestamp("1796662254695147").as_deref(),
            Some("2026-12-07 16:50:54")
        );
    }
}
