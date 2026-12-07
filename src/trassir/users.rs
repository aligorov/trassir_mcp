//! TRASSIR v1 settings directories and the documented public identity fields.
//! <https://www.dssl.ru/files/trassir/manual/ru/sdk-settings-users.html> (tables 221–222).
//! Directory responses list field names; a leaf response has directory, name, type, value.
//! <https://www.dssl.ru/files/trassir/manual/ru/sdk-examples-settings.html>

use super::{Node, Read};
use anyhow::{anyhow, ensure, Result};
use serde_json::{json, Value};
use std::collections::BTreeSet;

const MAX_PAGE: usize = 20;
const MAX_CHILDREN: usize = 32_768;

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
    Account(UserId<'a>),
    Leaf(UserId<'a>, Field),
}

impl Route<'_> {
    pub(super) fn path(self) -> String {
        match self {
            Self::Root => "settings/users/".to_owned(),
            Self::Account(id) => format!("settings/users/{}/", id.0),
            Self::Leaf(id, field) => format!("settings/users/{}/{}", id.0, field.name()),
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
}
