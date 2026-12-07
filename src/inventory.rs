//! Bounded, deterministic traversal of the public records returned by /objects/.
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::VecDeque;

const DEFAULT_DEPTH: usize = 8;
const MAX_DEPTH: usize = 32;
const MAX_INPUT: usize = 32_768;
const MAX_OUTPUT: usize = 512;

#[derive(Deserialize, Serialize)]
struct Object {
    guid: String,
    class: String,
    name: Option<String>,
    parent: Option<String>,
}

pub fn object_tree(
    objects: Vec<Value>,
    root_guid: Option<&str>,
    class: Option<&str>,
    max_depth: Option<usize>,
) -> Result<Value, String> {
    let max_depth = max_depth.unwrap_or(DEFAULT_DEPTH);
    if max_depth > MAX_DEPTH {
        return Err(format!("max_depth must be at most {MAX_DEPTH}"));
    }
    if objects.len() > MAX_INPUT {
        return Err(format!("Object inventory exceeds {MAX_INPUT} records"));
    }
    let mut records: Vec<Object> = objects
        .into_iter()
        .map(serde_json::from_value)
        .collect::<Result<_, _>>()
        .map_err(|_| "Invalid object record")?;
    if records
        .iter()
        .any(|r| r.guid.is_empty() || r.class.is_empty())
    {
        return Err("Invalid object GUID or class".into());
    }
    records.sort_unstable_by(|a, b| a.guid.cmp(&b.guid));
    if records.windows(2).any(|pair| pair[0].guid == pair[1].guid) {
        return Err("Duplicate object GUID in inventory".into());
    }

    let lookup = |guid: &str| records.binary_search_by(|r| r.guid.as_str().cmp(guid));
    let mut children = vec![Vec::new(); records.len()];
    let mut roots = Vec::new();
    let mut missing_parent = vec![false; records.len()];
    for (i, record) in records.iter().enumerate() {
        match record.parent.as_deref() {
            None | Some("") => roots.push(i),
            // DSSL's /objects/ example identifies the Server root as its own parent.
            Some(parent) if record.class == "Server" && parent == record.guid => roots.push(i),
            Some(parent) => match lookup(parent) {
                Ok(index) => children[index].push(i),
                Err(_) => {
                    roots.push(i);
                    missing_parent[i] = true;
                }
            },
        }
    }

    // Every node has at most one parent, so nodes unreachable from all roots imply a cycle.
    let mut scan: VecDeque<usize> = roots.iter().copied().collect();
    let mut reached = 0;
    while let Some(i) = scan.pop_front() {
        reached += 1;
        scan.extend(&children[i]);
    }
    if reached != records.len() {
        return Err("Cycle in TRASSIR object inventory".into());
    }

    let mut queue: VecDeque<(usize, usize)> = match root_guid {
        Some(guid) => VecDeque::from([(lookup(guid).map_err(|_| "Unknown root GUID")?, 0)]),
        None => roots.into_iter().map(|i| (i, 0)).collect(),
    };
    let mut matched = 0;
    let mut nodes = Vec::new();
    let mut depth_limited = false;
    while let Some((i, depth)) = queue.pop_front() {
        let record = &records[i];
        if class.is_none_or(|wanted| record.class == wanted) {
            matched += 1;
            if nodes.len() < MAX_OUTPUT {
                let parent = record
                    .parent
                    .as_deref()
                    .filter(|p| !p.is_empty() && *p != record.guid && !missing_parent[i]);
                nodes.push(json!({
                    "guid": record.guid, "class": record.class, "name": record.name,
                    "parent": parent, "depth": depth, "missing_parent": missing_parent[i],
                }));
            }
        }
        if depth < max_depth {
            queue.extend(children[i].iter().map(|&child| (child, depth + 1)));
        } else if !children[i].is_empty() {
            depth_limited = true;
        }
    }
    Ok(json!({
        "nodes": nodes, "count": nodes.len(), "matched": matched,
        "truncated": matched > nodes.len(), "depth_limited": depth_limited,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(guid: &str, class: &str, parent: &str) -> Value {
        json!({"guid": guid, "class": class, "parent": parent})
    }

    #[test]
    fn server_is_root_and_filters_preserve_depth() {
        let records = vec![
            item("z", "Channel", "driver"),
            item("b", "Channel", "server"),
            item("server", "Server", "server"),
            item("a", "Channel", "driver"),
            item("driver", "IP Device", "server"),
        ];
        let tree = object_tree(records.clone(), None, Some("Channel"), None).unwrap();
        let nodes = tree["nodes"].as_array().unwrap();
        assert_eq!(
            nodes
                .iter()
                .map(|n| n["guid"].as_str().unwrap())
                .collect::<Vec<_>>(),
            ["b", "a", "z"]
        );
        assert_eq!(nodes[1]["depth"], 2);
        assert_eq!(nodes[1]["parent"], "driver");
        let sub = object_tree(records.clone(), Some("driver"), None, Some(0)).unwrap();
        assert_eq!(
            (sub["count"].as_u64(), sub["depth_limited"].as_bool()),
            (Some(1), Some(true))
        );
        let root = object_tree(records, None, None, Some(0)).unwrap();
        assert!(root["nodes"][0]["parent"].is_null());
        assert_eq!(root["nodes"][0]["missing_parent"], false);
    }

    #[test]
    fn missing_parent_forms_a_root_without_exposing_external_id() {
        let tree = object_tree(
            vec![item("camera", "Channel", "invisible-parent")],
            None,
            None,
            None,
        )
        .unwrap();
        assert_eq!(tree["nodes"][0]["depth"], 0);
        assert_eq!(tree["nodes"][0]["missing_parent"], true);
        assert!(tree["nodes"][0]["parent"].is_null());
    }

    #[test]
    fn malformed_topology_is_rejected_even_outside_the_requested_subtree() {
        let root = item("s", "Server", "s");
        let a = item("a", "IP Device", "b");
        let b = item("b", "IP Device", "a");
        assert!(object_tree(vec![root.clone(), a, b], Some("s"), None, None).is_err());
        assert!(object_tree(vec![root.clone(), root.clone()], None, None, None).is_err());
        assert!(object_tree(vec![item("self", "Channel", "self")], None, None, None).is_err());
        assert!(object_tree(vec![root], Some("missing"), None, None).is_err());
    }

    #[test]
    fn output_and_depth_limits_are_explicit() {
        let large = (0..=MAX_OUTPUT)
            .map(|i| item(&format!("c{i:04}"), "Channel", ""))
            .collect();
        let tree = object_tree(large, None, None, None).unwrap();
        assert_eq!(tree["matched"], MAX_OUTPUT + 1);
        assert_eq!(tree["count"], MAX_OUTPUT);
        assert_eq!(tree["truncated"], true);
        assert_eq!(tree["depth_limited"], false);
        assert!(object_tree(vec![], None, None, Some(MAX_DEPTH + 1)).is_err());
    }
}
