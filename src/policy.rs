use anyhow::{ensure, Result};
use serde_json::Value;
use std::collections::{HashMap, HashSet};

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
            _ => None,
        }
    }

    pub fn for_tool(name: &str) -> Option<Self> {
        match name {
            "server_list" => Some(Self::ListServers),
            "server_health" | "fleet_health_summary" => Some(Self::Health),
            "object_tree" => Some(Self::Objects),
            "channel_list" | "fleet_search" => Some(Self::ListChannels),
            "channel_screenshot" | "channel_batch_screenshots" => Some(Self::Screenshot),
            _ => Self::from_grant(name),
        }
    }

    fn accepts_channel(self) -> bool {
        matches!(self, Self::ListChannels | Self::ChannelInfo)
    }
}

#[derive(Default)]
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

pub struct Policy {
    pub revision: i64,
    grants: HashMap<String, HashMap<Operation, Scope>>,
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
}
