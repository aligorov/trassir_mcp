//! Read-only integer leaves under the v1 settings tree. A directory listing contains names only.
//! Field definitions: <https://www.dssl.ru/files/trassir/manual/ru/sdk-settings-health.html>
//! Scalar envelope: <https://www.dssl.ru/files/trassir/manual/ru/sdk-examples-settings.html>

use anyhow::{anyhow, ensure, Result};
use rmcp::schemars;
use serde::Deserialize;
use serde_json::{json, Value};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Field {
    DbConnected,
    ServerOk,
    ChannelsNetworkOnline,
    ChannelsNetworkTotal,
}

impl Field {
    pub(super) fn path(self) -> &'static str {
        match self {
            Self::DbConnected => "settings/health/db_connected",
            Self::ServerOk => "settings/health/server_ok",
            Self::ChannelsNetworkOnline => "settings/health/channels_network_online",
            Self::ChannelsNetworkTotal => "settings/health/channels_network_total",
        }
    }

    pub(super) fn decode(self, body: Value) -> Result<Value> {
        let name = self.path().trim_start_matches("settings/health/");
        ensure!(
            body.get("directory").and_then(Value::as_str) == Some("health/")
                && body.get("name").and_then(Value::as_str) == Some(name)
                && body.get("type").and_then(Value::as_str) == Some("integer"),
            "unexpected TRASSIR health setting response"
        );
        // A JSON error envelope is rejected by the transport before reaching this parser.
        let value = match body.get("value") {
            Some(Value::String(s)) if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) => {
                s.parse::<u64>().ok()
            }
            _ => None,
        }
        .ok_or_else(|| anyhow!("invalid TRASSIR health setting value"))?;
        if matches!(self, Self::DbConnected | Self::ServerOk) {
            ensure!(value <= 1, "invalid TRASSIR health status flag");
        }
        Ok(json!({"directory":"health/","name":name,"type":"integer","value":value}))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_documented_read_only_fields_generate_paths() {
        for name in [
            "db_connected",
            "server_ok",
            "channels_network_online",
            "channels_network_total",
        ] {
            let url = reqwest::Url::parse("https://example.invalid/")
                .unwrap()
                .join(serde_json::from_value::<Field>(json!(name)).unwrap().path())
                .unwrap();
            assert_eq!(url.path(), format!("/settings/health/{name}"));
            assert!(url.query().is_none());
        }
        for input in [
            "",
            "health/",
            "cloud_login_sid",
            "../eskuel/dbpassword",
            "server_ok=1",
            "server_ok?sid=x",
            "server_ok%2F",
        ] {
            assert!(serde_json::from_value::<Field>(json!(input)).is_err());
        }
    }

    #[test]
    fn scalar_is_typed_and_unrelated_fields_are_discarded() {
        let field = Field::ChannelsNetworkOnline;
        let value = "12";
        let envelope = json!({"directory":"health/","name":"channels_network_online","type":"integer","value":value,"extra":"private fixture field"});
        assert_eq!(
            field.decode(envelope).unwrap(),
            json!({"directory":"health/","name":"channels_network_online","type":"integer","value":12})
        );
        for value in [0, 1] {
            let body = json!({"directory":"health/","name":"server_ok","type":"integer","value":value.to_string()});
            assert_eq!(Field::ServerOk.decode(body).unwrap()["value"], value);
        }
    }

    #[test]
    fn directory_wrong_field_or_noncanonical_scalar_is_an_error() {
        let field = Field::DbConnected;
        let good =
            json!({"directory":"health/","name":"db_connected","type":"integer","value":"1"});
        let directory = json!({"name":"health","type":"Health","subdirs":[],"values":["db_connected","cloud_login_sid"]});
        assert!(field.decode(directory).is_err());
        for (key, value) in [
            ("directory", json!("eskuel/")),
            ("name", json!("dbpassword")),
            ("type", json!("string")),
            ("value", json!("private fixture text")),
            ("value", json!("2")),
            ("value", json!(1)),
            ("value", json!(1.2)),
            ("value", json!(-1)),
            ("value", json!(true)),
            ("value", json!({"detail":"private fixture text"})),
            ("value", json!(null)),
        ] {
            let mut body = good.clone();
            body[key] = value;
            let error = field.decode(body).unwrap_err().to_string();
            assert!(!error.contains("private fixture") && !error.contains("dbpassword"));
        }
    }
}
