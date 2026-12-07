//! The v1 events adapter reads one predefined PostgreSQL view over a local Unix socket.
use anyhow::{ensure, Result as AnyResult};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{path::PathBuf, time::Duration};
use tokio::time::timeout;
use tokio_postgres::{Config, IsolationLevel, NoTls, Row, Transaction};

pub const VIEW: &str = "trassir_analytics.events_v1";
const MAX_SPAN_US: i64 = 31 * 24 * 60 * 60 * 1_000_000;
const MAX_LIMIT: u16 = 100;
const MAX_IDENTIFIER_BYTES: usize = 256;
const MAX_CURSOR_BYTES: usize = 4_096;
const DB_ERROR: &str = "Analytics database request failed";
const INCOMPATIBLE: &str =
    "Analytics events_v1 view or reader permissions do not match the profile";
const BAD_CURSOR: &str = "Invalid cursor for this analytics query";

const COLUMNS: [(&str, &str); 5] = [
    ("server_id", "text"),
    ("event_id", "text"),
    ("event_time_us", "bigint"),
    ("event_type", "text"),
    ("channel_guid", "text"),
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnalyticsProfile {
    socket_dir: PathBuf,
    port: u16,
    dbname: String,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EventsQuery {
    pub channel_guid: String,
    pub from_us: i64,
    pub to_us: i64,
    pub limit: Option<u16>,
    pub cursor: Option<String>,
}

// The cursor is a position in a fixed SELECT. All its contents are untrusted.
// The actual permissions, server, channel and interval come from the current request.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Cursor {
    version: u8,
    server: String,
    channel: String,
    from_us: i64,
    to_us: i64,
    last_us: i64,
    last_id: String,
}

fn valid_id(value: &str) -> bool {
    !value.trim().is_empty()
        && value.len() <= MAX_IDENTIFIER_BYTES
        && !value.chars().any(char::is_control)
}

impl EventsQuery {
    fn page_parameters(&self, server: &str) -> Result<(u16, Option<Cursor>), String> {
        let limit = self.limit.unwrap_or(50);
        if !valid_id(server) || !valid_id(&self.channel_guid) {
            return Err("Invalid analytics server or channel identifier".into());
        }
        if !self
            .to_us
            .checked_sub(self.from_us)
            .is_some_and(|span| (1..=MAX_SPAN_US).contains(&span))
        {
            return Err("Expected a nonempty UTC interval of at most 31 days".into());
        }
        if !(1..=MAX_LIMIT).contains(&limit) {
            return Err("Analytics page size must be between 1 and 100".into());
        }
        let Some(encoded) = &self.cursor else {
            return Ok((limit, None));
        };
        if encoded.len() > MAX_CURSOR_BYTES {
            return Err(BAD_CURSOR.into());
        }
        let bytes = URL_SAFE_NO_PAD.decode(encoded).map_err(|_| BAD_CURSOR)?;
        let cursor: Cursor = serde_json::from_slice(&bytes).map_err(|_| BAD_CURSOR)?;
        if cursor.version != 1
            || cursor.server != server
            || cursor.channel != self.channel_guid
            || cursor.from_us != self.from_us
            || cursor.to_us != self.to_us
            || !(self.from_us..self.to_us).contains(&cursor.last_us)
            || !valid_id(&cursor.last_id)
        {
            return Err(BAD_CURSOR.into());
        }
        Ok((limit, Some(cursor)))
    }

    fn next_cursor(&self, server: &str, last_us: i64, last_id: String) -> Result<String, String> {
        let cursor = Cursor {
            version: 1,
            server: server.into(),
            channel: self.channel_guid.clone(),
            from_us: self.from_us,
            to_us: self.to_us,
            last_us,
            last_id,
        };
        let encoded = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&cursor).map_err(|_| BAD_CURSOR)?);
        if encoded.len() > MAX_CURSOR_BYTES {
            return Err("Analytics cursor exceeds the supported size".into());
        }
        Ok(encoded)
    }
}

enum Request<'a> {
    List,
    Describe,
    Events {
        server: &'a str,
        query: &'a EventsQuery,
        limit: u16,
        after: Option<Cursor>,
    },
}

impl AnalyticsProfile {
    pub fn new(socket_dir: PathBuf, port: u16, dbname: String) -> AnyResult<Self> {
        ensure!(
            socket_dir.is_absolute() && port != 0,
            "Invalid local analytics socket or port"
        );
        let bytes = dbname.as_bytes();
        ensure!(
            bytes.first().is_some_and(u8::is_ascii_lowercase)
                && bytes.len() <= 63
                && bytes
                    .iter()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_')
                && dbname != "trassir_mcp",
            "Invalid analytics database name"
        );
        Ok(Self {
            socket_dir,
            port,
            dbname,
        })
    }

    pub async fn list_tables(&self) -> Result<Value, String> {
        self.run(Request::List).await
    }

    pub async fn describe_table(&self, table: &str) -> Result<Value, String> {
        if table != VIEW {
            return Err("Unknown analytics view".into());
        }
        self.run(Request::Describe).await
    }

    pub async fn events(&self, server_id: &str, query: &EventsQuery) -> Result<Value, String> {
        let (limit, after) = query.page_parameters(server_id)?;
        self.run(Request::Events {
            server: server_id,
            query,
            limit,
            after,
        })
        .await
    }

    async fn run(&self, request: Request<'_>) -> Result<Value, String> {
        timeout(Duration::from_secs(5), self.run_inner(request))
            .await
            .map_err(|_| "Analytics request timed out".to_owned())?
    }

    async fn run_inner(&self, request: Request<'_>) -> Result<Value, String> {
        let mut config = Config::new();
        config
            .host_path(&self.socket_dir)
            .port(self.port)
            .dbname(&self.dbname)
            .user("trassir_mcp")
            .application_name("trassir_mcp_analytics")
            .connect_timeout(Duration::from_secs(2));
        let (mut client, connection) = config.connect(NoTls).await.map_err(|_| DB_ERROR)?;
        tokio::spawn(async move {
            let _ = connection.await;
        });
        let transaction = client
            .build_transaction()
            .read_only(true)
            .isolation_level(IsolationLevel::RepeatableRead)
            .start()
            .await
            .map_err(|_| DB_ERROR)?;
        transaction.batch_execute("SET LOCAL search_path TO pg_catalog; SET LOCAL statement_timeout = '2s'; SET LOCAL lock_timeout = '1s'")
            .await.map_err(|_| DB_ERROR)?;
        check_view(&transaction).await?;
        let result = match request {
            Request::List => json!({"tables": [{"name": VIEW, "kind": "view"}]}),
            Request::Describe => json!({
                "name": VIEW, "kind": "view",
                "columns": COLUMNS.iter().map(|(name, ty)| json!({"name": name, "type": ty})).collect::<Vec<_>>(),
                "cursor_key": ["event_time_us", "event_id"], "time_unit": "UTC Unix microseconds"
            }),
            Request::Events {
                server,
                query,
                limit,
                after,
            } => read_events(&transaction, server, query, limit, after.as_ref()).await?,
        };
        transaction.commit().await.map_err(|_| DB_ERROR)?;
        Ok(result)
    }
}

async fn check_view(tx: &Transaction<'_>) -> Result<(), String> {
    // View columns do not inherit base-table NOT NULL declarations. Validate key
    // values as data, and check column names and exact built-in types from catalogs.
    let fields = tx
        .query(
            "SELECT a.attname::text, format_type(a.atttypid, a.atttypmod)
         FROM pg_catalog.pg_class v
         JOIN pg_catalog.pg_namespace n ON n.oid = v.relnamespace
         JOIN pg_catalog.pg_attribute a ON a.attrelid = v.oid
         JOIN pg_catalog.pg_roles r ON r.rolname = CURRENT_USER
         WHERE n.nspname = 'trassir_analytics' AND v.relname = 'events_v1' AND v.relkind = 'v'
           AND a.attnum > 0 AND NOT a.attisdropped AND r.rolname = 'trassir_mcp'
           AND NOT r.rolsuper AND NOT r.rolcreaterole AND NOT r.rolcreatedb AND NOT r.rolbypassrls AND NOT r.rolreplication
           AND NOT pg_has_role(v.relowner, 'MEMBER') AND NOT pg_has_role(n.nspowner, 'MEMBER')
           AND NOT has_database_privilege(current_database(), 'CREATE, TEMPORARY')
           AND NOT EXISTS (SELECT FROM pg_catalog.pg_namespace writable WHERE has_schema_privilege(writable.oid,'CREATE'))
           AND has_schema_privilege(n.oid, 'USAGE') AND NOT has_schema_privilege(n.oid, 'CREATE')
           AND has_table_privilege(v.oid, 'SELECT')
           AND NOT has_table_privilege(v.oid, 'INSERT, UPDATE, DELETE, TRUNCATE, TRIGGER, REFERENCES')
           AND NOT has_any_column_privilege(v.oid, 'INSERT, UPDATE, REFERENCES')
         ORDER BY a.attnum",
            &[],
        )
        .await
        .map_err(|_| DB_ERROR)?;
    if fields.len() != COLUMNS.len() {
        return Err(INCOMPATIBLE.into());
    }
    for row in fields {
        let name: &str = row.try_get(0).map_err(|_| INCOMPATIBLE)?;
        let ty: &str = row.try_get(1).map_err(|_| INCOMPATIBLE)?;
        if !COLUMNS.contains(&(name, ty)) {
            return Err(INCOMPATIBLE.into());
        }
    }
    Ok(())
}

async fn read_events(
    tx: &Transaction<'_>,
    server: &str,
    query: &EventsQuery,
    limit: u16,
    after: Option<&Cursor>,
) -> Result<Value, String> {
    let fetch = i64::from(limit) + 1;
    let last_us = after.map(|c| c.last_us);
    let last_id = after.map(|c| c.last_id.as_str());
    let rows = tx.query(
        "SELECT CASE WHEN octet_length(event_id) <= 256 THEN event_id END, event_time_us,
                CASE WHEN octet_length(event_type) <= 1024 THEN event_type END
           FROM trassir_analytics.events_v1
          WHERE server_id COLLATE \"C\" = $1 AND channel_guid COLLATE \"C\" = $2
            AND event_time_us >= $3 AND event_time_us < $4
            AND ($5::bigint IS NULL OR (event_time_us, event_id COLLATE \"C\") > ($5::bigint, $6::text))
          ORDER BY event_time_us, event_id COLLATE \"C\"
          LIMIT $7::bigint",
        &[&server, &query.channel_guid, &query.from_us, &query.to_us, &last_us, &last_id, &fetch],
    ).await.map_err(|_| DB_ERROR)?;
    build_page(server, query, usize::from(limit), rows)
}

fn build_page(
    server: &str,
    query: &EventsQuery,
    limit: usize,
    rows: Vec<Row>,
) -> Result<Value, String> {
    let has_more = rows.len() > limit;
    let mut events = Vec::with_capacity(limit);
    let mut last_position = None;
    let mut next_cursor = None;
    for (i, row) in rows.into_iter().enumerate() {
        let id: String = row.try_get(0).map_err(|_| INCOMPATIBLE)?;
        let time_us: i64 = row.try_get(1).map_err(|_| INCOMPATIBLE)?;
        let event_type: String = row.try_get(2).map_err(|_| INCOMPATIBLE)?;
        if !valid_id(&id)
            || event_type.is_empty()
            || last_position
                .as_ref()
                .is_some_and(|(previous_time, previous_id)| {
                    *previous_time == time_us && *previous_id == id
                })
        {
            return Err(INCOMPATIBLE.into());
        }
        if i < limit {
            events.push(
                json!({"server_id": server, "event_id": id, "event_time_us": time_us,
                               "event_type": event_type, "channel_guid": query.channel_guid}),
            );
        }
        if i + 1 == limit && has_more {
            next_cursor = Some(query.next_cursor(server, time_us, id.clone())?);
        }
        last_position = Some((time_us, id));
    }
    Ok(json!({"server_id": server, "view": VIEW, "events": events, "next_cursor": next_cursor}))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request() -> EventsQuery {
        EventsQuery {
            from_us: 10,
            to_us: 20,
            channel_guid: "cam".into(),
            limit: None,
            cursor: None,
        }
    }

    #[test]
    fn cursor_is_bound_to_server_channel_and_time_range() {
        let mut q = request();
        q.cursor = Some(q.next_cursor("server", 12, "e1".into()).unwrap());
        assert!(q.page_parameters("server").unwrap().1.is_some());
        assert!(q.page_parameters("other").is_err());
        q.channel_guid = "other".into();
        assert!(q.page_parameters("server").is_err());
        q.channel_guid = "cam".into();
        q.from_us = 11;
        assert!(q.page_parameters("server").is_err());
        q.cursor = Some("not-a-cursor".into());
        assert!(q.page_parameters("server").is_err());
    }

    #[test]
    fn validation_bounds_the_query_and_requires_a_separate_local_database() {
        let mut q = request();
        q.from_us = i64::MIN;
        q.to_us = i64::MAX;
        assert!(q.page_parameters("node").is_err());
        q = request();
        q.limit = Some(101);
        assert!(q.page_parameters("node").is_err());
        assert!(AnalyticsProfile::new("/tmp".into(), 55432, "trassir_mcp".into()).is_err());
        assert!(AnalyticsProfile::new("socket".into(), 55432, "history".into()).is_err());
        assert!(AnalyticsProfile::new("/tmp".into(), 55432, "events?x".into()).is_err());
    }
}
