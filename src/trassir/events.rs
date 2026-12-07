//! v1 event poll payloads. Readers use the SDK identity and a session ID. With the
//! SDK password instead, each request returns the recent snapshot. The first poll
//! on a session returns up to 100 events. Later polls return newly arrived events;
//! the vendor specifies no fixed count for those responses or exact idle timeout
//! response. A lost response or changed session may leave a gap or duplicates.
//! See <https://www.dssl.ru/files/trassir/manual/ru/sdk-commands.html>.
//!
//! The opt-in grant for each stream covers that node's entire visible stream.
//! These DTOs project the fields of a record; they do not enforce a camera/terminal ACL.

use super::{wire, Identity, Node};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use std::collections::VecDeque;
use tokio::sync::Mutex;

use anyhow::{anyhow, ensure, Result};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{json, Value};

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(crate) enum Stream {
    System,
    Lpr,
    Pos,
}

impl Stream {
    pub(crate) fn path(self) -> &'static str {
        match self {
            Self::System => "events",
            Self::Lpr => "lpr_events",
            Self::Pos => "pos_events",
        }
    }

    /// Reject an oversized initial window rather than silently truncating an upstream response.
    pub(crate) fn decode(self, body: Value, first: bool) -> Result<Vec<Value>> {
        let Value::Array(rows) = body else {
            return Err(anyhow!("expected a TRASSIR event array"));
        };
        ensure!(
            !first || rows.len() <= 100,
            "unexpected TRASSIR initial poll size"
        );
        rows.into_iter()
            .map(|row| match self {
                Self::System => project::<SystemEvent>(row),
                Self::Lpr => project::<LprEvent>(row),
                Self::Pos => project::<PosEvent>(row),
            })
            .collect()
    }
}

fn project<T>(row: Value) -> Result<Value>
where
    T: serde::de::DeserializeOwned + Serialize,
{
    // Deserialization errors can contain the actual upstream field value.
    let event: T =
        serde_json::from_value(row).map_err(|_| anyhow!("invalid TRASSIR event record"))?;
    Ok(json!(event))
}

fn timestamp<'de, D: Deserializer<'de>>(de: D) -> std::result::Result<String, D::Error> {
    let raw = String::deserialize(de)?;
    if raw.is_empty()
        || raw.len() > 20
        || !raw.bytes().all(|byte| byte.is_ascii_digit())
        || raw.parse::<u64>().is_err()
    {
        return Err(serde::de::Error::custom("invalid microsecond timestamp"));
    }
    Ok(raw)
}

fn text<'de, D: Deserializer<'de>>(de: D) -> std::result::Result<String, D::Error> {
    let raw = String::deserialize(de)?;
    if raw.trim().is_empty() || raw.chars().any(char::is_control) {
        return Err(serde::de::Error::custom("invalid event text field"));
    }
    Ok(raw)
}

/// Table 192, VMS ≥3.2.
/// <https://www.dssl.ru/files/trassir/manual/ru/sdk-examples-events.html>
#[derive(Deserialize, Serialize)]
struct SystemEvent {
    #[serde(deserialize_with = "timestamp")]
    timestamp: String,
    #[serde(rename = "type", deserialize_with = "text")]
    event_type: String,
    #[serde(deserialize_with = "text")]
    origin: String,
}

/// Table 193, VMS ≥3.1. Read the recognized plate, without track coordinates or list memberships.
/// <https://www.dssl.ru/files/trassir/manual/ru/sdk-examples-lpr-events.html>
#[derive(Deserialize, Serialize)]
struct LprEvent {
    #[serde(deserialize_with = "text")]
    id: String,
    #[serde(deserialize_with = "text")]
    server: String,
    #[serde(deserialize_with = "text")]
    channel: String,
    plate: String,
    #[serde(deserialize_with = "timestamp")]
    time_bestview: String,
}

/// Table 196, VMS ≥3.2. The manual's example repeats op_id across operations.
/// <https://www.dssl.ru/files/trassir/manual/ru/sdk-examples-pos-events.html>
#[derive(Deserialize, Serialize)]
struct PosEvent {
    #[serde(deserialize_with = "timestamp")]
    event_timestamp: String,
    #[serde(deserialize_with = "text")]
    pos_terminal: String,
    #[serde(deserialize_with = "text")]
    op_id: String,
    #[serde(rename = "type", deserialize_with = "text")]
    event_type: String,
}

const RECORDS: usize = 512;
const BYTES: usize = 2 * 1024 * 1024;
const PAGE: usize = 100;

#[derive(Default)]
pub(super) struct Readers {
    system: Mutex<Reader>,
    lpr: Mutex<Reader>,
    pos: Mutex<Reader>,
}

impl Readers {
    pub(super) async fn poll(
        &self,
        node: &Node,
        stream: Stream,
        token: Option<&str>,
    ) -> Result<Value> {
        let incoming = token
            .map(|t| Cursor::parse(t, &node.config.id, stream))
            .transpose()?;
        let lock = match stream {
            Stream::System => &self.system,
            Stream::Lpr => &self.lpr,
            Stream::Pos => &self.pos,
        };
        let mut reader = lock.lock().await;
        // dirty survives cancellation even if the task is dropped during a network await.
        if reader.dirty || reader.epoch.is_empty() {
            reader.reset()?;
        }
        let (start, mut gap) = reader.position(incoming.as_ref())?;
        let needs_fetch = reader.sid.is_none() || (token.is_some() && !gap && start == reader.tail);
        if needs_fetch {
            let first = reader.sid.is_none();
            if first {
                reader.sid = Some(node.login(Identity::Sdk).await?);
            }
            let url = node.base.join(stream.path())?;
            let sid = reader
                .sid
                .as_deref()
                .ok_or_else(|| anyhow!("missing TRASSIR event session"))?;
            let request = node.client.get(url).query(&[("sid", sid)]);
            reader.dirty = true;
            let reply = wire::Response::get(request, wire::JSON_LIMIT)
                .await?
                .json()?;
            let rows = stream.decode(reply, first)?;
            reader.append(rows)?;
            reader.dirty = false;
        }
        let position = start.max(reader.head);
        gap |= position != start;
        reader.page(position, gap, &node.config.id, stream)
    }
}

#[derive(Default)]
struct Reader {
    sid: Option<String>,
    epoch: String,
    dirty: bool,
    recovered: bool,
    rows: VecDeque<(Value, usize)>,
    bytes: usize,
    head: u64,
    tail: u64,
}

impl Reader {
    fn reset(&mut self) -> Result<()> {
        let mut random = [0; 16];
        getrandom::fill(&mut random)
            .map_err(|_| anyhow!("could not initialize TRASSIR event cursor"))?;
        *self = Self {
            epoch: URL_SAFE_NO_PAD.encode(random),
            recovered: self.dirty,
            ..Self::default()
        };
        Ok(())
    }

    fn position(&self, cursor: Option<&Cursor>) -> Result<(u64, bool)> {
        match cursor {
            None => Ok((self.head, self.recovered || self.head > 0)),
            Some(c) if c.epoch != self.epoch => Ok((self.head, true)),
            Some(c) => {
                ensure!(c.next <= self.tail, "invalid TRASSIR event cursor position");
                Ok((c.next.max(self.head), c.next < self.head))
            }
        }
    }

    fn append(&mut self, batch: Vec<Value>) -> Result<()> {
        for row in batch {
            let size = serde_json::to_vec(&row)?.len();
            self.tail = self
                .tail
                .checked_add(1)
                .ok_or_else(|| anyhow!("TRASSIR event cursor exhausted"))?;
            self.bytes += size;
            self.rows.push_back((row, size));
            while self.rows.len() > RECORDS || self.bytes > BYTES {
                let (_, size) = self
                    .rows
                    .pop_front()
                    .expect("the buffer exceeds a nonzero capacity");
                self.bytes -= size;
                self.head += 1;
            }
        }
        Ok(())
    }

    fn page(&self, position: u64, gap: bool, node: &str, stream: Stream) -> Result<Value> {
        let offset = usize::try_from(position - self.head)?;
        let events: Vec<&Value> = self
            .rows
            .iter()
            .skip(offset)
            .take(PAGE)
            .map(|(row, _)| row)
            .collect();
        let token = Cursor {
            epoch: self.epoch.clone(),
            next: position + events.len() as u64,
        }
        .encode(node, stream)?;
        Ok(json!({"events":events,"next_cursor":token,"gap_possible":gap}))
    }
}

/// The public scope is checked before using a cursor; its random epoch changes across
/// reader restarts. Access control is checked independently for every call by the MCP server.
struct Cursor {
    epoch: String,
    next: u64,
}

impl Cursor {
    fn encode(&self, node: &str, stream: Stream) -> Result<String> {
        let bytes = serde_json::to_vec(&(1_u8, node, stream.path(), &self.epoch, self.next))?;
        Ok(URL_SAFE_NO_PAD.encode(bytes))
    }

    fn parse(token: &str, node: &str, stream: Stream) -> Result<Self> {
        ensure!(token.len() <= 512, "invalid TRASSIR event cursor");
        let bytes = URL_SAFE_NO_PAD
            .decode(token)
            .map_err(|_| anyhow!("invalid TRASSIR event cursor"))?;
        let (version, server, kind, epoch, next): (u8, String, String, String, u64) =
            serde_json::from_slice(&bytes).map_err(|_| anyhow!("invalid TRASSIR event cursor"))?;
        ensure!(
            version == 1
                && server == node
                && kind == stream.path()
                && epoch.len() == 22
                && URL_SAFE_NO_PAD.decode(&epoch).is_ok_and(|v| v.len() == 16),
            "invalid TRASSIR event cursor scope or format"
        );
        Ok(Self { epoch, next })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn independent_consumers_get_the_same_page_and_continue_separately() {
        let mut reader = Reader::default();
        reader.reset().unwrap();
        reader
            .append((0..230).map(|n| json!({"seq":n})).collect())
            .unwrap();
        let first = reader.page(0, false, "node", Stream::System).unwrap();
        let token = first["next_cursor"].as_str().unwrap();
        let cursor = Cursor::parse(token, "node", Stream::System).unwrap();
        assert!(Cursor::parse(token, "other-node", Stream::System).is_err());
        assert!(Cursor::parse(token, "node", Stream::Lpr).is_err());
        assert_eq!(first["events"].as_array().unwrap().len(), 100);
        assert_eq!(reader.position(Some(&cursor)).unwrap(), (100, false));
        let second = reader.page(100, false, "node", Stream::System).unwrap();
        assert_eq!(second["events"][0]["seq"], 100);
        assert_eq!(
            reader.page(0, false, "node", Stream::System).unwrap(),
            first
        );
        let end = reader.page(200, false, "node", Stream::System).unwrap();
        assert_eq!(end["events"].as_array().unwrap().len(), 30);
        assert_eq!(end["gap_possible"], false);
    }

    #[test]
    fn overwritten_and_prior_session_cursors_surface_a_gap_and_replace_position() {
        let mut reader = Reader::default();
        reader.reset().unwrap();
        let before = Cursor {
            epoch: reader.epoch.clone(),
            next: 0,
        };
        reader
            .append((0..RECORDS + 1).map(|n| json!(n)).collect())
            .unwrap();
        assert_eq!(reader.position(Some(&before)).unwrap(), (1, true));
        assert_eq!(
            reader.page(1, true, "node", Stream::Pos).unwrap()["events"][0],
            1
        );
        let future = Cursor {
            epoch: reader.epoch.clone(),
            next: 100_000,
        };
        assert!(reader.position(Some(&future)).is_err());
        reader.dirty = true; // A request was sent but polling of its future was cancelled.
        reader.reset().unwrap();
        assert!(reader.sid.is_none());
        assert!(reader.rows.is_empty());
        assert_ne!(reader.epoch, before.epoch);
        assert_eq!(reader.position(Some(&before)).unwrap(), (0, true));
        assert_eq!(reader.position(None).unwrap(), (0, true));
        let mut restarted = Reader::default();
        restarted.reset().unwrap();
        assert_eq!(restarted.position(Some(&before)).unwrap(), (0, true));
    }

    #[test]
    fn oversized_single_record_advances_window_even_when_nothing_was_retained() {
        let mut reader = Reader::default();
        reader.reset().unwrap();
        reader.append(vec![json!("x".repeat(BYTES + 1))]).unwrap();
        assert_eq!(reader.bytes, 0);
        assert_eq!((reader.head, reader.tail), (1, 1));
        assert_eq!(reader.position(None).unwrap(), (1, true));
    }

    #[test]
    fn service_paths_are_fixed_and_sample_rows_are_projected() {
        let system = json!({"type":"Motion Start","timestamp":"1571919747381928","origin":"CAM"});
        let lpr = json!({"id":"65000","server":"VMS","channel":"CAM","plate":"TEST","time_bestview":"1393329818921734"});
        let pos = json!({"event_timestamp":"1575472218724478","type":"POSNG_POSITION_ADD","op_id":"A","pos_terminal":"POS"});
        for (stream, path, row) in [
            (Stream::System, "events", system),
            (Stream::Lpr, "lpr_events", lpr),
            (Stream::Pos, "pos_events", pos),
        ] {
            let mut input = row.clone();
            for key in [
                "username",
                "ip_address",
                "lists",
                "track_points",
                "text",
                "price",
                "extra",
            ] {
                input[key] = json!({"private":"never forwarded"});
            }
            assert_eq!(stream.path(), path);
            assert_eq!(stream.decode(json!([input]), true).unwrap(), vec![row]);
        }
    }

    #[test]
    fn reject_malformed_or_private_time_values_without_echoing_them() {
        for bad in [
            json!(1571919747381928u64),
            json!(""),
            json!(" 42"),
            json!("1.0"),
            json!("1e6"),
            json!("+1"),
            json!("-5"),
            json!("18446744073709551616"),
            json!("private-timestamp"),
            json!(null),
        ] {
            for (stream, row) in [
                (
                    Stream::System,
                    json!({"timestamp":bad,"type":"Sleep","origin":"a"}),
                ),
                (
                    Stream::Lpr,
                    json!({"time_bestview":bad,"id":"2","channel":"c","server":"s","plate":"FIXTURE"}),
                ),
                (
                    Stream::Pos,
                    json!({"event_timestamp":bad,"op_id":"1","pos_terminal":"t","type":"POSNG_RECEIPT_OPEN"}),
                ),
            ] {
                assert_eq!(
                    stream.decode(json!([row]), false).unwrap_err().to_string(),
                    "invalid TRASSIR event record"
                );
            }
        }
    }

    #[test]
    fn preserve_events_with_same_receipt_id_and_check_only_initial_window() {
        let rows = vec![
            json!({"event_timestamp":"1234567890000000","type":"POSNG_RECEIPT_OPEN","pos_terminal":"A","op_id":"same"});
            101
        ];
        assert!(Stream::Pos.decode(json!(rows), true).is_err());
        assert_eq!(Stream::Pos.decode(json!(rows), false).unwrap(), rows);
        assert!(Stream::Pos.decode(json!([]), true).unwrap().is_empty());
    }

    #[test]
    fn fail_closed_on_wrong_envelopes_types_or_missing_identity() {
        assert!(Stream::System
            .decode(json!({"success":0,"error_code":"no session"}), false)
            .is_err());
        let rows = json!([{"timestamp":"123","type":"Motion Start","origin":"ok"},{"timestamp":"124","type":"Motion Stop"}]);
        assert!(Stream::System.decode(rows, false).is_err());
        let lpr = json!([{"time_bestview":"0","id":"1","server":"","channel":"a","plate":""}]);
        assert!(Stream::Lpr.decode(lpr, true).is_err());
        let pos = json!([{"event_timestamp":"123","op_id":"A","pos_terminal":{"private":"x"},"type":"PAYMENT"}]);
        assert!(Stream::Pos.decode(pos, true).is_err());
    }
}
