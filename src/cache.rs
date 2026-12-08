use anyhow::{anyhow, Result};
use serde_json::Value;
use std::collections::HashMap;
use std::hash::Hash;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{watch, Mutex};

#[cfg(test)]
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CacheStats {
    pub hits: u64,
    pub misses: u64,
    pub coalesced: u64,
    pub entries: usize,
    pub bytes: usize,
}

struct Entry<V> {
    value: V,
    bytes: usize,
    expires_at: Instant,
    last_access: Instant,
}

struct Inner<K, V> {
    entries: HashMap<K, Entry<V>>,
    in_flight: HashMap<K, watch::Receiver<Option<Result<V, String>>>>,
    total_bytes: usize,
    max_entries: usize,
    max_bytes: usize,
}

/// Cancellation-safe, byte-bounded async TTL cache with singleflight request coalescing.
pub struct TtlCache<K, V> {
    inner: Arc<Mutex<Inner<K, V>>>,
    hits: AtomicU64,
    misses: AtomicU64,
    coalesced: AtomicU64,
}

impl<K, V> TtlCache<K, V>
where
    K: Eq + Hash + Clone + Send + Sync + 'static,
    V: Clone + Send + Sync + 'static,
{
    pub fn new(max_entries: usize, max_bytes: usize) -> Self {
        Self {
            inner: Arc::new(Mutex::new(Inner {
                entries: HashMap::new(),
                in_flight: HashMap::new(),
                total_bytes: 0,
                max_entries: max_entries.max(1),
                max_bytes: max_bytes.max(1024),
            })),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            coalesced: AtomicU64::new(0),
        }
    }

    pub async fn get_or_try_load<F, Fut, W>(
        &self,
        key: K,
        ttl: Duration,
        fresh: bool,
        weigh: W,
        loader: F,
    ) -> Result<(V, bool)>
    where
        F: FnOnce() -> Fut + Send + 'static,
        Fut: std::future::Future<Output = Result<V>> + Send + 'static,
        W: Fn(&V) -> usize + Send + Sync + 'static,
    {
        let mut maybe_waiter: Option<watch::Receiver<Option<Result<V, String>>>> = None;
        let mut maybe_sender: Option<watch::Sender<Option<Result<V, String>>>> = None;

        {
            let mut guard = self.inner.lock().await;
            let now = Instant::now();
            if !fresh {
                if let Some(entry) = guard.entries.get_mut(&key) {
                    if entry.expires_at > now {
                        entry.last_access = now;
                        self.hits.fetch_add(1, Ordering::Relaxed);
                        return Ok((entry.value.clone(), true));
                    }
                    let old_bytes = entry.bytes;
                    guard.entries.remove(&key);
                    guard.total_bytes = guard.total_bytes.saturating_sub(old_bytes);
                }
            } else if let Some(removed) = guard.entries.remove(&key) {
                guard.total_bytes = guard.total_bytes.saturating_sub(removed.bytes);
            }

            if !fresh {
                if let Some(rx) = guard.in_flight.get(&key) {
                    maybe_waiter = Some(rx.clone());
                }
            }
            if maybe_waiter.is_none() {
                let (tx, rx) = watch::channel(None);
                guard.in_flight.insert(key.clone(), rx);
                maybe_sender = Some(tx);
            }
        }

        if let Some(mut rx) = maybe_waiter {
            self.coalesced.fetch_add(1, Ordering::Relaxed);
            loop {
                if let Some(res) = rx.borrow().as_ref() {
                    return res
                        .clone()
                        .map(|v| (v, true))
                        .map_err(|msg| anyhow!("{msg}"));
                }
                if rx.changed().await.is_err() {
                    return Err(anyhow!("TRASSIR cached fetch cancelled"));
                }
            }
        }

        self.misses.fetch_add(1, Ordering::Relaxed);
        let tx = maybe_sender.expect("sender created when not waiting");
        let inner = Arc::clone(&self.inner);
        let task_key = key.clone();
        let mut rx = tx.subscribe();

        // Execute loader inside an independent task so dropping one caller future
        // never cancels an in-flight fetch awaited by other callers.
        tokio::spawn(async move {
            let outcome = loader().await;
            let result = match outcome {
                Ok(value) => {
                    if ttl > Duration::ZERO {
                        let weight = weigh(&value);
                        let mut guard = inner.lock().await;
                        insert_entry(&mut guard, task_key.clone(), value.clone(), weight, ttl);
                        guard.in_flight.remove(&task_key);
                    } else {
                        let mut guard = inner.lock().await;
                        guard.in_flight.remove(&task_key);
                    }
                    Ok(value)
                }
                Err(err) => {
                    let msg = err.to_string();
                    let mut guard = inner.lock().await;
                    guard.in_flight.remove(&task_key);
                    Err(msg)
                }
            };
            let _ = tx.send(Some(result));
        });

        loop {
            if let Some(res) = rx.borrow().as_ref() {
                return res
                    .clone()
                    .map(|v| (v, false))
                    .map_err(|msg| anyhow!("{msg}"));
            }
            if rx.changed().await.is_err() {
                return Err(anyhow!("TRASSIR cached fetch failed"));
            }
        }
    }

    pub async fn invalidate(&self, key: &K) {
        let mut guard = self.inner.lock().await;
        if let Some(removed) = guard.entries.remove(key) {
            guard.total_bytes = guard.total_bytes.saturating_sub(removed.bytes);
        }
        guard.in_flight.remove(key);
    }

    pub async fn invalidate_where(&self, predicate: impl Fn(&K) -> bool) {
        let mut guard = self.inner.lock().await;
        let keys: Vec<K> = guard
            .entries
            .keys()
            .filter(|k| predicate(k))
            .cloned()
            .collect();
        for k in keys {
            if let Some(removed) = guard.entries.remove(&k) {
                guard.total_bytes = guard.total_bytes.saturating_sub(removed.bytes);
            }
        }
        let flight_keys: Vec<K> = guard
            .in_flight
            .keys()
            .filter(|k| predicate(k))
            .cloned()
            .collect();
        for k in flight_keys {
            guard.in_flight.remove(&k);
        }
    }

    #[cfg(test)]
    pub async fn stats(&self) -> CacheStats {
        let guard = self.inner.lock().await;
        CacheStats {
            hits: self.hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
            coalesced: self.coalesced.load(Ordering::Relaxed),
            entries: guard.entries.len(),
            bytes: guard.total_bytes,
        }
    }
}

fn insert_entry<K: Eq + Hash + Clone, V: Clone>(
    guard: &mut Inner<K, V>,
    key: K,
    value: V,
    bytes: usize,
    ttl: Duration,
) {
    if bytes > guard.max_bytes {
        return;
    }
    if let Some(old) = guard.entries.remove(&key) {
        guard.total_bytes = guard.total_bytes.saturating_sub(old.bytes);
    }
    let now = Instant::now();
    let expired: Vec<K> = guard
        .entries
        .iter()
        .filter(|(_, e)| e.expires_at <= now)
        .map(|(k, _)| k.clone())
        .collect();
    for k in expired {
        if let Some(old) = guard.entries.remove(&k) {
            guard.total_bytes = guard.total_bytes.saturating_sub(old.bytes);
        }
    }

    while !guard.entries.is_empty()
        && (guard.entries.len() >= guard.max_entries
            || guard.total_bytes.saturating_add(bytes) > guard.max_bytes)
    {
        let Some(victim) = guard
            .entries
            .iter()
            .min_by_key(|(_, e)| e.last_access)
            .map(|(k, _)| k.clone())
        else {
            break;
        };
        if let Some(removed) = guard.entries.remove(&victim) {
            guard.total_bytes = guard.total_bytes.saturating_sub(removed.bytes);
        }
    }

    let expires_at = now + ttl;
    guard.total_bytes = guard.total_bytes.saturating_add(bytes);
    guard.entries.insert(
        key,
        Entry {
            value,
            bytes,
            expires_at,
            last_access: now,
        },
    );
}

pub fn estimate_json_bytes(value: &Value) -> usize {
    match value {
        Value::Null => 4,
        Value::Bool(_) => 5,
        Value::Number(_) => 12,
        Value::String(s) => s.len() + 2,
        Value::Array(items) => 2 + items.iter().map(estimate_json_bytes).sum::<usize>(),
        Value::Object(map) => {
            2 + map
                .iter()
                .map(|(k, v)| k.len() + 4 + estimate_json_bytes(v))
                .sum::<usize>()
        }
    }
}

pub fn estimate_json_vec_bytes(items: &[Value]) -> usize {
    2 + items.iter().map(estimate_json_bytes).sum::<usize>()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    #[tokio::test]
    async fn singleflight_coalesces_concurrent_misses_and_survives_cancellation() {
        let cache = Arc::new(TtlCache::<String, String>::new(16, 1024 * 1024));
        let calls = Arc::new(AtomicUsize::new(0));

        let c1 = Arc::clone(&cache);
        let cnt1 = Arc::clone(&calls);
        let leader = tokio::spawn(async move {
            c1.get_or_try_load(
                "k".into(),
                Duration::from_secs(10),
                false,
                String::len,
                move || async move {
                    cnt1.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(60)).await;
                    Ok("hello".to_owned())
                },
            )
            .await
        });

        tokio::time::sleep(Duration::from_millis(10)).await;
        let c2 = Arc::clone(&cache);
        let cnt2 = Arc::clone(&calls);
        let waiter = tokio::spawn(async move {
            c2.get_or_try_load(
                "k".into(),
                Duration::from_secs(10),
                false,
                String::len,
                move || async move {
                    cnt2.fetch_add(1, Ordering::SeqCst);
                    Ok("should-not-run".to_owned())
                },
            )
            .await
        });

        // Cancel the leader future mid-flight; the waiter must still resolve cleanly.
        leader.abort();
        let (val, hit) = waiter.await.unwrap().unwrap();
        assert_eq!(val, "hello");
        assert!(hit);
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        let (cached, hit2) = cache
            .get_or_try_load(
                "k".into(),
                Duration::from_secs(10),
                false,
                String::len,
                || async { Err(anyhow!("unexpected reload")) },
            )
            .await
            .unwrap();
        assert_eq!(cached, "hello");
        assert!(hit2);
    }

    #[tokio::test]
    async fn byte_limit_evicts_lru_and_invalidate_clears_entries() {
        let cache = TtlCache::<String, Vec<u8>>::new(10, 1200);
        for i in 0..3 {
            let key = format!("k{i}");
            cache
                .get_or_try_load(
                    key,
                    Duration::from_secs(60),
                    false,
                    Vec::len,
                    move || async { Ok(vec![0u8; 500]) },
                )
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        let stats = cache.stats().await;
        assert!(stats.bytes <= 1200);
        assert_eq!(stats.entries, 2);
        cache.invalidate_where(|k| k.starts_with("k")).await;
        assert_eq!(cache.stats().await.entries, 0);
    }
}
