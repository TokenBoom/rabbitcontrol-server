use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use dashmap::DashMap;
use redis::aio::{ConnectionManager, ConnectionManagerConfig};
use redis::AsyncCommands;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::warn;
use uuid::Uuid;

use crate::store::{SettingsStore, StoreError};

const REDIS_ONLINE_PREFIX: &str = "rc:online:";
const REDIS_ONLINE_ZSET: &str = "rc:online_zset";
const REDIS_UDP_PREFIX: &str = "rc:udp:";
const REDIS_UDP4_PREFIX: &str = "rc:udp4:";
const REDIS_UDP6_PREFIX: &str = "rc:udp6:";
const REDIS_TOKEN_PREFIX: &str = "rc:token:";
const REDIS_ALLOW_REGISTRATION_KEY: &str = "rc:setting:allow_registration";
const REDIS_REVOKED_CERT_PREFIX: &str = "rc:revoked_cert:";

pub const DEFAULT_MAX_RELAY_TOKENS: usize = 16_384;
pub const DEFAULT_SETTINGS_CACHE_TTL: Duration = Duration::from_secs(60);

const REDIS_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
const REDIS_RESPONSE_TIMEOUT: Duration = Duration::from_secs(2);
const REDIS_HEALTH_CHECK_TIMEOUT: Duration = Duration::from_secs(2);
const REDIS_NUMBER_OF_RETRIES: usize = 1;

#[derive(Debug, Error)]
pub enum EphemeralError {
    #[error("redis error: {0}")]
    Redis(#[from] redis::RedisError),
    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
    #[error("invalid address stored in ephemeral backend: {0}")]
    InvalidAddress(String),
    #[error("invalid boolean stored in ephemeral backend: {0}")]
    InvalidBool(String),
    #[error("ephemeral backend timeout: {0}")]
    Timeout(&'static str),
    #[error("invalid TTL: {0}")]
    InvalidTtl(&'static str),
    #[error("relay token capacity exceeded (max {0})")]
    RelayTokenCapacityExceeded(usize),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RelayTokenRecord {
    pub session_id: String,
    pub host_id: String,
    pub client_id: String,
}

#[async_trait]
pub trait EphemeralStore: Send + Sync {
    async fn set_online(&self, device_id: &str, ttl: Duration) -> Result<(), EphemeralError>;
    async fn remove_online(&self, device_id: &str) -> Result<(), EphemeralError>;
    async fn is_online(&self, device_id: &str) -> Result<bool, EphemeralError>;
    async fn online_ids(&self) -> Result<Vec<String>, EphemeralError>;

    async fn set_public_udp(
        &self,
        device_id: &str,
        addr: SocketAddr,
        ttl: Duration,
    ) -> Result<(), EphemeralError>;
    async fn get_public_udp(&self, device_id: &str) -> Result<Option<SocketAddr>, EphemeralError>;
    async fn get_public_udp_all(&self, device_id: &str) -> Result<Vec<SocketAddr>, EphemeralError> {
        Ok(self.get_public_udp(device_id).await?.into_iter().collect())
    }

    async fn put_relay_token(
        &self,
        token: &str,
        record: RelayTokenRecord,
        ttl: Duration,
    ) -> Result<(), EphemeralError>;
    async fn take_relay_token(
        &self,
        token: &str,
    ) -> Result<Option<RelayTokenRecord>, EphemeralError>;

    async fn get_allow_registration(&self) -> Result<Option<bool>, EphemeralError> {
        Ok(None)
    }
    async fn set_allow_registration(
        &self,
        _allowed: bool,
        _ttl: Duration,
    ) -> Result<(), EphemeralError> {
        Ok(())
    }
    /// Backfill `allow_registration` ONLY if currently absent/expired in the cache (`SET NX`),
    /// preventing stale read backfills from overwriting newer concurrent writes.
    async fn set_allow_registration_if_absent(
        &self,
        _allowed: bool,
        _ttl: Duration,
    ) -> Result<(), EphemeralError> {
        Ok(())
    }
    async fn invalidate_allow_registration(&self) -> Result<(), EphemeralError> {
        Ok(())
    }

    async fn revoke_cert_serial(
        &self,
        _serial_hex: &str,
        _ttl: Duration,
    ) -> Result<(), EphemeralError> {
        Ok(())
    }
    async fn is_cert_revoked(&self, _serial_hex: &str) -> Result<bool, EphemeralError> {
        Ok(false)
    }

    /// Optional count of active (non-expired) relay tokens when cheaply available.
    async fn active_relay_token_count(&self) -> Result<Option<usize>, EphemeralError> {
        Ok(None)
    }

    fn backend_name(&self) -> &'static str;
    async fn health_check(&self) -> Result<(), EphemeralError>;
}

#[derive(Debug, Clone, Copy, Default)]
struct PublicUdpSlot {
    v4: Option<(SocketAddr, Instant)>,
    v6: Option<(SocketAddr, Instant)>,
    latest_is_v4: bool,
}

impl PublicUdpSlot {
    fn is_all_expired(&self, now: Instant) -> bool {
        self.v4.is_none_or(|(_, exp)| exp <= now) && self.v6.is_none_or(|(_, exp)| exp <= now)
    }
}

/// Default zero-dependency in-memory `EphemeralStore` backed by `DashMap` with TTL expiry.
#[derive(Debug)]
pub struct MemoryEphemeralStore {
    online: DashMap<String, Instant>,
    public_udp: DashMap<String, PublicUdpSlot>,
    relay_tokens: DashMap<String, (RelayTokenRecord, Instant)>,
    allow_registration: Mutex<Option<(bool, Instant)>>,
    revoked_certs: DashMap<String, Instant>,
    max_relay_tokens: usize,
    token_insert_lock: Mutex<()>,
}

impl Default for MemoryEphemeralStore {
    fn default() -> Self {
        Self::with_max_relay_tokens(DEFAULT_MAX_RELAY_TOKENS)
    }
}

impl MemoryEphemeralStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_max_relay_tokens(max_relay_tokens: usize) -> Self {
        Self {
            online: DashMap::new(),
            public_udp: DashMap::new(),
            relay_tokens: DashMap::new(),
            allow_registration: Mutex::new(None),
            revoked_certs: DashMap::new(),
            max_relay_tokens,
            token_insert_lock: Mutex::new(()),
        }
    }

    pub fn max_relay_tokens(&self) -> usize {
        self.max_relay_tokens
    }

    fn compute_expiry(ttl: Duration) -> Result<Option<Instant>, EphemeralError> {
        if ttl.is_zero() {
            return Ok(None);
        }
        Instant::now()
            .checked_add(ttl)
            .map(Some)
            .ok_or(EphemeralError::InvalidTtl("TTL overflows monotonic clock"))
    }

    /// Purge all expired entries across online devices, UDP endpoints, relay tokens,
    /// settings cache, and certificate revocations.
    pub fn cleanup_expired(&self) {
        let now = Instant::now();
        self.online.retain(|_, exp| *exp > now);
        self.public_udp.retain(|_, slot| {
            if slot.v4.is_some_and(|(_, exp)| exp <= now) {
                slot.v4 = None;
            }
            if slot.v6.is_some_and(|(_, exp)| exp <= now) {
                slot.v6 = None;
            }
            slot.v4.is_some() || slot.v6.is_some()
        });
        self.relay_tokens.retain(|_, (_, exp)| *exp > now);
        self.revoked_certs.retain(|_, exp| *exp > now);
        let mut reg = self
            .allow_registration
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some((_, exp)) = *reg {
            if exp <= now {
                *reg = None;
            }
        }
    }

    /// Spawn a background task that periodically removes expired entries.
    ///
    /// Holds only a `Weak` reference so dropping the last `Arc<MemoryEphemeralStore>`
    /// causes the task to terminate automatically without leaking.
    pub fn spawn_cleanup_task(self: &Arc<Self>, interval: Duration) -> JoinHandle<()> {
        let weak = Arc::downgrade(self);
        let interval = interval.max(Duration::from_millis(1));
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                ticker.tick().await;
                let Some(store) = weak.upgrade() else {
                    break;
                };
                store.cleanup_expired();
            }
        })
    }

    /// Spawn a background cleanup task that exits on either shutdown signal or when the
    /// store's last strong `Arc` is dropped.
    pub fn spawn_cleanup_task_with_shutdown(
        self: &Arc<Self>,
        interval: Duration,
        mut shutdown: watch::Receiver<bool>,
    ) -> JoinHandle<()> {
        let weak = Arc::downgrade(self);
        let interval = interval.max(Duration::from_millis(1));
        tokio::spawn(async move {
            if *shutdown.borrow() {
                return;
            }
            let mut ticker = tokio::time::interval(interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    biased;
                    res = shutdown.changed() => {
                        if res.is_err() || *shutdown.borrow() {
                            break;
                        }
                    }
                    _ = ticker.tick() => {
                        let Some(store) = weak.upgrade() else {
                            break;
                        };
                        store.cleanup_expired();
                    }
                }
            }
        })
    }

    /// Current non-expired relay token count (useful for stats/tests).
    pub fn active_token_count(&self) -> usize {
        let now = Instant::now();
        self.relay_tokens
            .iter()
            .filter(|entry| entry.value().1 > now)
            .count()
    }
}

#[async_trait]
impl EphemeralStore for MemoryEphemeralStore {
    async fn set_online(&self, device_id: &str, ttl: Duration) -> Result<(), EphemeralError> {
        let Some(expires_at) = Self::compute_expiry(ttl)? else {
            self.online.remove(device_id);
            return Ok(());
        };
        self.online.insert(device_id.to_string(), expires_at);
        Ok(())
    }

    async fn remove_online(&self, device_id: &str) -> Result<(), EphemeralError> {
        self.online.remove(device_id);
        Ok(())
    }

    async fn is_online(&self, device_id: &str) -> Result<bool, EphemeralError> {
        let now = Instant::now();
        let expired = match self.online.get(device_id) {
            Some(entry) if *entry.value() > now => return Ok(true),
            Some(_) => true,
            None => false,
        };
        if expired {
            self.online.remove_if(device_id, |_, exp| *exp <= now);
        }
        Ok(false)
    }

    async fn online_ids(&self) -> Result<Vec<String>, EphemeralError> {
        let now = Instant::now();
        let mut ids = Vec::new();
        let mut stale = Vec::new();
        for entry in self.online.iter() {
            if *entry.value() > now {
                ids.push(entry.key().clone());
            } else {
                stale.push(entry.key().clone());
            }
        }
        for key in stale {
            self.online.remove_if(&key, |_, exp| *exp <= now);
        }
        ids.sort();
        Ok(ids)
    }

    async fn set_public_udp(
        &self,
        device_id: &str,
        addr: SocketAddr,
        ttl: Duration,
    ) -> Result<(), EphemeralError> {
        let addr = SocketAddr::new(addr.ip().to_canonical(), addr.port());
        let Some(expires_at) = Self::compute_expiry(ttl)? else {
            let mut should_remove = false;
            if let Some(mut slot) = self.public_udp.get_mut(device_id) {
                if addr.is_ipv4() {
                    slot.v4 = None;
                    slot.latest_is_v4 = false;
                } else {
                    slot.v6 = None;
                    slot.latest_is_v4 = true;
                }
                should_remove = slot.v4.is_none() && slot.v6.is_none();
            }
            if should_remove {
                self.public_udp
                    .remove_if(device_id, |_, slot| slot.v4.is_none() && slot.v6.is_none());
            }
            return Ok(());
        };
        self.public_udp
            .entry(device_id.to_string())
            .and_modify(|slot| {
                if addr.is_ipv4() {
                    slot.v4 = Some((addr, expires_at));
                    slot.latest_is_v4 = true;
                } else {
                    slot.v6 = Some((addr, expires_at));
                    slot.latest_is_v4 = false;
                }
            })
            .or_insert_with(|| {
                if addr.is_ipv4() {
                    PublicUdpSlot {
                        v4: Some((addr, expires_at)),
                        v6: None,
                        latest_is_v4: true,
                    }
                } else {
                    PublicUdpSlot {
                        v4: None,
                        v6: Some((addr, expires_at)),
                        latest_is_v4: false,
                    }
                }
            });
        Ok(())
    }

    async fn get_public_udp(&self, device_id: &str) -> Result<Option<SocketAddr>, EphemeralError> {
        let now = Instant::now();
        let (result, all_expired) = match self.public_udp.get(device_id) {
            Some(entry) => {
                let slot = *entry.value();
                let live_v4 = slot.v4.filter(|(_, exp)| *exp > now).map(|(a, _)| a);
                let live_v6 = slot.v6.filter(|(_, exp)| *exp > now).map(|(a, _)| a);
                let picked = if slot.latest_is_v4 {
                    live_v4.or(live_v6)
                } else {
                    live_v6.or(live_v4)
                };
                (picked, live_v4.is_none() && live_v6.is_none())
            }
            None => (None, false),
        };
        if all_expired {
            self.public_udp
                .remove_if(device_id, |_, slot| slot.is_all_expired(now));
        }
        Ok(result)
    }

    async fn get_public_udp_all(&self, device_id: &str) -> Result<Vec<SocketAddr>, EphemeralError> {
        let now = Instant::now();
        let (addrs, all_expired) = match self.public_udp.get(device_id) {
            Some(entry) => {
                let slot = *entry.value();
                let mut out = Vec::with_capacity(2);
                if let Some((v6, exp)) = slot.v6 {
                    if exp > now {
                        out.push(v6);
                    }
                }
                if let Some((v4, exp)) = slot.v4 {
                    if exp > now && !out.contains(&v4) {
                        out.push(v4);
                    }
                }
                let empty = out.is_empty();
                (out, empty)
            }
            None => (Vec::new(), false),
        };
        if all_expired {
            self.public_udp
                .remove_if(device_id, |_, slot| slot.is_all_expired(now));
        }
        Ok(addrs)
    }

    async fn put_relay_token(
        &self,
        token: &str,
        record: RelayTokenRecord,
        ttl: Duration,
    ) -> Result<(), EphemeralError> {
        let Some(expires_at) = Self::compute_expiry(ttl)? else {
            self.relay_tokens.remove(token);
            return Ok(());
        };
        let _guard = self
            .token_insert_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if !self.relay_tokens.contains_key(token)
            && self.relay_tokens.len() >= self.max_relay_tokens
        {
            let now = Instant::now();
            self.relay_tokens.retain(|_, (_, exp)| *exp > now);
            if self.relay_tokens.len() >= self.max_relay_tokens {
                return Err(EphemeralError::RelayTokenCapacityExceeded(
                    self.max_relay_tokens,
                ));
            }
        }
        self.relay_tokens
            .insert(token.to_string(), (record, expires_at));
        Ok(())
    }

    async fn take_relay_token(
        &self,
        token: &str,
    ) -> Result<Option<RelayTokenRecord>, EphemeralError> {
        let now = Instant::now();
        match self.relay_tokens.remove(token) {
            Some((_, (record, exp))) if exp > now => Ok(Some(record)),
            _ => Ok(None),
        }
    }

    async fn get_allow_registration(&self) -> Result<Option<bool>, EphemeralError> {
        let now = Instant::now();
        let mut guard = self
            .allow_registration
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        match *guard {
            Some((val, exp)) if exp > now => Ok(Some(val)),
            Some(_) => {
                *guard = None;
                Ok(None)
            }
            None => Ok(None),
        }
    }

    async fn set_allow_registration(
        &self,
        allowed: bool,
        ttl: Duration,
    ) -> Result<(), EphemeralError> {
        let Some(expires_at) = Self::compute_expiry(ttl)? else {
            return self.invalidate_allow_registration().await;
        };
        let mut guard = self
            .allow_registration
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        *guard = Some((allowed, expires_at));
        Ok(())
    }

    async fn set_allow_registration_if_absent(
        &self,
        allowed: bool,
        ttl: Duration,
    ) -> Result<(), EphemeralError> {
        let Some(expires_at) = Self::compute_expiry(ttl)? else {
            return Ok(());
        };
        let now = Instant::now();
        let mut guard = self
            .allow_registration
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        match *guard {
            Some((_, exp)) if exp > now => Ok(()),
            _ => {
                *guard = Some((allowed, expires_at));
                Ok(())
            }
        }
    }

    async fn invalidate_allow_registration(&self) -> Result<(), EphemeralError> {
        let mut guard = self
            .allow_registration
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        *guard = None;
        Ok(())
    }

    async fn revoke_cert_serial(
        &self,
        serial_hex: &str,
        ttl: Duration,
    ) -> Result<(), EphemeralError> {
        let key = serial_hex.trim().to_ascii_lowercase();
        let Some(expires_at) = Self::compute_expiry(ttl)? else {
            self.revoked_certs.remove(&key);
            return Ok(());
        };
        self.revoked_certs.insert(key, expires_at);
        Ok(())
    }

    async fn is_cert_revoked(&self, serial_hex: &str) -> Result<bool, EphemeralError> {
        let key = serial_hex.trim().to_ascii_lowercase();
        let now = Instant::now();
        let expired = match self.revoked_certs.get(&key) {
            Some(entry) if *entry.value() > now => return Ok(true),
            Some(_) => true,
            None => false,
        };
        if expired {
            self.revoked_certs.remove_if(&key, |_, exp| *exp <= now);
        }
        Ok(false)
    }

    async fn active_relay_token_count(&self) -> Result<Option<usize>, EphemeralError> {
        Ok(Some(self.active_token_count()))
    }

    fn backend_name(&self) -> &'static str {
        "memory"
    }

    async fn health_check(&self) -> Result<(), EphemeralError> {
        Ok(())
    }
}

/// Optional Redis-backed `EphemeralStore` enabled when `--redis-url` / `REDIS_URL` is configured.
#[derive(Clone)]
pub struct RedisEphemeralStore {
    conn: ConnectionManager,
}

impl RedisEphemeralStore {
    pub async fn connect(redis_url: &str) -> Result<Self, EphemeralError> {
        let client = redis::Client::open(redis_url)?;
        let config = ConnectionManagerConfig::new()
            .set_connection_timeout(REDIS_CONNECT_TIMEOUT)
            .set_response_timeout(REDIS_RESPONSE_TIMEOUT)
            .set_number_of_retries(REDIS_NUMBER_OF_RETRIES);
        let conn = ConnectionManager::new_with_config(client, config).await?;
        let store = Self { conn };
        store.health_check().await?;
        Ok(store)
    }

    fn ttl_millis(ttl: Duration) -> Result<Option<u64>, EphemeralError> {
        if ttl.is_zero() {
            return Ok(None);
        }
        let raw_ms = ttl.as_millis().max(1);
        let ms = u64::try_from(raw_ms)
            .ok()
            .filter(|&m| m <= i64::MAX as u64)
            .ok_or(EphemeralError::InvalidTtl(
                "TTL exceeds Redis millisecond range",
            ))?;
        Ok(Some(ms))
    }

    fn now_unix_ms() -> i64 {
        let ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis();
        i64::try_from(ms).unwrap_or(i64::MAX)
    }
}

#[async_trait]
impl EphemeralStore for RedisEphemeralStore {
    async fn set_online(&self, device_id: &str, ttl: Duration) -> Result<(), EphemeralError> {
        let Some(ttl_ms) = Self::ttl_millis(ttl)? else {
            return self.remove_online(device_id).await;
        };
        let mut conn = self.conn.clone();
        let key = format!("{REDIS_ONLINE_PREFIX}{device_id}");
        let expiry_ms =
            Self::now_unix_ms().saturating_add(i64::try_from(ttl_ms).unwrap_or(i64::MAX));
        let mut pipe = redis::pipe();
        pipe.atomic()
            .cmd("SET")
            .arg(&key)
            .arg("1")
            .arg("PX")
            .arg(ttl_ms)
            .ignore()
            .cmd("ZADD")
            .arg(REDIS_ONLINE_ZSET)
            .arg(expiry_ms as f64)
            .arg(device_id)
            .ignore();
        let _: () = pipe.query_async(&mut conn).await?;
        Ok(())
    }

    async fn remove_online(&self, device_id: &str) -> Result<(), EphemeralError> {
        let mut conn = self.conn.clone();
        let key = format!("{REDIS_ONLINE_PREFIX}{device_id}");
        let mut pipe = redis::pipe();
        pipe.atomic()
            .cmd("DEL")
            .arg(&key)
            .ignore()
            .cmd("ZREM")
            .arg(REDIS_ONLINE_ZSET)
            .arg(device_id)
            .ignore();
        let _: () = pipe.query_async(&mut conn).await?;
        Ok(())
    }

    async fn is_online(&self, device_id: &str) -> Result<bool, EphemeralError> {
        let mut conn = self.conn.clone();
        let key = format!("{REDIS_ONLINE_PREFIX}{device_id}");
        let exists: bool = conn.exists(key).await?;
        Ok(exists)
    }

    async fn online_ids(&self) -> Result<Vec<String>, EphemeralError> {
        let mut conn = self.conn.clone();
        let now_ms = Self::now_unix_ms();
        let min_exclusive = format!("({now_ms}");
        let mut pipe = redis::pipe();
        pipe.atomic()
            .cmd("ZREMRANGEBYSCORE")
            .arg(REDIS_ONLINE_ZSET)
            .arg("-inf")
            .arg(now_ms)
            .ignore()
            .cmd("ZRANGEBYSCORE")
            .arg(REDIS_ONLINE_ZSET)
            .arg(&min_exclusive)
            .arg("+inf");
        let (mut ids,): (Vec<String>,) = pipe.query_async(&mut conn).await?;
        ids.sort();
        ids.dedup();
        Ok(ids)
    }

    async fn set_public_udp(
        &self,
        device_id: &str,
        addr: SocketAddr,
        ttl: Duration,
    ) -> Result<(), EphemeralError> {
        let addr = SocketAddr::new(addr.ip().to_canonical(), addr.port());
        let mut conn = self.conn.clone();
        let key = format!("{REDIS_UDP_PREFIX}{device_id}");
        let family_key = if addr.is_ipv4() {
            format!("{REDIS_UDP4_PREFIX}{device_id}")
        } else {
            format!("{REDIS_UDP6_PREFIX}{device_id}")
        };
        let Some(ttl_ms) = Self::ttl_millis(ttl)? else {
            const DELETE_UDP_FAMILY_SCRIPT: &str = r#"
                redis.call('DEL', KEYS[2])
                local cur = redis.call('GET', KEYS[1])
                if cur then
                    local cur_is_v6 = (string.sub(cur, 1, 1) == '[') and (string.find(string.lower(cur), '^%[::ffff:') == nil)
                    local del_is_v6 = (ARGV[1] == 'v6')
                    if cur_is_v6 == del_is_v6 then
                        redis.call('DEL', KEYS[1])
                    end
                end
                return 1
            "#;
            let family_tag = if addr.is_ipv4() { "v4" } else { "v6" };
            let _: i32 = redis::Script::new(DELETE_UDP_FAMILY_SCRIPT)
                .key(&key)
                .key(&family_key)
                .arg(family_tag)
                .invoke_async(&mut conn)
                .await?;
            return Ok(());
        };
        let addr_str = addr.to_string();
        let mut pipe = redis::pipe();
        pipe.atomic()
            .cmd("SET")
            .arg(&key)
            .arg(&addr_str)
            .arg("PX")
            .arg(ttl_ms)
            .ignore()
            .cmd("SET")
            .arg(&family_key)
            .arg(&addr_str)
            .arg("PX")
            .arg(ttl_ms)
            .ignore();
        let _: () = pipe.query_async(&mut conn).await?;
        Ok(())
    }

    async fn get_public_udp(&self, device_id: &str) -> Result<Option<SocketAddr>, EphemeralError> {
        let mut conn = self.conn.clone();
        let key_compat = format!("{REDIS_UDP_PREFIX}{device_id}");
        let key4 = format!("{REDIS_UDP4_PREFIX}{device_id}");
        let key6 = format!("{REDIS_UDP6_PREFIX}{device_id}");
        let vals: Vec<Option<String>> = redis::cmd("MGET")
            .arg(&key_compat)
            .arg(&key4)
            .arg(&key6)
            .query_async(&mut conn)
            .await?;
        if let Some(raw) = vals.into_iter().flatten().next() {
            let addr = raw
                .parse::<SocketAddr>()
                .map_err(|_| EphemeralError::InvalidAddress(raw))?;
            return Ok(Some(SocketAddr::new(addr.ip().to_canonical(), addr.port())));
        }
        Ok(None)
    }

    async fn get_public_udp_all(&self, device_id: &str) -> Result<Vec<SocketAddr>, EphemeralError> {
        let mut conn = self.conn.clone();
        let key6 = format!("{REDIS_UDP6_PREFIX}{device_id}");
        let key4 = format!("{REDIS_UDP4_PREFIX}{device_id}");
        let key_compat = format!("{REDIS_UDP_PREFIX}{device_id}");
        let vals: Vec<Option<String>> = redis::cmd("MGET")
            .arg(&key6)
            .arg(&key4)
            .arg(&key_compat)
            .query_async(&mut conn)
            .await?;
        let mut v6_opt: Option<SocketAddr> = None;
        let mut v4_opt: Option<SocketAddr> = None;
        for raw in vals.into_iter().flatten() {
            let parsed = raw
                .parse::<SocketAddr>()
                .map_err(|_| EphemeralError::InvalidAddress(raw))?;
            let canon = SocketAddr::new(parsed.ip().to_canonical(), parsed.port());
            if canon.is_ipv6() {
                if v6_opt.is_none() {
                    v6_opt = Some(canon);
                }
            } else if v4_opt.is_none() {
                v4_opt = Some(canon);
            }
        }
        let mut addrs = Vec::with_capacity(2);
        if let Some(v6) = v6_opt {
            addrs.push(v6);
        }
        if let Some(v4) = v4_opt {
            addrs.push(v4);
        }
        Ok(addrs)
    }

    async fn put_relay_token(
        &self,
        token: &str,
        record: RelayTokenRecord,
        ttl: Duration,
    ) -> Result<(), EphemeralError> {
        let mut conn = self.conn.clone();
        let key = format!("{REDIS_TOKEN_PREFIX}{token}");
        let Some(ttl_ms) = Self::ttl_millis(ttl)? else {
            let _: () = conn.del(&key).await?;
            return Ok(());
        };
        let payload = serde_json::to_string(&record)?;
        let _: () = redis::cmd("SET")
            .arg(&key)
            .arg(payload)
            .arg("PX")
            .arg(ttl_ms)
            .query_async(&mut conn)
            .await?;
        Ok(())
    }

    async fn take_relay_token(
        &self,
        token: &str,
    ) -> Result<Option<RelayTokenRecord>, EphemeralError> {
        let mut conn = self.conn.clone();
        let key = format!("{REDIS_TOKEN_PREFIX}{token}");
        let raw: Option<String> = redis::cmd("GETDEL")
            .arg(&key)
            .query_async(&mut conn)
            .await?;
        match raw {
            Some(json) => Ok(Some(serde_json::from_str(&json)?)),
            None => Ok(None),
        }
    }

    async fn get_allow_registration(&self) -> Result<Option<bool>, EphemeralError> {
        let mut conn = self.conn.clone();
        let val: Option<String> = conn.get(REDIS_ALLOW_REGISTRATION_KEY).await?;
        match val.as_deref() {
            Some("true") | Some("1") => Ok(Some(true)),
            Some("false") | Some("0") => Ok(Some(false)),
            Some(other) => Err(EphemeralError::InvalidBool(other.to_string())),
            None => Ok(None),
        }
    }

    async fn set_allow_registration(
        &self,
        allowed: bool,
        ttl: Duration,
    ) -> Result<(), EphemeralError> {
        let Some(ttl_ms) = Self::ttl_millis(ttl)? else {
            return self.invalidate_allow_registration().await;
        };
        let mut conn = self.conn.clone();
        let payload = if allowed { "true" } else { "false" };
        let _: () = redis::cmd("SET")
            .arg(REDIS_ALLOW_REGISTRATION_KEY)
            .arg(payload)
            .arg("PX")
            .arg(ttl_ms)
            .query_async(&mut conn)
            .await?;
        Ok(())
    }

    async fn set_allow_registration_if_absent(
        &self,
        allowed: bool,
        ttl: Duration,
    ) -> Result<(), EphemeralError> {
        let Some(ttl_ms) = Self::ttl_millis(ttl)? else {
            return Ok(());
        };
        let mut conn = self.conn.clone();
        let payload = if allowed { "true" } else { "false" };
        let _: Option<String> = redis::cmd("SET")
            .arg(REDIS_ALLOW_REGISTRATION_KEY)
            .arg(payload)
            .arg("NX")
            .arg("PX")
            .arg(ttl_ms)
            .query_async(&mut conn)
            .await?;
        Ok(())
    }

    async fn invalidate_allow_registration(&self) -> Result<(), EphemeralError> {
        let mut conn = self.conn.clone();
        let _: () = conn.del(REDIS_ALLOW_REGISTRATION_KEY).await?;
        Ok(())
    }

    async fn revoke_cert_serial(
        &self,
        serial_hex: &str,
        ttl: Duration,
    ) -> Result<(), EphemeralError> {
        let mut conn = self.conn.clone();
        let serial = serial_hex.trim().to_ascii_lowercase();
        let key = format!("{REDIS_REVOKED_CERT_PREFIX}{serial}");
        let Some(ttl_ms) = Self::ttl_millis(ttl)? else {
            let _: () = conn.del(&key).await?;
            return Ok(());
        };
        let _: () = redis::cmd("SET")
            .arg(&key)
            .arg("1")
            .arg("PX")
            .arg(ttl_ms)
            .query_async(&mut conn)
            .await?;
        Ok(())
    }

    async fn is_cert_revoked(&self, serial_hex: &str) -> Result<bool, EphemeralError> {
        let mut conn = self.conn.clone();
        let serial = serial_hex.trim().to_ascii_lowercase();
        let key = format!("{REDIS_REVOKED_CERT_PREFIX}{serial}");
        let exists: bool = conn.exists(key).await?;
        Ok(exists)
    }

    fn backend_name(&self) -> &'static str {
        "redis"
    }

    async fn health_check(&self) -> Result<(), EphemeralError> {
        let mut conn = self.conn.clone();
        let cmd = redis::cmd("PING");
        tokio::time::timeout(
            REDIS_HEALTH_CHECK_TIMEOUT,
            cmd.query_async::<String>(&mut conn),
        )
        .await
        .map_err(|_| EphemeralError::Timeout("redis health_check timed out"))??;
        Ok(())
    }
}

/// Write-through / read-through cache helper for persistent settings backed by `SettingsStore`
/// and cached in `EphemeralStore` (Redis or Memory).
#[derive(Clone)]
pub struct SettingsCache {
    store: Arc<dyn SettingsStore>,
    ephemeral: Arc<dyn EphemeralStore>,
    ttl: Duration,
    write_epoch: Arc<std::sync::atomic::AtomicU64>,
    write_lock: Arc<tokio::sync::Mutex<()>>,
}

impl SettingsCache {
    pub fn new(store: Arc<dyn SettingsStore>, ephemeral: Arc<dyn EphemeralStore>) -> Self {
        Self::with_ttl(store, ephemeral, DEFAULT_SETTINGS_CACHE_TTL)
    }

    pub fn with_ttl(
        store: Arc<dyn SettingsStore>,
        ephemeral: Arc<dyn EphemeralStore>,
        ttl: Duration,
    ) -> Self {
        Self {
            store,
            ephemeral,
            ttl,
            write_epoch: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            write_lock: Arc::new(tokio::sync::Mutex::new(())),
        }
    }

    pub fn ttl(&self) -> Duration {
        self.ttl
    }

    pub async fn get_allow_registration(&self) -> Result<bool, StoreError> {
        match self.ephemeral.get_allow_registration().await {
            Ok(Some(cached)) => return Ok(cached),
            Ok(None) => {}
            Err(err) => {
                warn!(error = %err, "ephemeral allow_registration cache read failed; falling back to database");
            }
        }

        let epoch_before = self.write_epoch.load(std::sync::atomic::Ordering::Acquire);
        let allowed = self.store.get_allow_registration().await?;
        if self.write_epoch.load(std::sync::atomic::Ordering::Acquire) == epoch_before {
            if let Err(err) = self
                .ephemeral
                .set_allow_registration_if_absent(allowed, self.ttl)
                .await
            {
                warn!(error = %err, "failed to backfill allow_registration cache");
            }
        }
        Ok(allowed)
    }

    pub async fn get_allow_registration_with_meta(
        &self,
    ) -> Result<(bool, Option<chrono::DateTime<chrono::Utc>>), StoreError> {
        let (allowed, updated_at) = self.store.get_allow_registration_with_meta().await?;
        if let Err(err) = self
            .ephemeral
            .set_allow_registration_if_absent(allowed, self.ttl)
            .await
        {
            warn!(error = %err, "failed to backfill allow_registration cache");
        }
        Ok((allowed, updated_at))
    }

    pub async fn set_allow_registration(
        &self,
        allowed: bool,
        updated_by: Option<Uuid>,
    ) -> Result<(), StoreError> {
        let _guard = self.write_lock.lock().await;
        self.write_epoch
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        self.store
            .set_allow_registration(allowed, updated_by)
            .await?;
        self.write_epoch
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        if let Err(err) = self
            .ephemeral
            .set_allow_registration(allowed, self.ttl)
            .await
        {
            warn!(error = %err, "failed to update allow_registration cache; invalidating");
            if let Err(inv_err) = self.ephemeral.invalidate_allow_registration().await {
                return Err(StoreError::Cache(format!(
                    "failed to update ({err}) and invalidate ({inv_err}) allow_registration cache"
                )));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "ephemeral_tests.rs"]
mod tests;
