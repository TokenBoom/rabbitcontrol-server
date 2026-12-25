use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Instant;

use chrono::{DateTime, Utc};
use tokio::sync::{mpsc, watch};
use uuid::Uuid;

use super::codec_udp::{
    normalize_nat_filtering, normalize_nat_port_delta, normalize_nat_port_range, normalize_nat_type,
};
use super::hub::SignalHub;
use super::types::{ActiveControllerSummary, SignalMsg, UDP_PROBE_TOKEN_LEN};

pub(super) const DEVICE_LOCK_STRIPES: usize = 64;

pub(super) fn device_lock_index(device_id: &str) -> usize {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in device_id.as_bytes() {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    (hash as usize) % DEVICE_LOCK_STRIPES
}

#[derive(Clone)]
pub(super) struct SignalShutdown {
    cancelled: Arc<AtomicBool>,
    tx: Arc<watch::Sender<bool>>,
}

impl SignalShutdown {
    pub(super) fn new() -> Self {
        let (tx, _rx) = watch::channel(false);
        Self {
            cancelled: Arc::new(AtomicBool::new(false)),
            tx: Arc::new(tx),
        }
    }

    pub(super) fn cancel(&self) {
        if !self.cancelled.swap(true, Ordering::AcqRel) {
            let _ = self.tx.send(true);
        }
    }

    pub(super) fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }

    pub(super) async fn cancelled(&self) {
        let mut rx = self.tx.subscribe();
        if *rx.borrow_and_update() || self.is_cancelled() {
            return;
        }
        while rx.changed().await.is_ok() {
            if *rx.borrow_and_update() || self.is_cancelled() {
                return;
            }
        }
    }
}

pub(super) async fn wait_external_shutdown(rx: &mut Option<watch::Receiver<bool>>) {
    let Some(rx) = rx.as_mut() else {
        std::future::pending::<()>().await;
        return;
    };
    if *rx.borrow_and_update() {
        return;
    }
    while rx.changed().await.is_ok() {
        if *rx.borrow_and_update() {
            return;
        }
    }
}

pub(super) struct SignalTaskGuard {
    hub: Arc<SignalHub>,
}

impl SignalTaskGuard {
    pub(super) fn enter(hub: Arc<SignalHub>) -> Self {
        hub.in_flight_tasks.fetch_add(1, Ordering::AcqRel);
        Self { hub }
    }
}

impl Drop for SignalTaskGuard {
    fn drop(&mut self) {
        if self.hub.in_flight_tasks.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.hub.tasks_drained.notify_waiters();
        }
    }
}

#[derive(Debug, Clone)]
pub(super) struct PeerCancel {
    tx: Arc<watch::Sender<Option<String>>>,
}

impl PeerCancel {
    pub(super) fn new() -> Self {
        let (tx, _rx) = watch::channel(None);
        Self { tx: Arc::new(tx) }
    }

    pub(super) fn kick(&self, reason: impl Into<String>) {
        let reason = reason.into();
        self.tx.send_if_modified(|current| {
            if current.is_some() {
                false
            } else {
                *current = Some(reason);
                true
            }
        });
    }

    pub(super) fn is_kicked(&self) -> bool {
        self.tx.borrow().is_some()
    }

    pub(super) fn kick_reason(&self) -> Option<String> {
        self.tx.borrow().clone()
    }

    pub(super) fn subscribe(&self) -> watch::Receiver<Option<String>> {
        self.tx.subscribe()
    }
}

pub(super) async fn wait_kicked(rx: &mut watch::Receiver<Option<String>>) -> String {
    if let Some(reason) = rx.borrow_and_update().clone() {
        return reason;
    }
    while rx.changed().await.is_ok() {
        if let Some(reason) = rx.borrow_and_update().clone() {
            return reason;
        }
    }
    "disconnected".to_string()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum EnqueueError {
    FrameTooLarge,
    Full,
    Closed,
}

pub(super) struct DeviceStatusBroadcast<'a> {
    pub(super) owner_user_id: Option<Uuid>,
    pub(super) device_id: &'a str,
    pub(super) online: bool,
    pub(super) hostname: &'a str,
    pub(super) alias: &'a str,
    pub(super) os: &'a str,
    pub(super) app_version: &'a str,
    pub(super) arch: &'a str,
    pub(super) cpu_model: &'a str,
    pub(super) mac_address: &'a str,
    pub(super) total_memory_mb: u64,
    pub(super) os_version: &'a str,
    pub(super) gpu_model: &'a str,
    pub(super) allow_remote_assist: bool,
    pub(super) allow_remote_control: bool,
    pub(super) wol_capable: bool,
    pub(super) power_control_capable: bool,
}

pub(super) struct OwnedDeviceStatus {
    pub(super) owner_user_id: Option<Uuid>,
    pub(super) hostname: String,
    pub(super) alias: String,
    pub(super) os: String,
    pub(super) app_version: String,
    pub(super) arch: String,
    pub(super) cpu_model: String,
    pub(super) mac_address: String,
    pub(super) total_memory_mb: u64,
    pub(super) os_version: String,
    pub(super) gpu_model: String,
    pub(super) allow_remote_assist: bool,
    pub(super) allow_remote_control: bool,
    pub(super) wol_capable: bool,
    pub(super) power_control_capable: bool,
}

impl OwnedDeviceStatus {
    pub(super) fn as_broadcast<'a>(
        &'a self,
        device_id: &'a str,
        online: bool,
    ) -> DeviceStatusBroadcast<'a> {
        DeviceStatusBroadcast {
            owner_user_id: self.owner_user_id,
            device_id,
            online,
            hostname: &self.hostname,
            alias: &self.alias,
            os: &self.os,
            app_version: &self.app_version,
            arch: &self.arch,
            cpu_model: &self.cpu_model,
            mac_address: &self.mac_address,
            total_memory_mb: self.total_memory_mb,
            os_version: &self.os_version,
            gpu_model: &self.gpu_model,
            allow_remote_assist: self.allow_remote_assist,
            allow_remote_control: self.allow_remote_control,
            wol_capable: self.wol_capable,
            power_control_capable: online && self.power_control_capable,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PendingPowerPhase {
    AwaitingAck,
    Scheduled,
}

#[derive(Debug, Clone)]
pub(super) struct PendingPowerAction {
    pub(super) requester_device_id: String,
    pub(super) requester_conn_id: u64,
    pub(super) target_device_id: String,
    pub(super) target_conn_id: u64,
    pub(super) owner_user_id: Uuid,
    pub(super) phase: PendingPowerPhase,
    pub(super) cancel_requested: bool,
    pub(super) expires_at: Instant,
}

#[derive(Debug, Clone)]
pub(super) struct ActivePeer {
    pub(super) conn_id: u64,
    pub(super) tx: mpsc::Sender<SignalMsg>,
    pub(super) cancel: PeerCancel,
    pub(super) lan_addrs: Vec<String>,
    pub(super) remote_addr: SocketAddr,
    pub(super) connected_at: DateTime<Utc>,
    pub(super) owner_user_id: Option<Uuid>,
    pub(super) device_pubkey: String,
    pub(super) allow_remote_assist: bool,
    pub(super) allow_remote_control: bool,
    pub(super) wol_capable: bool,
    pub(super) power_control_capable: bool,
    pub(super) hostname: String,
    pub(super) alias: String,
    pub(super) os: String,
    pub(super) app_version: String,
    pub(super) arch: String,
    pub(super) cpu_model: String,
    pub(super) mac_address: String,
    pub(super) total_memory_mb: u64,
    pub(super) os_version: String,
    pub(super) gpu_model: String,
    pub(super) udp_probe_token: Option<[u8; UDP_PROBE_TOKEN_LEN]>,
    pub(super) nat_type: Option<String>,
    pub(super) nat_port_delta: Option<i16>,
    pub(super) nat_port_range: Option<[u16; 2]>,
    pub(super) nat_filtering: Option<String>,
    pub(super) smoothed_rtt_ms: Option<u32>,
    pub(super) rcp2_v2: bool,
    pub(super) tcp_punch: bool,
    pub(super) active_controllers: Vec<ActiveControllerSummary>,
    pub(super) active_controllers_updated_at: Option<Instant>,
}

#[derive(Debug, Clone)]
pub(super) struct RecentConnectSession {
    pub(super) caller_device_id: String,
    pub(super) target_device_id: String,
    pub(super) relay_token: Option<String>,
    pub(super) created_at: Instant,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) struct PendingTcpPunchKey {
    pub(super) session_id: String,
    pub(super) nonce: String,
    pub(super) peer_lo: String,
    pub(super) peer_hi: String,
}

#[derive(Debug, Clone)]
pub(super) struct PendingTcpPunch {
    pub(super) seq: u64,
    pub(super) initiator_id: String,
    pub(super) initiator_conn_id: u64,
    pub(super) initiator_public_tcp_addrs: Vec<String>,
    pub(super) initiator_lan_tcp_addrs: Vec<String>,
    pub(super) expires_at: Instant,
}

pub(super) struct PendingTcpPunchInsert {
    pub(super) key: PendingTcpPunchKey,
    pub(super) initiator_id: String,
    pub(super) initiator_conn_id: u64,
    pub(super) public_tcp_addrs: Vec<String>,
    pub(super) lan_tcp_addrs: Vec<String>,
    pub(super) expires_at: Instant,
}

pub(super) fn canonical_tcp_punch_key(
    session_id: &str,
    nonce: Option<&str>,
    a: &str,
    b: &str,
) -> PendingTcpPunchKey {
    let (peer_lo, peer_hi) = if a <= b {
        (a.to_string(), b.to_string())
    } else {
        (b.to_string(), a.to_string())
    };
    PendingTcpPunchKey {
        session_id: session_id.to_string(),
        nonce: nonce.unwrap_or_default().to_string(),
        peer_lo,
        peer_hi,
    }
}

#[derive(Debug)]
pub(super) struct PendingTcpPunchStore {
    entries: HashMap<PendingTcpPunchKey, PendingTcpPunch>,
    by_peer: HashMap<String, Vec<PendingTcpPunchKey>>,
    fifo: VecDeque<(u64, PendingTcpPunchKey)>,
    next_seq: u64,
}

impl Default for PendingTcpPunchStore {
    fn default() -> Self {
        Self::new()
    }
}

impl PendingTcpPunchStore {
    pub(super) fn new() -> Self {
        Self {
            entries: HashMap::new(),
            by_peer: HashMap::new(),
            fifo: VecDeque::new(),
            next_seq: 1,
        }
    }

    pub(super) fn len(&self) -> usize {
        self.entries.len()
    }

    fn alloc_seq(&mut self) -> u64 {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        seq
    }

    fn unindex_peer(&mut self, peer_id: &str, key: &PendingTcpPunchKey) {
        let remove_bucket = if let Some(keys) = self.by_peer.get_mut(peer_id) {
            if let Some(pos) = keys.iter().position(|k| k == key) {
                keys.swap_remove(pos);
            }
            keys.is_empty()
        } else {
            false
        };
        if remove_bucket {
            self.by_peer.remove(peer_id);
        }
    }

    fn remove_inner(&mut self, key: &PendingTcpPunchKey) -> Option<PendingTcpPunch> {
        let removed = self.entries.remove(key)?;
        self.unindex_peer(&key.peer_lo, key);
        if key.peer_hi != key.peer_lo {
            self.unindex_peer(&key.peer_hi, key);
        }
        Some(removed)
    }

    fn maybe_compact_fifo(&mut self) {
        while let Some((seq, key)) = self.fifo.front() {
            if self.entries.get(key).is_some_and(|e| e.seq == *seq) {
                break;
            }
            self.fifo.pop_front();
        }
        let threshold = self.entries.len().saturating_mul(2).max(256);
        if self.fifo.len() > threshold {
            self.fifo
                .retain(|(seq, key)| self.entries.get(key).is_some_and(|e| e.seq == *seq));
        }
    }

    fn sweep_expired_and_evict_to_capacity(&mut self, max_entries: usize, now: Instant) {
        while let Some((seq, key)) = self.fifo.front() {
            match self.entries.get(key) {
                None => {
                    self.fifo.pop_front();
                }
                Some(entry) if entry.seq != *seq => {
                    self.fifo.pop_front();
                }
                Some(entry) if entry.expires_at <= now => {
                    let (_, expired_key) = self.fifo.pop_front().expect("front checked");
                    self.remove_inner(&expired_key);
                }
                Some(_) => break,
            }
        }
        while self.entries.len() >= max_entries {
            let Some((seq, key)) = self.fifo.pop_front() else {
                let Some(fallback_key) = self.entries.keys().next().cloned() else {
                    break;
                };
                self.remove_inner(&fallback_key);
                continue;
            };
            if self.entries.get(&key).is_some_and(|e| e.seq == seq) {
                self.remove_inner(&key);
            }
        }
    }

    pub(super) fn get_live(
        &mut self,
        key: &PendingTcpPunchKey,
        now: Instant,
    ) -> Option<&PendingTcpPunch> {
        let expired = self
            .entries
            .get(key)
            .is_some_and(|entry| entry.expires_at <= now);
        if expired {
            self.remove(key);
            return None;
        }
        self.entries.get(key)
    }

    pub(super) fn remove(&mut self, key: &PendingTcpPunchKey) -> Option<PendingTcpPunch> {
        let removed = self.remove_inner(key)?;
        self.maybe_compact_fifo();
        Some(removed)
    }

    pub(super) fn refresh_in_place(
        &mut self,
        key: &PendingTcpPunchKey,
        public_tcp_addrs: Vec<String>,
        lan_tcp_addrs: Vec<String>,
        expires_at: Instant,
    ) -> bool {
        let Some(entry) = self.entries.get_mut(key) else {
            return false;
        };
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        entry.seq = seq;
        entry.initiator_public_tcp_addrs = public_tcp_addrs;
        entry.initiator_lan_tcp_addrs = lan_tcp_addrs;
        entry.expires_at = expires_at;
        self.fifo.push_back((seq, key.clone()));
        self.maybe_compact_fifo();
        true
    }

    pub(super) fn insert_with_capacity(
        &mut self,
        item: PendingTcpPunchInsert,
        max_entries: usize,
        now: Instant,
    ) -> Result<u64, ()> {
        if max_entries == 0 {
            return Err(());
        }
        if self.entries.contains_key(&item.key) {
            self.remove_inner(&item.key);
        }
        if self.entries.len() >= max_entries {
            self.sweep_expired_and_evict_to_capacity(max_entries, now);
        }
        let seq = self.alloc_seq();
        let key = item.key;
        self.entries.insert(
            key.clone(),
            PendingTcpPunch {
                seq,
                initiator_id: item.initiator_id,
                initiator_conn_id: item.initiator_conn_id,
                initiator_public_tcp_addrs: item.public_tcp_addrs,
                initiator_lan_tcp_addrs: item.lan_tcp_addrs,
                expires_at: item.expires_at,
            },
        );
        self.by_peer
            .entry(key.peer_lo.clone())
            .or_default()
            .push(key.clone());
        if key.peer_hi != key.peer_lo {
            self.by_peer
                .entry(key.peer_hi.clone())
                .or_default()
                .push(key.clone());
        }
        self.fifo.push_back((seq, key));
        self.maybe_compact_fifo();
        Ok(seq)
    }

    pub(super) fn rollback_initiator(
        &mut self,
        key: &PendingTcpPunchKey,
        initiator_id: &str,
        initiator_conn_id: u64,
    ) -> bool {
        if self.entries.get(key).is_some_and(|e| {
            e.initiator_id == initiator_id && e.initiator_conn_id == initiator_conn_id
        }) {
            self.remove(key).is_some()
        } else {
            false
        }
    }

    pub(super) fn purge_for_peer(&mut self, peer_id: &str) -> usize {
        let Some(keys) = self.by_peer.remove(peer_id) else {
            return 0;
        };
        let mut removed = 0;
        for key in keys {
            if self.entries.remove(&key).is_some() {
                removed += 1;
                let other = if key.peer_lo == peer_id {
                    &key.peer_hi
                } else {
                    &key.peer_lo
                };
                if other != peer_id {
                    self.unindex_peer(other, &key);
                }
            }
        }
        if removed > 0 {
            self.maybe_compact_fifo();
        }
        removed
    }

    /// Remove all expired entries regardless of FIFO ordering, compact stale FIFO references,
    /// and shrink sparse backing storage even when `removed == 0` (to reclaim post-burst peaks).
    pub(super) fn purge_expired(&mut self, now: Instant) -> usize {
        let expired_keys: Vec<PendingTcpPunchKey> = self
            .entries
            .iter()
            .filter(|(_, entry)| entry.expires_at <= now)
            .map(|(k, _)| k.clone())
            .collect();
        let mut removed = 0usize;
        for key in expired_keys {
            if self.remove_inner(&key).is_some() {
                removed += 1;
            }
        }
        if removed > 0 {
            self.fifo
                .retain(|(seq, key)| self.entries.get(key).is_some_and(|e| e.seq == *seq));
        } else {
            self.maybe_compact_fifo();
        }
        crate::mem::shrink_hashmap_if_sparse(&mut self.entries);
        crate::mem::shrink_hashmap_if_sparse(&mut self.by_peer);
        crate::mem::shrink_vecdeque_if_sparse(&mut self.fifo);
        removed
    }
}

impl ActivePeer {
    pub(super) fn to_owned_status(&self) -> OwnedDeviceStatus {
        OwnedDeviceStatus {
            owner_user_id: self.owner_user_id,
            hostname: self.hostname.clone(),
            alias: self.alias.clone(),
            os: self.os.clone(),
            app_version: self.app_version.clone(),
            arch: self.arch.clone(),
            cpu_model: self.cpu_model.clone(),
            mac_address: self.mac_address.clone(),
            total_memory_mb: self.total_memory_mb,
            os_version: self.os_version.clone(),
            gpu_model: self.gpu_model.clone(),
            allow_remote_assist: self.allow_remote_assist,
            allow_remote_control: self.allow_remote_control,
            wol_capable: self.wol_capable,
            power_control_capable: self.power_control_capable,
        }
    }
}

#[derive(Debug, Clone)]
pub(super) struct PeerNatUpdate {
    pub(super) nat_type: Option<String>,
    pub(super) nat_port_delta: Option<i16>,
    pub(super) nat_port_range: Option<[u16; 2]>,
    pub(super) nat_filtering: Option<String>,
}

pub(super) fn apply_peer_nat_update(
    peer: &mut ActivePeer,
    nat_type: Option<&str>,
    nat_port_delta: Option<i16>,
    nat_port_range: Option<[u16; 2]>,
    nat_filtering: Option<&str>,
) {
    let norm_nat_type = normalize_nat_type(nat_type);
    let norm_nat_delta = normalize_nat_port_delta(nat_port_delta);
    let norm_nat_range = normalize_nat_port_range(nat_port_range);
    let norm_nat_filtering = normalize_nat_filtering(nat_filtering);
    if let Some(nt) = norm_nat_type {
        peer.nat_type = Some(nt);
        peer.nat_port_delta = norm_nat_delta;
        peer.nat_port_range = norm_nat_range;
    } else {
        if let Some(delta) = norm_nat_delta {
            peer.nat_port_delta = Some(delta);
        }
        if let Some(range) = norm_nat_range {
            peer.nat_port_range = Some(range);
        }
    }
    if let Some(filtering) = norm_nat_filtering {
        peer.nat_filtering = Some(filtering);
    }
}
