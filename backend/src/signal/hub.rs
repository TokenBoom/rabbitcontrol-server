use std::collections::VecDeque;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Instant;

use chrono::{DateTime, Utc};
use dashmap::DashMap;
use tokio::sync::{mpsc, Mutex, Notify, Semaphore};
use tracing::warn;
use uuid::Uuid;

use crate::auth::AuthAuthority;
use crate::ephemeral::EphemeralStore;
use crate::generated::error_codes::wire as err_code;
use crate::store::{normalize_device_id, AuthStore, DeviceStore};

use super::codec_udp::update_smoothed_rtt_ms;
use super::state::{
    apply_peer_nat_update, device_lock_index, ActivePeer, DeviceStatusBroadcast, PeerCancel,
    PeerNatUpdate, PendingTcpPunchStore, SignalShutdown, DEVICE_LOCK_STRIPES,
};
use super::types::{ActiveControllerSummary, SignalConfig, SignalMsg};

pub struct SignalHub {
    pub(super) device_store: Arc<dyn DeviceStore>,
    pub(super) auth_store: Option<Arc<dyn AuthStore>>,
    pub(super) auth_authority: Option<Arc<AuthAuthority>>,
    pub(super) ephemeral: Arc<dyn EphemeralStore>,
    pub(super) peers: DashMap<String, ActivePeer>,
    device_locks: [Mutex<()>; DEVICE_LOCK_STRIPES],
    pub(super) connect_rate_limits: DashMap<String, VecDeque<Instant>>,
    pub(super) udp_rate_limits: DashMap<IpAddr, VecDeque<Instant>>,
    pub(super) tcp_probe_rate_limits: DashMap<IpAddr, VecDeque<Instant>>,
    pub(super) wol_rate_limits: DashMap<String, VecDeque<Instant>>,
    pub(super) wol_caller_rate_limits: DashMap<String, VecDeque<Instant>>,
    pub(super) issued_relay_tokens: DashMap<String, Instant>,
    pub(super) pending_tcp_punches: std::sync::Mutex<PendingTcpPunchStore>,
    pub(super) conn_semaphore: Arc<Semaphore>,
    pub(super) shutdown: SignalShutdown,
    pub(super) in_flight_tasks: AtomicUsize,
    pub(super) tasks_drained: Notify,
    pub(super) config: SignalConfig,
    pub(super) next_conn_id: AtomicU64,
    pub(super) punch_coord_count: AtomicU64,
}

impl SignalHub {
    /// Legacy constructor without user authentication (`require_auth` forced to `false`).
    pub fn new(
        device_store: Arc<dyn DeviceStore>,
        ephemeral: Arc<dyn EphemeralStore>,
        mut config: SignalConfig,
    ) -> Self {
        config.require_auth = false;
        let max_connections = config.max_connections.max(1);
        Self {
            device_store,
            auth_store: None,
            auth_authority: None,
            ephemeral,
            peers: DashMap::new(),
            device_locks: std::array::from_fn(|_| Mutex::new(())),
            connect_rate_limits: DashMap::new(),
            udp_rate_limits: DashMap::new(),
            tcp_probe_rate_limits: DashMap::new(),
            wol_rate_limits: DashMap::new(),
            wol_caller_rate_limits: DashMap::new(),
            issued_relay_tokens: DashMap::new(),
            pending_tcp_punches: std::sync::Mutex::new(PendingTcpPunchStore::new()),
            conn_semaphore: Arc::new(Semaphore::new(max_connections)),
            shutdown: SignalShutdown::new(),
            in_flight_tasks: AtomicUsize::new(0),
            tasks_drained: Notify::new(),
            config,
            next_conn_id: AtomicU64::new(1),
            punch_coord_count: AtomicU64::new(0),
        }
    }

    /// Production constructor wired with `AuthStore`, `AuthAuthority`, and `EphemeralStore`.
    pub fn with_auth(
        auth_store: Arc<dyn AuthStore>,
        ephemeral: Arc<dyn EphemeralStore>,
        auth_authority: Arc<AuthAuthority>,
        config: SignalConfig,
    ) -> Self {
        let device_store: Arc<dyn DeviceStore> = auth_store.clone();
        let max_connections = config.max_connections.max(1);
        Self {
            device_store,
            auth_store: Some(auth_store),
            auth_authority: Some(auth_authority),
            ephemeral,
            peers: DashMap::new(),
            device_locks: std::array::from_fn(|_| Mutex::new(())),
            connect_rate_limits: DashMap::new(),
            udp_rate_limits: DashMap::new(),
            tcp_probe_rate_limits: DashMap::new(),
            wol_rate_limits: DashMap::new(),
            wol_caller_rate_limits: DashMap::new(),
            issued_relay_tokens: DashMap::new(),
            pending_tcp_punches: std::sync::Mutex::new(PendingTcpPunchStore::new()),
            conn_semaphore: Arc::new(Semaphore::new(max_connections)),
            shutdown: SignalShutdown::new(),
            in_flight_tasks: AtomicUsize::new(0),
            tasks_drained: Notify::new(),
            config,
            next_conn_id: AtomicU64::new(1),
            punch_coord_count: AtomicU64::new(0),
        }
    }

    pub fn config(&self) -> &SignalConfig {
        &self.config
    }

    pub fn online_count(&self) -> usize {
        self.peers.len()
    }

    pub fn in_flight_task_count(&self) -> usize {
        self.in_flight_tasks.load(Ordering::Acquire)
    }

    pub fn punch_coord_count(&self) -> u64 {
        self.punch_coord_count.load(Ordering::Relaxed)
    }

    pub fn pending_tcp_punch_count(&self) -> usize {
        self.pending_tcp_punches
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }

    pub(super) fn purge_pending_tcp_punches_for_peer(&self, device_id: &str) {
        let mut pending = self
            .pending_tcp_punches
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        pending.purge_for_peer(device_id);
    }

    pub fn is_peer_connected(&self, device_id: &str) -> bool {
        let norm = normalize_device_id(device_id);
        self.peers.contains_key(&norm)
    }

    pub fn peer_lan_addrs(&self, device_id: &str) -> Option<Vec<String>> {
        let norm = normalize_device_id(device_id);
        self.peers.get(&norm).map(|p| p.lan_addrs.clone())
    }

    pub fn peer_remote_addr(&self, device_id: &str) -> Option<SocketAddr> {
        let norm = normalize_device_id(device_id);
        self.peers.get(&norm).map(|p| p.remote_addr)
    }

    pub fn peer_connected_at(&self, device_id: &str) -> Option<DateTime<Utc>> {
        let norm = normalize_device_id(device_id);
        self.peers.get(&norm).map(|p| p.connected_at)
    }

    pub fn peer_active_controllers(&self, device_id: &str) -> Vec<ActiveControllerSummary> {
        let norm = normalize_device_id(device_id);
        self.peers
            .get(&norm)
            .map(|p| p.active_controllers.clone())
            .unwrap_or_default()
    }

    /// Return the peer's smoothed signaling RTT estimate in milliseconds, falling back to `0`
    /// when no RTT sample has been observed yet (or the peer is offline).
    pub fn peer_smoothed_rtt_ms(&self, device_id: &str) -> u32 {
        let norm = normalize_device_id(device_id);
        self.peers
            .get(&norm)
            .and_then(|p| p.smoothed_rtt_ms)
            .unwrap_or(0)
    }

    /// Record an observed RTT sample (in ms) for an online peer using EWMA smoothing.
    pub fn record_peer_rtt_ms(&self, device_id: &str, sample_ms: u32) -> Option<u32> {
        let norm = normalize_device_id(device_id);
        self.peers.get_mut(&norm).map(|mut p| {
            let next = update_smoothed_rtt_ms(p.smoothed_rtt_ms, sample_ms);
            p.smoothed_rtt_ms = Some(next);
            next
        })
    }

    pub(super) async fn lock_device(&self, device_id: &str) -> tokio::sync::MutexGuard<'_, ()> {
        self.device_locks[device_lock_index(device_id)].lock().await
    }

    pub(super) fn is_active_conn(
        &self,
        device_id: &str,
        conn_id: u64,
        cancel: &PeerCancel,
    ) -> bool {
        !cancel.is_kicked()
            && self
                .peers
                .get(device_id)
                .is_some_and(|peer| peer.conn_id == conn_id)
    }

    /// Cancel accepting new connections/probes, kick all connected peers, and drain all
    /// tracked signaling and UDP update tasks cleanly.
    pub async fn shutdown_all(&self) {
        self.shutdown.cancel();
        let peer_ids: Vec<String> = self.peers.iter().map(|e| e.key().clone()).collect();
        for id in peer_ids {
            self.kick_device(&id, err_code::SERVER_SHUTDOWN).await;
        }
        loop {
            let notified = self.tasks_drained.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            if self.in_flight_tasks.load(Ordering::Acquire) == 0 {
                break;
            }
            let remaining: Vec<String> = self.peers.iter().map(|e| e.key().clone()).collect();
            for id in remaining {
                self.kick_device(&id, err_code::SERVER_SHUTDOWN).await;
            }
            notified.await;
        }
    }

    pub(super) fn broadcast_user_device_status(&self, status: DeviceStatusBroadcast<'_>) {
        let Some(uid) = status.owner_user_id else {
            return;
        };
        let targets: Vec<(String, mpsc::Sender<SignalMsg>)> = self
            .peers
            .iter()
            .filter(|entry| {
                entry.key() != status.device_id && entry.value().owner_user_id == Some(uid)
            })
            .map(|entry| (entry.key().clone(), entry.value().tx.clone()))
            .collect();
        if targets.is_empty() {
            return;
        }
        let msg = SignalMsg::DeviceStatusChanged {
            device_id: status.device_id.to_string(),
            online: status.online,
            hostname: status.hostname.to_string(),
            alias: status.alias.to_string(),
            os: status.os.to_string(),
            app_version: status.app_version.to_string(),
            arch: status.arch.to_string(),
            cpu_model: status.cpu_model.to_string(),
            mac_address: status.mac_address.to_string(),
            total_memory_mb: status.total_memory_mb,
            os_version: status.os_version.to_string(),
            gpu_model: status.gpu_model.to_string(),
            allow_remote_assist: status.allow_remote_assist,
            allow_remote_control: status.allow_remote_control,
            wol_capable: status.wol_capable,
        };
        for (peer_id, peer_tx) in targets {
            Self::send_nonblocking(&peer_tx, &peer_id, msg.clone());
        }
    }

    pub(super) fn broadcast_device_control_state(
        &self,
        owner_user_id: Option<Uuid>,
        device_id: &str,
        active_controllers: Vec<ActiveControllerSummary>,
    ) {
        let Some(uid) = owner_user_id else {
            return;
        };
        let targets: Vec<(String, mpsc::Sender<SignalMsg>)> = self
            .peers
            .iter()
            .filter(|entry| entry.key() != device_id && entry.value().owner_user_id == Some(uid))
            .map(|entry| (entry.key().clone(), entry.value().tx.clone()))
            .collect();
        if targets.is_empty() {
            return;
        }
        let msg = SignalMsg::DeviceControlStateChanged {
            device_id: device_id.to_string(),
            active_controllers,
        };
        for (peer_id, peer_tx) in targets {
            Self::send_nonblocking(&peer_tx, &peer_id, msg.clone());
        }
    }

    /// Synchronize updated device metadata/policy (`alias`, `allow_remote_assist`,
    /// `allow_remote_control`, `wol_capable`) from REST `PATCH /api/v1/me/devices/{id}` into in-memory
    /// active peer state, notify the target online device itself (preventing stale cache
    /// overwrite on reconnect), and broadcast `DeviceStatusChanged` to same-account online peers.
    pub async fn sync_device_policy_and_broadcast(&self, updated: &crate::store::DeviceRecord) {
        let norm = normalize_device_id(&updated.device_id);
        let wol_capable = updated.wol_capable();
        let effective_mac = updated.effective_mac_address();
        let self_tx = {
            let _guard = self.lock_device(&norm).await;
            if let Some(mut peer) = self.peers.get_mut(&norm) {
                peer.alias = updated.alias.clone();
                peer.allow_remote_assist = updated.allow_remote_assist;
                peer.allow_remote_control = updated.allow_remote_control;
                peer.wol_capable = wol_capable;
                peer.cpu_model = updated.cpu_model.clone();
                peer.mac_address = effective_mac.clone();
                peer.total_memory_mb = updated.total_memory_mb;
                peer.os_version = updated.os_version.clone();
                peer.gpu_model = updated.gpu_model.clone();
                Some(peer.tx.clone())
            } else {
                None
            }
        };
        let online = self_tx.is_some();
        if let Some(peer_tx) = self_tx {
            let msg = SignalMsg::DeviceStatusChanged {
                device_id: norm.clone(),
                online: true,
                hostname: updated.hostname.clone(),
                alias: updated.alias.clone(),
                os: updated.os.clone(),
                app_version: updated.app_version.clone(),
                arch: updated.arch.clone(),
                cpu_model: updated.cpu_model.clone(),
                mac_address: effective_mac.clone(),
                total_memory_mb: updated.total_memory_mb,
                os_version: updated.os_version.clone(),
                gpu_model: updated.gpu_model.clone(),
                allow_remote_assist: updated.allow_remote_assist,
                allow_remote_control: updated.allow_remote_control,
                wol_capable,
            };
            Self::send_nonblocking(&peer_tx, &norm, msg);
        }
        self.broadcast_user_device_status(DeviceStatusBroadcast {
            owner_user_id: updated.owner_user_id,
            device_id: &norm,
            online,
            hostname: &updated.hostname,
            alias: &updated.alias,
            os: &updated.os,
            app_version: &updated.app_version,
            arch: &updated.arch,
            cpu_model: &updated.cpu_model,
            mac_address: &effective_mac,
            total_memory_mb: updated.total_memory_mb,
            os_version: &updated.os_version,
            gpu_model: &updated.gpu_model,
            allow_remote_assist: updated.allow_remote_assist,
            allow_remote_control: updated.allow_remote_control,
            wol_capable,
        });
    }

    /// Kick an online device by signalling its per-connection cancellation handle,
    /// removing it from active peers, and clearing its online status from `EphemeralStore`.
    pub async fn kick_device(&self, device_id: &str, reason: &str) -> bool {
        let norm = normalize_device_id(device_id);
        let removed = {
            let _guard = self.lock_device(&norm).await;
            let removed = self.peers.remove(&norm);
            if let Some((_, ref peer)) = removed {
                peer.cancel.kick(reason);
                self.purge_pending_tcp_punches_for_peer(&norm);
            }
            if let Err(err) = self.ephemeral.remove_online(&norm).await {
                warn!(device_id = %norm, error = %err, "failed to remove kicked device from ephemeral store");
            }
            if let Some((_, ref peer)) = removed {
                if !peer.active_controllers.is_empty() {
                    self.broadcast_device_control_state(peer.owner_user_id, &norm, Vec::new());
                }
            }
            removed
        };
        if let Some((_, peer)) = removed {
            let status = peer.to_owned_status();
            self.broadcast_user_device_status(status.as_broadcast(&norm, false));
            true
        } else {
            false
        }
    }

    /// Kick all currently online signaling connections belonging to `user_id`.
    pub async fn kick_user_devices(&self, user_id: Uuid, reason: &str) -> Vec<String> {
        let mut targets: Vec<String> = self
            .peers
            .iter()
            .filter(|entry| entry.value().owner_user_id == Some(user_id))
            .map(|entry| entry.key().clone())
            .collect();
        if let Some(ref auth_store) = self.auth_store {
            if let Ok(devs) = auth_store.list_user_devices(user_id).await {
                for dev in devs {
                    if !targets.contains(&dev.device_id) {
                        targets.push(dev.device_id);
                    }
                }
            }
        }
        let mut kicked = Vec::new();
        for did in targets {
            if self.kick_device(&did, reason).await {
                kicked.push(did);
            }
        }
        kicked
    }

    pub(super) async fn refresh_online_under_lock(
        &self,
        device_id: &str,
        conn_id: u64,
        cancel: &PeerCancel,
        new_lan_addrs: Option<Vec<String>>,
    ) -> bool {
        self.refresh_online_and_nat_under_lock(device_id, conn_id, cancel, new_lan_addrs, None)
            .await
    }

    pub(super) async fn refresh_online_and_nat_under_lock(
        &self,
        device_id: &str,
        conn_id: u64,
        cancel: &PeerCancel,
        new_lan_addrs: Option<Vec<String>>,
        nat_update: Option<PeerNatUpdate>,
    ) -> bool {
        let _guard = self.lock_device(device_id).await;
        if !self.is_active_conn(device_id, conn_id, cancel) {
            return false;
        }
        if new_lan_addrs.is_some() || nat_update.is_some() {
            if let Some(mut peer) = self.peers.get_mut(device_id) {
                if peer.conn_id == conn_id {
                    if let Some(addrs) = new_lan_addrs {
                        peer.lan_addrs = addrs;
                    }
                    if let Some(nat) = nat_update {
                        apply_peer_nat_update(
                            &mut peer,
                            nat.nat_type.as_deref(),
                            nat.nat_port_delta,
                            nat.nat_port_range,
                        );
                    }
                }
            }
        }
        if let Err(err) = self
            .ephemeral
            .set_online(device_id, self.config.online_ttl)
            .await
        {
            warn!(%device_id, error = %err, "failed to refresh ephemeral online TTL");
        }
        true
    }
}
