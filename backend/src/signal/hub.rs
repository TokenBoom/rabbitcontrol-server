use std::collections::VecDeque;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Instant;

use chrono::{DateTime, Utc};
use dashmap::DashMap;
use tokio::sync::{mpsc, Mutex, Notify, Semaphore};
use tracing::warn;
use uuid::Uuid;

use crate::auth::AuthAuthority;
use crate::ephemeral::EphemeralStore;
use crate::generated::error_codes::wire as err_code;
use crate::relay::RelayServer;
use crate::store::{normalize_device_id, AuthStore, DeviceStore};

use super::codec_udp::update_smoothed_rtt_ms;
use super::state::{
    apply_peer_nat_update, device_lock_index, ActivePeer, DeviceStatusBroadcast, PeerCancel,
    PeerNatUpdate, PendingPowerAction, PendingTcpPunchStore, RecentConnectSession, SignalShutdown,
    DEVICE_LOCK_STRIPES,
};
use super::types::{
    ActiveControllerSummary, SignalConfig, SignalMsg, DEFAULT_RECENT_CONNECT_SESSION_TTL,
    MAX_RECENT_CONNECT_SESSIONS,
};

pub struct SignalHub {
    pub(super) device_store: Arc<dyn DeviceStore>,
    pub(super) auth_store: Option<Arc<dyn AuthStore>>,
    pub(super) auth_authority: Option<Arc<AuthAuthority>>,
    pub(super) ephemeral: Arc<dyn EphemeralStore>,
    pub(super) relay_server: OnceLock<Arc<RelayServer>>,
    pub(super) peers: DashMap<String, ActivePeer>,
    device_locks: [Mutex<()>; DEVICE_LOCK_STRIPES],
    pub(super) connect_rate_limits: DashMap<String, VecDeque<Instant>>,
    pub(super) udp_rate_limits: DashMap<IpAddr, VecDeque<Instant>>,
    pub(super) tcp_probe_rate_limits: DashMap<IpAddr, VecDeque<Instant>>,
    pub(super) wol_rate_limits: DashMap<String, VecDeque<Instant>>,
    pub(super) wol_caller_rate_limits: DashMap<String, VecDeque<Instant>>,
    pub(super) power_caller_rate_limits: DashMap<String, VecDeque<Instant>>,
    pub(super) power_target_rate_limits: DashMap<String, VecDeque<Instant>>,
    pub(super) pending_power_actions: DashMap<(String, String), PendingPowerAction>,
    pub(super) issued_relay_tokens: DashMap<String, Instant>,
    pub(super) recent_connect_sessions: DashMap<String, RecentConnectSession>,
    pub(super) recent_peer_disconnects: DashMap<String, Instant>,
    pub(super) pending_tcp_punches: std::sync::Mutex<PendingTcpPunchStore>,
    pub(super) udp_alt_reply_socket: std::sync::RwLock<Option<Arc<tokio::net::UdpSocket>>>,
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
            relay_server: OnceLock::new(),
            peers: DashMap::new(),
            device_locks: std::array::from_fn(|_| Mutex::new(())),
            connect_rate_limits: DashMap::new(),
            udp_rate_limits: DashMap::new(),
            tcp_probe_rate_limits: DashMap::new(),
            wol_rate_limits: DashMap::new(),
            wol_caller_rate_limits: DashMap::new(),
            power_caller_rate_limits: DashMap::new(),
            power_target_rate_limits: DashMap::new(),
            pending_power_actions: DashMap::new(),
            issued_relay_tokens: DashMap::new(),
            recent_connect_sessions: DashMap::new(),
            recent_peer_disconnects: DashMap::new(),
            pending_tcp_punches: std::sync::Mutex::new(PendingTcpPunchStore::new()),
            udp_alt_reply_socket: std::sync::RwLock::new(None),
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
            relay_server: OnceLock::new(),
            peers: DashMap::new(),
            device_locks: std::array::from_fn(|_| Mutex::new(())),
            connect_rate_limits: DashMap::new(),
            udp_rate_limits: DashMap::new(),
            tcp_probe_rate_limits: DashMap::new(),
            wol_rate_limits: DashMap::new(),
            wol_caller_rate_limits: DashMap::new(),
            power_caller_rate_limits: DashMap::new(),
            power_target_rate_limits: DashMap::new(),
            pending_power_actions: DashMap::new(),
            issued_relay_tokens: DashMap::new(),
            recent_connect_sessions: DashMap::new(),
            recent_peer_disconnects: DashMap::new(),
            pending_tcp_punches: std::sync::Mutex::new(PendingTcpPunchStore::new()),
            udp_alt_reply_socket: std::sync::RwLock::new(None),
            conn_semaphore: Arc::new(Semaphore::new(max_connections)),
            shutdown: SignalShutdown::new(),
            in_flight_tasks: AtomicUsize::new(0),
            tasks_drained: Notify::new(),
            config,
            next_conn_id: AtomicU64::new(1),
            punch_coord_count: AtomicU64::new(0),
        }
    }

    /// Attach the co-located `RelayServer` so signaling can cross-check active relay sessions
    /// and cancel pending/active relay pairings on `ConnectCancel`.
    pub fn attach_relay_server(&self, relay: Arc<RelayServer>) {
        let _ = self.relay_server.set(relay);
    }

    pub(super) fn record_recent_connect_session(
        &self,
        session_id: String,
        caller_device_id: String,
        target_device_id: String,
        relay_token: Option<String>,
    ) {
        let now = Instant::now();
        if self.recent_connect_sessions.len() >= MAX_RECENT_CONNECT_SESSIONS {
            self.recent_connect_sessions.retain(|_, meta| {
                now.saturating_duration_since(meta.created_at) < DEFAULT_RECENT_CONNECT_SESSION_TTL
            });
            if self.recent_connect_sessions.len() >= MAX_RECENT_CONNECT_SESSIONS {
                if let Some(oldest_key) = self
                    .recent_connect_sessions
                    .iter()
                    .min_by_key(|e| e.value().created_at)
                    .map(|e| e.key().clone())
                {
                    self.recent_connect_sessions.remove(&oldest_key);
                }
            }
        }
        self.recent_connect_sessions.insert(
            session_id,
            RecentConnectSession {
                caller_device_id,
                target_device_id,
                relay_token,
                created_at: now,
            },
        );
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

    fn prune_rate_limit_table<K>(
        table: &DashMap<K, VecDeque<Instant>>,
        window: std::time::Duration,
        now: Instant,
    ) -> usize
    where
        K: Eq + std::hash::Hash,
    {
        let mut removed = 0usize;
        table.retain(|_, q| {
            while q
                .front()
                .is_some_and(|t| now.saturating_duration_since(*t) >= window)
            {
                q.pop_front();
            }
            let keep = !q.is_empty();
            if !keep {
                removed += 1;
            }
            keep
        });
        crate::mem::shrink_dashmap_if_sparse(table);
        removed
    }

    /// Reclaim expired entries across all non-active signaling rate-limit and transient tables
    /// and shrink sparse backing maps. Never touches the active `peers` map.
    pub fn cleanup_stale_state(&self) -> usize {
        self.cleanup_stale_state_at(Instant::now())
    }

    pub(crate) fn cleanup_stale_state_at(&self, now: Instant) -> usize {
        let mut removed = 0usize;
        removed += Self::prune_rate_limit_table(
            &self.connect_rate_limits,
            self.config.connect_rate_limit_window,
            now,
        );
        removed += Self::prune_rate_limit_table(
            &self.udp_rate_limits,
            self.config.udp_rate_limit_window,
            now,
        );
        removed += Self::prune_rate_limit_table(
            &self.tcp_probe_rate_limits,
            self.config.udp_rate_limit_window,
            now,
        );
        removed += Self::prune_rate_limit_table(
            &self.wol_rate_limits,
            self.config.wol_rate_limit_window,
            now,
        );
        removed += Self::prune_rate_limit_table(
            &self.wol_caller_rate_limits,
            self.config.wol_caller_rate_limit_window,
            now,
        );
        removed += Self::prune_rate_limit_table(
            &self.power_caller_rate_limits,
            self.config.power_caller_rate_limit_window,
            now,
        );
        removed += Self::prune_rate_limit_table(
            &self.power_target_rate_limits,
            self.config.power_target_rate_limit_window,
            now,
        );

        self.pending_power_actions.retain(|_, entry| {
            let keep = entry.expires_at > now;
            if !keep {
                removed += 1;
            }
            keep
        });
        crate::mem::shrink_dashmap_if_sparse(&self.pending_power_actions);

        self.issued_relay_tokens.retain(|_, exp| {
            let keep = *exp > now;
            if !keep {
                removed += 1;
            }
            keep
        });
        crate::mem::shrink_dashmap_if_sparse(&self.issued_relay_tokens);

        self.recent_connect_sessions.retain(|_, meta| {
            let keep =
                now.saturating_duration_since(meta.created_at) < DEFAULT_RECENT_CONNECT_SESSION_TTL;
            if !keep {
                removed += 1;
            }
            keep
        });
        crate::mem::shrink_dashmap_if_sparse(&self.recent_connect_sessions);

        let grace = self.config.offline_controller_grace_ttl;
        self.recent_peer_disconnects.retain(|_, ts| {
            let keep = now.saturating_duration_since(*ts) < grace;
            if !keep {
                removed += 1;
            }
            keep
        });
        crate::mem::shrink_dashmap_if_sparse(&self.recent_peer_disconnects);

        removed += self
            .pending_tcp_punches
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .purge_expired(now);

        removed
    }

    /// Return a cloned `Arc<UdpSocket>` handle for the currently registered secondary UDP probe
    /// reply socket without holding the lock across `.await`.
    pub(super) fn udp_alt_reply_socket_snapshot(&self) -> Option<Arc<tokio::net::UdpSocket>> {
        self.udp_alt_reply_socket
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(Arc::clone)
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

    pub fn peer_power_control_capable(&self, device_id: &str) -> bool {
        let norm = normalize_device_id(device_id);
        self.peers
            .get(&norm)
            .is_some_and(|p| p.power_control_capable)
    }

    /// Return `Some(norm_device_id)` if `raw_device_id` is a valid online peer strictly owned by
    /// `owner_user_id`; otherwise `None` (fail-closed against cross-account probing).
    pub fn verified_online_owner_device_id(
        &self,
        raw_device_id: &str,
        owner_user_id: Uuid,
    ) -> Option<String> {
        let norm = normalize_device_id(raw_device_id);
        if !crate::store::is_valid_device_id(&norm) {
            return None;
        }
        self.peers
            .get(&norm)
            .filter(|p| p.owner_user_id == Some(owner_user_id))
            .map(|_| norm)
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

    pub(super) fn record_recent_peer_disconnect(&self, device_id: &str) {
        let norm = normalize_device_id(device_id);
        if norm.is_empty() {
            return;
        }
        let now = Instant::now();
        if self.recent_peer_disconnects.len() >= MAX_RECENT_CONNECT_SESSIONS {
            let grace = self.config.offline_controller_grace_ttl;
            self.recent_peer_disconnects
                .retain(|_, ts| now.saturating_duration_since(*ts) < grace);
            if self.recent_peer_disconnects.len() >= MAX_RECENT_CONNECT_SESSIONS {
                if let Some(oldest) = self
                    .recent_peer_disconnects
                    .iter()
                    .min_by_key(|e| *e.value())
                    .map(|e| e.key().clone())
                {
                    self.recent_peer_disconnects.remove(&oldest);
                }
            }
        }
        self.recent_peer_disconnects.insert(norm, now);
    }

    pub(super) fn clear_recent_peer_disconnect(&self, device_id: &str) {
        let norm = normalize_device_id(device_id);
        if !norm.is_empty() {
            self.recent_peer_disconnects.remove(&norm);
        }
    }

    fn is_controller_entry_live(
        &self,
        ctrl: &ActiveControllerSummary,
        updated_at: Option<Instant>,
    ) -> bool {
        let norm_ctrl = normalize_device_id(&ctrl.controller_device_id);
        if norm_ctrl.is_empty() {
            return true;
        }
        if self.peers.contains_key(&norm_ctrl) {
            return true;
        }
        if self
            .relay_server
            .get()
            .is_some_and(|relay| relay.is_device_in_session(&norm_ctrl))
        {
            return true;
        }
        let offline_since = self
            .recent_peer_disconnects
            .get(&norm_ctrl)
            .map(|ts| *ts)
            .or(updated_at);
        offline_since.is_some_and(|ts| ts.elapsed() < self.config.offline_controller_grace_ttl)
    }

    pub fn peer_active_controllers(&self, device_id: &str) -> Vec<ActiveControllerSummary> {
        let norm = normalize_device_id(device_id);
        let Some((snapshot, updated_at)) = self.peers.get(&norm).map(|p| {
            (
                p.active_controllers.clone(),
                p.active_controllers_updated_at,
            )
        }) else {
            return Vec::new();
        };
        if snapshot.is_empty() {
            return Vec::new();
        }

        let live: Vec<ActiveControllerSummary> = snapshot
            .iter()
            .filter(|c| self.is_controller_entry_live(c, updated_at))
            .cloned()
            .collect();
        if live.len() == snapshot.len() {
            return live;
        }

        let broadcast_update = {
            if let Some(mut peer) = self.peers.get_mut(&norm) {
                if peer.active_controllers_updated_at == updated_at {
                    peer.active_controllers = live.clone();
                    peer.active_controllers_updated_at = (!live.is_empty()).then(Instant::now);
                    Some((peer.owner_user_id, live.clone()))
                } else {
                    None
                }
            } else {
                None
            }
        };
        if let Some((owner_user_id, updated)) = broadcast_update {
            self.broadcast_device_control_state(owner_user_id, &norm, updated);
        }
        live
    }

    /// Immediately remove any `active_controllers` entries referencing `controller_device_id`
    /// across all online host peers and broadcast `DeviceControlStateChanged` outside all locks.
    /// Uses a read-only pre-scan before targeted per-host `get_mut` to minimize shard write-lock contention.
    pub(super) fn purge_disconnected_controller_from_peers(&self, controller_device_id: &str) {
        let norm_ctrl = normalize_device_id(controller_device_id);
        if norm_ctrl.is_empty() {
            return;
        }
        let matched_hosts: Vec<String> = self
            .peers
            .iter()
            .filter_map(|entry| {
                let host_id = entry.key();
                if host_id == &norm_ctrl {
                    return None;
                }
                let has_match = entry.value().active_controllers.iter().any(|c| {
                    !c.controller_device_id.is_empty()
                        && normalize_device_id(&c.controller_device_id) == norm_ctrl
                });
                has_match.then(|| host_id.clone())
            })
            .collect();
        if matched_hosts.is_empty() {
            return;
        }
        let mut updates: Vec<(Option<Uuid>, String, Vec<ActiveControllerSummary>)> =
            Vec::with_capacity(matched_hosts.len());
        for host_id in matched_hosts {
            if let Some(mut peer) = self.peers.get_mut(&host_id) {
                let before = peer.active_controllers.len();
                peer.active_controllers.retain(|c| {
                    c.controller_device_id.is_empty()
                        || normalize_device_id(&c.controller_device_id) != norm_ctrl
                });
                if peer.active_controllers.len() != before {
                    peer.active_controllers_updated_at =
                        (!peer.active_controllers.is_empty()).then(Instant::now);
                    updates.push((peer.owner_user_id, host_id, peer.active_controllers.clone()));
                }
            }
        }
        for (owner_user_id, host_id, active_controllers) in updates {
            self.broadcast_device_control_state(owner_user_id, &host_id, active_controllers);
        }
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
            power_control_capable: status.online && status.power_control_capable,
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
        let self_peer = {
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
                Some((peer.tx.clone(), peer.power_control_capable))
            } else {
                None
            }
        };
        let online = self_peer.is_some();
        let power_control_capable = self_peer.as_ref().is_some_and(|(_, cap)| *cap);
        if let Some((peer_tx, _)) = self_peer {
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
                power_control_capable,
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
            power_control_capable,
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
            removed
        };
        if let Some((_, peer)) = removed {
            self.cleanup_pending_power_actions_for_peer(&norm, peer.conn_id);
            self.clear_recent_peer_disconnect(&norm);
            if !peer.active_controllers.is_empty() {
                self.broadcast_device_control_state(peer.owner_user_id, &norm, Vec::new());
            }
            self.purge_disconnected_controller_from_peers(&norm);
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
                            nat.nat_filtering.as_deref(),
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
