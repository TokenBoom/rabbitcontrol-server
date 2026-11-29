use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use chrono::{DateTime, Utc};
use tokio::sync::{mpsc, watch};
use uuid::Uuid;

use super::codec_udp::{normalize_nat_port_delta, normalize_nat_port_range, normalize_nat_type};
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
        }
    }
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
    pub(super) smoothed_rtt_ms: Option<u32>,
    pub(super) rcp2_v2: bool,
    pub(super) active_controllers: Vec<ActiveControllerSummary>,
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
        }
    }
}

#[derive(Debug, Clone)]
pub(super) struct PeerNatUpdate {
    pub(super) nat_type: Option<String>,
    pub(super) nat_port_delta: Option<i16>,
    pub(super) nat_port_range: Option<[u16; 2]>,
}

pub(super) fn apply_peer_nat_update(
    peer: &mut ActivePeer,
    nat_type: Option<&str>,
    nat_port_delta: Option<i16>,
    nat_port_range: Option<[u16; 2]>,
) {
    let norm_nat_type = normalize_nat_type(nat_type);
    let norm_nat_delta = normalize_nat_port_delta(nat_port_delta);
    let norm_nat_range = normalize_nat_port_range(nat_port_range);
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
}
