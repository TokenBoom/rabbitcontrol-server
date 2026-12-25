use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use tokio::net::{TcpListener, TcpStream};
use uuid::Uuid;

use crate::auth::AuthAuthority;
use crate::ephemeral::{EphemeralError, EphemeralStore, MemoryEphemeralStore, RelayTokenRecord};
use crate::store::{MemoryDeviceStore, STATUS_ACTIVE};

use super::{read_signal_frame, write_signal_frame, SignalHub, SignalMsg};

mod codec_and_spec;
mod concurrency_and_limits;
mod control_state;
mod filtering_probe;
mod lifecycle;
mod multi_egress;
mod power;
mod punch_sync_and_policy;
mod server2_fixes;
mod takeover;
mod tcp_punch;
mod udp_and_punch;
mod wol;
mod wol_scoring;

async fn accept_and_spawn_one(
    hub: Arc<SignalHub>,
    listener: &TcpListener,
) -> tokio::task::JoinHandle<()> {
    let (stream, addr) = listener.accept().await.unwrap();
    tokio::spawn(async move {
        hub.handle_tcp_connection(stream, addr).await;
    })
}

async fn flood_peer_offline_to_stall(stream: &mut TcpStream) {
    // Shrink client receive buffer and flood valid `Heartbeat` frames without reading
    // `HeartbeatAck` replies so both kernel TCP buffers and the bounded server channel fill.
    let _ = socket2::SockRef::from(&*stream).set_recv_buffer_size(4096);
    for _ in 0..2048 {
        let msg = SignalMsg::Heartbeat {
            lan_addrs: vec![],
            mac_addr: None,
            wol_enabled: None,
            nat_type: None,
            nat_port_delta: None,
            nat_port_range: None,
            nat_filtering: None,
            rtt_ms: None,
        };
        if write_signal_frame(stream, &msg).await.is_err() {
            break;
        }
    }
}

struct GatedEphemeralStore {
    inner: MemoryEphemeralStore,
    gate_enabled: std::sync::atomic::AtomicBool,
    entered: tokio::sync::Notify,
    release: tokio::sync::Notify,
    remove_gate_enabled: std::sync::atomic::AtomicBool,
    remove_entered: tokio::sync::Notify,
    remove_release: tokio::sync::Notify,
}

impl GatedEphemeralStore {
    fn new() -> Self {
        Self {
            inner: MemoryEphemeralStore::new(),
            gate_enabled: std::sync::atomic::AtomicBool::new(false),
            entered: tokio::sync::Notify::new(),
            release: tokio::sync::Notify::new(),
            remove_gate_enabled: std::sync::atomic::AtomicBool::new(false),
            remove_entered: tokio::sync::Notify::new(),
            remove_release: tokio::sync::Notify::new(),
        }
    }

    fn enable_gate(&self, enabled: bool) {
        self.gate_enabled
            .store(enabled, std::sync::atomic::Ordering::SeqCst);
    }

    fn enable_remove_gate(&self, enabled: bool) {
        self.remove_gate_enabled
            .store(enabled, std::sync::atomic::Ordering::SeqCst);
    }
}

#[async_trait::async_trait]
impl EphemeralStore for GatedEphemeralStore {
    async fn set_online(
        &self,
        device_id: &str,
        ttl: Duration,
    ) -> Result<(), crate::ephemeral::EphemeralError> {
        if self
            .gate_enabled
            .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            self.entered.notify_one();
            self.release.notified().await;
        }
        self.inner.set_online(device_id, ttl).await
    }

    async fn remove_online(&self, device_id: &str) -> Result<(), crate::ephemeral::EphemeralError> {
        if self
            .remove_gate_enabled
            .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            self.remove_entered.notify_one();
            self.remove_release.notified().await;
        }
        self.inner.remove_online(device_id).await
    }

    async fn is_online(&self, device_id: &str) -> Result<bool, crate::ephemeral::EphemeralError> {
        self.inner.is_online(device_id).await
    }

    async fn online_ids(&self) -> Result<Vec<String>, crate::ephemeral::EphemeralError> {
        self.inner.online_ids().await
    }

    async fn set_public_udp(
        &self,
        device_id: &str,
        addr: SocketAddr,
        ttl: Duration,
    ) -> Result<(), crate::ephemeral::EphemeralError> {
        self.inner.set_public_udp(device_id, addr, ttl).await
    }

    async fn get_public_udp(
        &self,
        device_id: &str,
    ) -> Result<Option<SocketAddr>, crate::ephemeral::EphemeralError> {
        self.inner.get_public_udp(device_id).await
    }

    async fn get_public_udp_all(
        &self,
        device_id: &str,
    ) -> Result<Vec<SocketAddr>, crate::ephemeral::EphemeralError> {
        self.inner.get_public_udp_all(device_id).await
    }

    async fn add_extra_public_udp(
        &self,
        device_id: &str,
        addr: SocketAddr,
        ttl: Duration,
    ) -> Result<(), crate::ephemeral::EphemeralError> {
        self.inner.add_extra_public_udp(device_id, addr, ttl).await
    }

    async fn clear_extra_public_udp(
        &self,
        device_id: &str,
    ) -> Result<(), crate::ephemeral::EphemeralError> {
        self.inner.clear_extra_public_udp(device_id).await
    }

    async fn put_relay_token(
        &self,
        token: &str,
        record: RelayTokenRecord,
        ttl: Duration,
    ) -> Result<(), crate::ephemeral::EphemeralError> {
        self.inner.put_relay_token(token, record, ttl).await
    }

    async fn take_relay_token(
        &self,
        token: &str,
    ) -> Result<Option<RelayTokenRecord>, crate::ephemeral::EphemeralError> {
        self.inner.take_relay_token(token).await
    }

    fn backend_name(&self) -> &'static str {
        "gated-memory"
    }

    async fn health_check(&self) -> Result<(), crate::ephemeral::EphemeralError> {
        self.inner.health_check().await
    }
}

async fn register_peer_helper(
    tcp_addr: SocketAddr,
    device_key: &str,
    lan_addrs: Vec<String>,
) -> (TcpStream, String) {
    let mut stream = TcpStream::connect(tcp_addr).await.unwrap();
    write_signal_frame(
        &mut stream,
        &SignalMsg::Register {
            device_id: None,
            device_key: device_key.into(),
            hostname: "test-host".into(),
            os: "linux".into(),
            app_version: String::new(),
            arch: String::new(),
            cpu_model: String::new(),
            mac_address: String::new(),
            total_memory_mb: 0,
            os_version: String::new(),
            gpu_model: String::new(),
            device_group: "test".into(),
            lan_addrs,
            access_token: None,
            device_pubkey: None,
            allow_remote_assist: None,
            allow_remote_control: None,
            mac_addr: None,
            wol_enabled: None,
            nat_type: None,
            nat_port_delta: None,
            nat_port_range: None,
            nat_filtering: None,
            rcp2_v2: false,
            tcp_punch: false,
            power_control_capable: None,
        },
    )
    .await
    .unwrap();
    let device_id = match read_signal_frame(&mut stream).await.unwrap().unwrap() {
        SignalMsg::Registered { device_id, .. } => device_id,
        other => panic!("expected Registered, got {other:?}"),
    };
    (stream, device_id)
}

struct SlowUdpEphemeralStore {
    inner: MemoryEphemeralStore,
    udp_delay: Duration,
}

#[async_trait::async_trait]
impl EphemeralStore for SlowUdpEphemeralStore {
    async fn set_online(&self, device_id: &str, ttl: Duration) -> Result<(), EphemeralError> {
        self.inner.set_online(device_id, ttl).await
    }
    async fn remove_online(&self, device_id: &str) -> Result<(), EphemeralError> {
        self.inner.remove_online(device_id).await
    }
    async fn is_online(&self, device_id: &str) -> Result<bool, EphemeralError> {
        self.inner.is_online(device_id).await
    }
    async fn online_ids(&self) -> Result<Vec<String>, EphemeralError> {
        self.inner.online_ids().await
    }
    async fn set_public_udp(
        &self,
        device_id: &str,
        addr: SocketAddr,
        ttl: Duration,
    ) -> Result<(), EphemeralError> {
        tokio::time::sleep(self.udp_delay).await;
        self.inner.set_public_udp(device_id, addr, ttl).await
    }
    async fn get_public_udp(&self, device_id: &str) -> Result<Option<SocketAddr>, EphemeralError> {
        self.inner.get_public_udp(device_id).await
    }
    async fn get_public_udp_all(&self, device_id: &str) -> Result<Vec<SocketAddr>, EphemeralError> {
        self.inner.get_public_udp_all(device_id).await
    }
    async fn add_extra_public_udp(
        &self,
        device_id: &str,
        addr: SocketAddr,
        ttl: Duration,
    ) -> Result<(), EphemeralError> {
        tokio::time::sleep(self.udp_delay).await;
        self.inner.add_extra_public_udp(device_id, addr, ttl).await
    }
    async fn clear_extra_public_udp(&self, device_id: &str) -> Result<(), EphemeralError> {
        self.inner.clear_extra_public_udp(device_id).await
    }
    async fn put_relay_token(
        &self,
        token: &str,
        record: RelayTokenRecord,
        ttl: Duration,
    ) -> Result<(), EphemeralError> {
        self.inner.put_relay_token(token, record, ttl).await
    }
    async fn take_relay_token(
        &self,
        token: &str,
    ) -> Result<Option<RelayTokenRecord>, EphemeralError> {
        self.inner.take_relay_token(token).await
    }
    fn backend_name(&self) -> &'static str {
        "slow-udp-memory"
    }
    async fn health_check(&self) -> Result<(), EphemeralError> {
        Ok(())
    }
}

async fn create_test_authed_user(
    store: &Arc<MemoryDeviceStore>,
    auth_authority: &Arc<AuthAuthority>,
    email: &str,
) -> (Uuid, String) {
    use crate::auth::ACCESS_TOKEN_TTL;
    use crate::store::{CreateSessionInput, CreateUserInput, UserStore, ROLE_USER};

    let user = store
        .create_user(CreateUserInput {
            email: email.into(),
            display_name: email.into(),
            password_hash: "hash".into(),
            role: ROLE_USER.into(),
            status: STATUS_ACTIVE.into(),
            must_change_password: false,
        })
        .await
        .unwrap();
    let sess = store
        .create_user_session(CreateSessionInput {
            user_id: user.id,
            device_id: None,
            family_id: None,
            token_hash: format!("{:064x}", user.id.as_u128()),
            expires_at: Utc::now() + chrono::Duration::hours(24),
            client_info: "test".into(),
        })
        .await
        .unwrap();
    let token = auth_authority
        .issue_access_token_for_user(&user, sess.id, None, ACCESS_TOKEN_TTL)
        .unwrap();
    (user.id, token)
}

async fn register_authed_peer_helper(
    addr: SocketAddr,
    device_key: &str,
    hostname: &str,
    os: &str,
    access_token: Option<&str>,
    allow_remote_assist: Option<bool>,
    allow_remote_control: Option<bool>,
) -> (TcpStream, String) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    write_signal_frame(
        &mut stream,
        &SignalMsg::Register {
            device_id: None,
            device_key: device_key.into(),
            hostname: hostname.into(),
            os: os.into(),
            app_version: "0.2.5".into(),
            arch: "arm64".into(),
            cpu_model: String::new(),
            mac_address: String::new(),
            total_memory_mb: 0,
            os_version: String::new(),
            gpu_model: String::new(),
            device_group: String::new(),
            lan_addrs: vec![],
            access_token: access_token.map(str::to_string),
            device_pubkey: None,
            allow_remote_assist,
            allow_remote_control,
            mac_addr: None,
            wol_enabled: None,
            nat_type: None,
            nat_port_delta: None,
            nat_port_range: None,
            nat_filtering: None,
            rcp2_v2: false,
            tcp_punch: false,
            power_control_capable: None,
        },
    )
    .await
    .unwrap();
    let device_id = match read_signal_frame(&mut stream).await.unwrap().unwrap() {
        SignalMsg::Registered { device_id, .. } => device_id,
        other => panic!("expected Registered, got {other:?}"),
    };
    (stream, device_id)
}
