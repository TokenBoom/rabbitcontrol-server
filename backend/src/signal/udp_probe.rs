use std::io;
use std::net::{SocketAddr, SocketAddrV6};
use std::sync::Arc;
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::sync::{mpsc, watch};
use tracing::{debug, info, warn};

use crate::store::is_valid_device_id;

use super::codec_udp::{
    canonical_ip, canonical_socket_addr, constant_time_eq_bytes, DecodedUdpProbe, UdpProbeResponse,
};
use super::hub::SignalHub;
use super::state::{wait_external_shutdown, SignalTaskGuard};
use super::types::{
    ACCEPT_ERROR_BACKOFF, ANONYMOUS_DEVICE_ID, UDP_PROBE_V3_FLAG_NO_PERSIST,
    UDP_PROBE_V3_FLAG_REPLY_ALT_IP, UDP_PROBE_V3_FLAG_REPLY_ALT_PORT,
};
use super::validation::check_sliding_window_rate_limit;

const UDP_EPHEMERAL_UPDATE_TIMEOUT: Duration = Duration::from_millis(200);
const UDP_EPHEMERAL_QUEUE_CAPACITY: usize = 1_024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UdpPersistMode {
    Primary,
    ExtraEgressOnly,
}

/// RAII guard that registers a secondary UDP probe socket on `SignalHub` for `RCSP v3`
/// cross-port filtering replies and clears it on drop only when the slot still points to
/// this exact `Arc<UdpSocket>` instance.
struct AltReplySocketGuard {
    hub: Arc<SignalHub>,
    socket: Arc<UdpSocket>,
}

impl AltReplySocketGuard {
    fn register(hub: Arc<SignalHub>, socket: Arc<UdpSocket>) -> Self {
        let mut slot = hub
            .udp_alt_reply_socket
            .write()
            .unwrap_or_else(|e| e.into_inner());
        *slot = Some(Arc::clone(&socket));
        drop(slot);
        Self { hub, socket }
    }
}

impl Drop for AltReplySocketGuard {
    fn drop(&mut self) {
        let mut slot = self
            .hub
            .udp_alt_reply_socket
            .write()
            .unwrap_or_else(|e| e.into_inner());
        if slot
            .as_ref()
            .is_some_and(|cur| Arc::ptr_eq(cur, &self.socket))
        {
            *slot = None;
        }
    }
}

/// Adapt a canonical client `SocketAddr` to match the address family of `reply_sock_local`
/// before calling `send_to` on a secondary reply socket.
///
/// - `V4` socket + `V4` target -> `Some(target)`
/// - `V4` socket + `V6` target -> `None` (incompatible family, skip safely)
/// - `V6` socket + `V6` target -> `Some(target)`
/// - `V6` socket + `V4` target -> `Some([::ffff:v4]:port)` only when `reply_sock_local` is
///   unspecified (`[::]`, dual-stack); explicit IPv6 unicast bindings (e.g. `[::1]`) return `None`.
pub(super) fn adapt_target_for_udp_socket(
    reply_sock_local: SocketAddr,
    canonical_src: SocketAddr,
) -> Option<SocketAddr> {
    let canonical_src = canonical_socket_addr(canonical_src);
    match (reply_sock_local, canonical_src) {
        (SocketAddr::V4(_), SocketAddr::V4(_)) => Some(canonical_src),
        (SocketAddr::V4(_), SocketAddr::V6(_)) => None,
        (SocketAddr::V6(_), SocketAddr::V6(_)) => Some(canonical_src),
        (SocketAddr::V6(local_v6), SocketAddr::V4(src_v4)) => {
            if local_v6.ip().is_unspecified() {
                Some(SocketAddr::V6(SocketAddrV6::new(
                    src_v4.ip().to_ipv6_mapped(),
                    src_v4.port(),
                    0,
                    0,
                )))
            } else {
                None
            }
        }
    }
}

impl SignalHub {
    /// Serve UDP STUN-lite probes (`RCSP` -> `RCSA`) on a bound `UdpSocket` until `shutdown_all()`.
    pub async fn serve_udp_probe_on_socket(
        self: Arc<Self>,
        socket: Arc<UdpSocket>,
    ) -> std::io::Result<()> {
        self.serve_udp_probe_on_socket_inner(socket, None, UdpPersistMode::Primary)
            .await
    }

    /// Serve UDP STUN-lite probes on a bound `UdpSocket`, exiting cleanly on either
    /// external `shutdown` signal or `shutdown_all()`.
    pub async fn serve_udp_probe_on_socket_with_shutdown(
        self: Arc<Self>,
        socket: Arc<UdpSocket>,
        shutdown: watch::Receiver<bool>,
    ) -> std::io::Result<()> {
        self.serve_udp_probe_on_socket_inner(socket, Some(shutdown), UdpPersistMode::Primary)
            .await
    }

    /// Serve secondary UDP STUN-lite probes (`RCSP` -> `RCSA`) that persist authenticated
    /// multi-egress IPv4 candidates without overwriting primary `EphemeralStore` state.
    pub async fn serve_udp_probe_alt_on_socket(
        self: Arc<Self>,
        socket: Arc<UdpSocket>,
    ) -> std::io::Result<()> {
        self.serve_udp_probe_on_socket_inner(socket, None, UdpPersistMode::ExtraEgressOnly)
            .await
    }

    /// Serve secondary UDP STUN-lite probes on a bound `UdpSocket`, exiting cleanly on
    /// either external `shutdown` signal or `shutdown_all()`.
    pub async fn serve_udp_probe_alt_on_socket_with_shutdown(
        self: Arc<Self>,
        socket: Arc<UdpSocket>,
        shutdown: watch::Receiver<bool>,
    ) -> std::io::Result<()> {
        self.serve_udp_probe_on_socket_inner(
            socket,
            Some(shutdown),
            UdpPersistMode::ExtraEgressOnly,
        )
        .await
    }

    /// Bind a UDP socket on `addr` and serve UDP STUN-lite probes.
    pub async fn serve_udp_probe(self: Arc<Self>, addr: SocketAddr) -> std::io::Result<()> {
        let socket = Arc::new(crate::net::bind_udp_socket(addr)?);
        info!(%addr, "UDP STUN-lite probe listener started");
        self.serve_udp_probe_on_socket(socket).await
    }

    async fn serve_udp_probe_on_socket_inner(
        self: Arc<Self>,
        socket: Arc<UdpSocket>,
        mut shutdown: Option<watch::Receiver<bool>>,
        persist_mode: UdpPersistMode,
    ) -> std::io::Result<()> {
        let _alt_reply_guard = (persist_mode == UdpPersistMode::ExtraEgressOnly)
            .then(|| AltReplySocketGuard::register(Arc::clone(&self), Arc::clone(&socket)));

        let server_shutdown = self.shutdown.cancelled();
        tokio::pin!(server_shutdown);
        let external_shutdown = wait_external_shutdown(&mut shutdown);
        tokio::pin!(external_shutdown);

        // Bounded background queue for ephemeral UDP endpoint updates so Redis/backend latency
        // never head-of-line blocks UDP `RCSA` responses.
        let (udp_update_tx, mut rx) =
            mpsc::channel::<(String, SocketAddr, u64)>(UDP_EPHEMERAL_QUEUE_CAPACITY);
        let worker_hub = Arc::clone(&self);
        let worker_guard = SignalTaskGuard::enter(Arc::clone(&self));
        let worker_handle = tokio::spawn(async move {
            let _guard = worker_guard;
            let worker_shutdown = worker_hub.shutdown.cancelled();
            tokio::pin!(worker_shutdown);
            loop {
                let next = tokio::select! {
                    biased;
                    _ = &mut worker_shutdown => break,
                    item = rx.recv() => match item {
                        Some(entry) => entry,
                        None => break,
                    },
                };
                let (device_id, canonical_src, conn_id) = next;
                let still_current = worker_hub
                    .peers
                    .get(&device_id)
                    .is_some_and(|peer| peer.conn_id == conn_id);
                if !still_current {
                    debug!(
                        %device_id,
                        %canonical_src,
                        conn_id,
                        ?persist_mode,
                        "dropping stale queued public UDP update for replaced/disconnected peer"
                    );
                    continue;
                }
                let update_fut = async {
                    match persist_mode {
                        UdpPersistMode::Primary => {
                            worker_hub
                                .ephemeral
                                .set_public_udp(
                                    &device_id,
                                    canonical_src,
                                    worker_hub.config.udp_ttl,
                                )
                                .await
                        }
                        UdpPersistMode::ExtraEgressOnly => {
                            worker_hub
                                .ephemeral
                                .add_extra_public_udp(
                                    &device_id,
                                    canonical_src,
                                    worker_hub.config.udp_ttl,
                                )
                                .await
                        }
                    }
                };
                match tokio::time::timeout(UDP_EPHEMERAL_UPDATE_TIMEOUT, update_fut).await {
                    Ok(Ok(())) => {}
                    Ok(Err(err)) => {
                        warn!(
                            %device_id,
                            %canonical_src,
                            ?persist_mode,
                            error = %err,
                            "failed to store public UDP endpoint"
                        );
                    }
                    Err(_) => {
                        warn!(
                            %device_id,
                            %canonical_src,
                            ?persist_mode,
                            "timed out storing public UDP endpoint"
                        );
                    }
                }
            }
        });

        let mut buf = [0u8; 256];
        loop {
            if self.shutdown.is_cancelled() {
                break;
            }
            let received = tokio::select! {
                biased;
                _ = &mut server_shutdown => break,
                _ = &mut external_shutdown => break,
                res = socket.recv_from(&mut buf) => res,
            };

            let (n, src_addr) = match received {
                Ok(pair) => pair,
                Err(err)
                    if matches!(
                        err.kind(),
                        io::ErrorKind::Interrupted
                            | io::ErrorKind::WouldBlock
                            | io::ErrorKind::ConnectionReset
                            | io::ErrorKind::ConnectionRefused
                    ) =>
                {
                    debug!(error = %err, "transient UDP recv_from error; continuing");
                    continue;
                }
                Err(err) => {
                    warn!(error = %err, "UDP recv_from error; backing off 50ms");
                    tokio::select! {
                        biased;
                        _ = &mut server_shutdown => break,
                        _ = &mut external_shutdown => break,
                        _ = tokio::time::sleep(ACCEPT_ERROR_BACKOFF) => {}
                    }
                    continue;
                }
            };

            let canonical_src = canonical_socket_addr(src_addr);

            // Per-source-IP (/32 IPv4, /64 IPv6) UDP rate limit mitigates reflection/amplification & floods.
            if !check_sliding_window_rate_limit(
                &self.udp_rate_limits,
                crate::net::rate_limit_ip_key(canonical_src.ip()),
                self.config.udp_rate_limit_max,
                self.config.udp_rate_limit_window,
            ) {
                debug!(%canonical_src, "dropping rate-limited UDP RCSP probe");
                continue;
            }

            let req = match DecodedUdpProbe::decode(&buf[..n]) {
                Ok(req) => req,
                Err(err) => {
                    debug!(%canonical_src, bytes = n, error = %err, "dropping malformed UDP RCSP packet");
                    continue;
                }
            };

            if let DecodedUdpProbe::V3(ref v3) = req {
                // RCSP v3 strictly requires pre-authentication BEFORE any `send_to` to
                // eliminate anonymous reflection/amplification. Invalid or unauthenticated
                // packets are silently dropped with zero replies.
                if v3.device_id == ANONYMOUS_DEVICE_ID || !is_valid_device_id(&v3.device_id) {
                    debug!(
                        %canonical_src,
                        device_id = %v3.device_id,
                        "dropping anonymous or invalid-device RCSP v3 packet"
                    );
                    continue;
                }
                let Some(conn_id) = self.peers.get(&v3.device_id).and_then(|peer| {
                    peer.udp_probe_token
                        .is_some_and(|expected| constant_time_eq_bytes(&expected, &v3.token))
                        .then_some(peer.conn_id)
                }) else {
                    debug!(
                        %canonical_src,
                        device_id = %v3.device_id,
                        "dropping unauthenticated RCSP v3 packet without reply"
                    );
                    continue;
                };

                if (v3.flags & UDP_PROBE_V3_FLAG_REPLY_ALT_PORT) != 0 {
                    if persist_mode != UdpPersistMode::Primary {
                        debug!(
                            %canonical_src,
                            device_id = %v3.device_id,
                            ?persist_mode,
                            "ignoring RCSP v3 alt-port reply request on non-primary UDP listener"
                        );
                        continue;
                    }
                    if let Some(alt_sock) = self.udp_alt_reply_socket_snapshot() {
                        if Arc::ptr_eq(&alt_sock, &socket) {
                            debug!(
                                %canonical_src,
                                device_id = %v3.device_id,
                                "ignoring RCSP v3 alt-port reply request because alt socket matches receiving socket"
                            );
                            continue;
                        }
                        match alt_sock.local_addr() {
                            Ok(alt_local) => {
                                if let Some(target_addr) =
                                    adapt_target_for_udp_socket(alt_local, canonical_src)
                                {
                                    let resp = UdpProbeResponse {
                                        observed_addr: canonical_src,
                                        nonce: v3.nonce,
                                    }
                                    .encode();
                                    if let Err(err) = alt_sock.send_to(&resp, target_addr).await {
                                        debug!(
                                            %target_addr,
                                            error = %err,
                                            "failed to send RCSP v3 alt-port RCSA reply"
                                        );
                                    }
                                } else {
                                    debug!(
                                        %alt_local,
                                        %canonical_src,
                                        "skipping RCSP v3 alt-port reply due to incompatible address family"
                                    );
                                }
                            }
                            Err(err) => {
                                debug!(error = %err, "failed to read alt UDP socket local_addr");
                            }
                        }
                    }
                    continue;
                }

                if (v3.flags & UDP_PROBE_V3_FLAG_REPLY_ALT_IP) != 0 {
                    debug!(
                        %canonical_src,
                        device_id = %v3.device_id,
                        "ignoring RCSP v3 alt-ip reply request (no in-process alt-ip socket)"
                    );
                    continue;
                }

                let resp = UdpProbeResponse {
                    observed_addr: canonical_src,
                    nonce: v3.nonce,
                }
                .encode();
                if let Err(err) = socket.send_to(&resp, src_addr).await {
                    debug!(%src_addr, error = %err, "failed to send UDP RCSP v3 RCSA reply");
                }

                if (v3.flags & UDP_PROBE_V3_FLAG_NO_PERSIST) == 0 {
                    let should_persist = match persist_mode {
                        UdpPersistMode::Primary => true,
                        UdpPersistMode::ExtraEgressOnly => canonical_src.is_ipv4(),
                    };
                    if should_persist {
                        if let Err(err) =
                            udp_update_tx.try_send((v3.device_id.clone(), canonical_src, conn_id))
                        {
                            debug!(
                                %canonical_src,
                                error = %err,
                                "dropping public UDP update for RCSP v3 because background queue is full/closed"
                            );
                        }
                    }
                }
                continue;
            }

            let req_device_id = req.device_id();
            if req_device_id != ANONYMOUS_DEVICE_ID && !is_valid_device_id(req_device_id) {
                debug!(
                    %canonical_src,
                    device_id = %req_device_id,
                    "dropping UDP RCSP packet with invalid device_id"
                );
                continue;
            }

            // Reply `RCSA` BEFORE updating ephemeral storage so backend latency never
            // delays STUN-lite echo. Send back to original `src_addr` for dual-stack sockets.
            let resp = UdpProbeResponse {
                observed_addr: canonical_src,
                nonce: req.nonce(),
            }
            .encode();

            if let Err(err) = socket.send_to(&resp, src_addr).await {
                debug!(%src_addr, error = %err, "failed to send UDP RCSA reply");
            }

            // Persist public UDP endpoint only for authenticated online devices:
            // - Primary: RCSP v1 (matching canonical TCP IP) or RCSP v2 (16B udp_probe_token)
            // - ExtraEgressOnly (alt port): RCSP v2 with valid token + IPv4 source only
            if req_device_id != ANONYMOUS_DEVICE_ID {
                let authorized_conn_id = match persist_mode {
                    UdpPersistMode::Primary => match &req {
                        DecodedUdpProbe::V1(v1) => self.peers.get(&v1.device_id).and_then(|peer| {
                            (canonical_ip(peer.remote_addr.ip()) == canonical_src.ip())
                                .then_some(peer.conn_id)
                        }),
                        DecodedUdpProbe::V2(v2) => self.peers.get(&v2.device_id).and_then(|peer| {
                            peer.udp_probe_token
                                .is_some_and(|expected| {
                                    constant_time_eq_bytes(&expected, &v2.token)
                                })
                                .then_some(peer.conn_id)
                        }),
                        DecodedUdpProbe::V3(_) => None,
                    },
                    UdpPersistMode::ExtraEgressOnly => {
                        if canonical_src.is_ipv4() {
                            match &req {
                                DecodedUdpProbe::V2(v2) => {
                                    self.peers.get(&v2.device_id).and_then(|peer| {
                                        peer.udp_probe_token
                                            .is_some_and(|expected| {
                                                constant_time_eq_bytes(&expected, &v2.token)
                                            })
                                            .then_some(peer.conn_id)
                                    })
                                }
                                DecodedUdpProbe::V1(_) | DecodedUdpProbe::V3(_) => None,
                            }
                        } else {
                            None
                        }
                    }
                };
                if let Some(conn_id) = authorized_conn_id {
                    if let Err(err) =
                        udp_update_tx.try_send((req_device_id.to_string(), canonical_src, conn_id))
                    {
                        debug!(%canonical_src, error = %err, "dropping public UDP update because background queue is full/closed");
                    }
                } else {
                    debug!(
                        device_id = %req_device_id,
                        %canonical_src,
                        ?persist_mode,
                        "ignoring UDP endpoint update for offline device, mismatched IP, unsupported probe version/family, or invalid probe token"
                    );
                }
            }
        }

        drop(udp_update_tx);
        let _ = tokio::time::timeout(
            UDP_EPHEMERAL_UPDATE_TIMEOUT + Duration::from_millis(100),
            worker_handle,
        )
        .await;
        Ok(())
    }
}
