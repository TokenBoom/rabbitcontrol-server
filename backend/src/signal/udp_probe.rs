use std::io;
use std::net::SocketAddr;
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
use super::types::{ACCEPT_ERROR_BACKOFF, ANONYMOUS_DEVICE_ID};
use super::validation::check_sliding_window_rate_limit;

const UDP_EPHEMERAL_UPDATE_TIMEOUT: Duration = Duration::from_millis(200);
const UDP_EPHEMERAL_QUEUE_CAPACITY: usize = 1_024;

impl SignalHub {
    /// Serve UDP STUN-lite probes (`RCSP` -> `RCSA`) on a bound `UdpSocket` until `shutdown_all()`.
    pub async fn serve_udp_probe_on_socket(
        self: Arc<Self>,
        socket: Arc<UdpSocket>,
    ) -> std::io::Result<()> {
        self.serve_udp_probe_on_socket_inner(socket, None, true)
            .await
    }

    /// Serve UDP STUN-lite probes on a bound `UdpSocket`, exiting cleanly on either
    /// external `shutdown` signal or `shutdown_all()`.
    pub async fn serve_udp_probe_on_socket_with_shutdown(
        self: Arc<Self>,
        socket: Arc<UdpSocket>,
        shutdown: watch::Receiver<bool>,
    ) -> std::io::Result<()> {
        self.serve_udp_probe_on_socket_inner(socket, Some(shutdown), true)
            .await
    }

    /// Serve secondary UDP STUN-lite echo-only probes (`RCSP` -> `RCSA`) without updating `EphemeralStore`.
    pub async fn serve_udp_probe_alt_on_socket(
        self: Arc<Self>,
        socket: Arc<UdpSocket>,
    ) -> std::io::Result<()> {
        self.serve_udp_probe_on_socket_inner(socket, None, false)
            .await
    }

    /// Serve secondary UDP STUN-lite echo-only probes on a bound `UdpSocket`, exiting cleanly on
    /// either external `shutdown` signal or `shutdown_all()`.
    pub async fn serve_udp_probe_alt_on_socket_with_shutdown(
        self: Arc<Self>,
        socket: Arc<UdpSocket>,
        shutdown: watch::Receiver<bool>,
    ) -> std::io::Result<()> {
        self.serve_udp_probe_on_socket_inner(socket, Some(shutdown), false)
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
        persist_endpoints: bool,
    ) -> std::io::Result<()> {
        let server_shutdown = self.shutdown.cancelled();
        tokio::pin!(server_shutdown);
        let external_shutdown = wait_external_shutdown(&mut shutdown);
        tokio::pin!(external_shutdown);

        // Bounded background queue for `set_public_udp` updates so Redis/backend latency
        // never head-of-line blocks UDP `RCSA` responses. Disabled on the secondary alt port.
        let (udp_update_tx, worker_handle) = if persist_endpoints {
            let (tx, mut rx) = mpsc::channel::<(String, SocketAddr)>(UDP_EPHEMERAL_QUEUE_CAPACITY);
            let worker_hub = Arc::clone(&self);
            let worker_guard = SignalTaskGuard::enter(Arc::clone(&self));
            let handle = tokio::spawn(async move {
                let _guard = worker_guard;
                let worker_shutdown = worker_hub.shutdown.cancelled();
                tokio::pin!(worker_shutdown);
                loop {
                    let next = tokio::select! {
                        biased;
                        _ = &mut worker_shutdown => break,
                        item = rx.recv() => match item {
                            Some(pair) => pair,
                            None => break,
                        },
                    };
                    let (device_id, canonical_src) = next;
                    match tokio::time::timeout(
                        UDP_EPHEMERAL_UPDATE_TIMEOUT,
                        worker_hub.ephemeral.set_public_udp(
                            &device_id,
                            canonical_src,
                            worker_hub.config.udp_ttl,
                        ),
                    )
                    .await
                    {
                        Ok(Ok(())) => {}
                        Ok(Err(err)) => {
                            warn!(
                                %device_id,
                                %canonical_src,
                                error = %err,
                                "failed to store public UDP endpoint"
                            );
                        }
                        Err(_) => {
                            warn!(
                                %device_id,
                                %canonical_src,
                                "timed out storing public UDP endpoint"
                            );
                        }
                    }
                }
            });
            (Some(tx), Some(handle))
        } else {
            (None, None)
        };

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

            // Secondary alt port is echo-only and must never overwrite primary EphemeralStore state.
            let Some(ref tx) = udp_update_tx else {
                continue;
            };

            // Persist public UDP endpoint only for authenticated online devices:
            // - RCSP v1: matching canonical TCP remote IP
            // - RCSP v2: constant-time verification of the 16B udp_probe_token (supports multi-egress / dual-stack)
            if req_device_id != ANONYMOUS_DEVICE_ID {
                let authorized = match &req {
                    DecodedUdpProbe::V1(v1) => self.peers.get(&v1.device_id).is_some_and(|peer| {
                        canonical_ip(peer.remote_addr.ip()) == canonical_src.ip()
                    }),
                    DecodedUdpProbe::V2(v2) => self.peers.get(&v2.device_id).is_some_and(|peer| {
                        peer.udp_probe_token
                            .is_some_and(|expected| constant_time_eq_bytes(&expected, &v2.token))
                    }),
                };
                if authorized {
                    if let Err(err) = tx.try_send((req_device_id.to_string(), canonical_src)) {
                        debug!(%canonical_src, error = %err, "dropping public UDP update because background queue is full/closed");
                    }
                } else {
                    debug!(
                        device_id = %req_device_id,
                        %canonical_src,
                        "ignoring UDP endpoint update for offline device, mismatched IP, or invalid probe token"
                    );
                }
            }
        }

        drop(udp_update_tx);
        if let Some(handle) = worker_handle {
            let _ = tokio::time::timeout(
                UDP_EPHEMERAL_UPDATE_TIMEOUT + Duration::from_millis(100),
                handle,
            )
            .await;
        }
        Ok(())
    }
}
