use std::io;
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot, watch, OwnedSemaphorePermit};
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;
use tracing::{debug, info, warn};

use crate::generated::error_codes::wire as err_code;
use crate::store::{is_valid_device_id, normalize_device_id};

use super::codec_tcp::{encode_signal_frame, read_signal_frame, write_frame_with_timeout};
use super::codec_udp::{canonical_socket_addr, constant_time_eq_bytes};
use super::hub::SignalHub;
use super::register::ActivationInput;
use super::state::{wait_external_shutdown, wait_kicked, ActivePeer, PeerCancel, SignalTaskGuard};
use super::types::{
    SignalError, SignalMsg, ACCEPT_ERROR_BACKOFF, MAX_NONCE_LEN, UDP_PROBE_TOKEN_LEN,
};
use super::validation::{check_sliding_window_rate_limit, validate_ascii_token};

const SIGNAL_TCP_KEEPALIVE_TIME: Duration = Duration::from_secs(30);
const SIGNAL_TCP_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(10);
const SIGNAL_TCP_KEEPALIVE_RETRIES: u32 = 3;

fn tune_signal_socket(stream: &TcpStream, peer_addr: SocketAddr) {
    crate::net::configure_tcp_keepalive_and_nodelay(
        stream,
        peer_addr,
        SIGNAL_TCP_KEEPALIVE_TIME,
        SIGNAL_TCP_KEEPALIVE_INTERVAL,
        SIGNAL_TCP_KEEPALIVE_RETRIES,
        "signaling",
    );
}

struct PeerLoopCtx<'a> {
    device_id: &'a str,
    conn_id: u64,
    remote_addr: SocketAddr,
    cancel: &'a PeerCancel,
    tx: &'a mpsc::Sender<SignalMsg>,
}

impl SignalHub {
    /// Serve native TCP framed signaling connections on a bound `TcpListener` until `shutdown_all()`.
    pub async fn serve_tcp_signaling_on_listener(
        self: Arc<Self>,
        listener: TcpListener,
    ) -> std::io::Result<()> {
        self.serve_signaling_on_listener_inner(listener, None, None)
            .await
    }

    /// Serve native TCP framed signaling connections on a bound `TcpListener`, exiting cleanly
    /// on either external `shutdown` signal or `shutdown_all()`.
    pub async fn serve_tcp_signaling_on_listener_with_shutdown(
        self: Arc<Self>,
        listener: TcpListener,
        shutdown: watch::Receiver<bool>,
    ) -> std::io::Result<()> {
        self.serve_signaling_on_listener_inner(listener, None, Some(shutdown))
            .await
    }

    /// Serve TLS 1.3 framed signaling connections on a bound `TcpListener` until `shutdown_all()`.
    pub async fn serve_tls_signaling_on_listener(
        self: Arc<Self>,
        listener: TcpListener,
        tls_config: Arc<rustls::ServerConfig>,
    ) -> std::io::Result<()> {
        self.serve_signaling_on_listener_inner(listener, Some(TlsAcceptor::from(tls_config)), None)
            .await
    }

    /// Serve TLS 1.3 framed signaling connections on a bound `TcpListener`, exiting cleanly
    /// on either external `shutdown` signal or `shutdown_all()`.
    pub async fn serve_tls_signaling_on_listener_with_shutdown(
        self: Arc<Self>,
        listener: TcpListener,
        tls_config: Arc<rustls::ServerConfig>,
        shutdown: watch::Receiver<bool>,
    ) -> std::io::Result<()> {
        self.serve_signaling_on_listener_inner(
            listener,
            Some(TlsAcceptor::from(tls_config)),
            Some(shutdown),
        )
        .await
    }

    /// Bind a TCP listener on `addr` and serve native TCP framed signaling (NO WebSocket).
    pub async fn serve_tcp_signaling(self: Arc<Self>, addr: SocketAddr) -> std::io::Result<()> {
        let listener = crate::bind_tcp_listener(addr, crate::DEFAULT_TCP_LISTEN_BACKLOG)?;
        info!(%addr, "native TCP framed signaling listener started");
        self.serve_tcp_signaling_on_listener(listener).await
    }

    pub async fn handle_tcp_connection(
        self: Arc<Self>,
        stream: TcpStream,
        remote_addr: SocketAddr,
    ) {
        let _task_guard = SignalTaskGuard::enter(Arc::clone(&self));
        tune_signal_socket(&stream, remote_addr);
        self.handle_stream_connection_inner(stream, remote_addr, None)
            .await;
    }

    async fn serve_signaling_on_listener_inner(
        self: Arc<Self>,
        listener: TcpListener,
        tls_acceptor: Option<TlsAcceptor>,
        mut shutdown: Option<watch::Receiver<bool>>,
    ) -> std::io::Result<()> {
        let server_shutdown = self.shutdown.cancelled();
        tokio::pin!(server_shutdown);
        let external_shutdown = wait_external_shutdown(&mut shutdown);
        tokio::pin!(external_shutdown);

        loop {
            if self.shutdown.is_cancelled() {
                return Ok(());
            }

            // Acquire a connection permit before accept() to bound concurrent TCP connections.
            let permit = tokio::select! {
                biased;
                _ = &mut server_shutdown => return Ok(()),
                _ = &mut external_shutdown => return Ok(()),
                res = self.conn_semaphore.clone().acquire_owned() => match res {
                    Ok(permit) => permit,
                    Err(_) => return Ok(()),
                },
            };

            let accepted = tokio::select! {
                biased;
                _ = &mut server_shutdown => return Ok(()),
                _ = &mut external_shutdown => return Ok(()),
                res = listener.accept() => res,
            };

            let (stream, peer_addr) = match accepted {
                Ok(pair) => pair,
                Err(err)
                    if matches!(
                        err.kind(),
                        io::ErrorKind::ConnectionReset
                            | io::ErrorKind::ConnectionAborted
                            | io::ErrorKind::Interrupted
                    ) =>
                {
                    drop(permit);
                    continue;
                }
                Err(err) => {
                    drop(permit);
                    warn!(error = %err, "TCP signaling accept error; backing off 50ms");
                    tokio::select! {
                        biased;
                        _ = &mut server_shutdown => return Ok(()),
                        _ = &mut external_shutdown => return Ok(()),
                        _ = tokio::time::sleep(ACCEPT_ERROR_BACKOFF) => {}
                    }
                    continue;
                }
            };

            let spawn_conn = |stream: TcpStream,
                              peer_addr: SocketAddr,
                              permit: OwnedSemaphorePermit| {
                let hub = Arc::clone(&self);
                let task_guard = SignalTaskGuard::enter(Arc::clone(&self));
                let tls_acceptor = tls_acceptor.clone();
                tokio::spawn(async move {
                    let _task_guard = task_guard;
                    tune_signal_socket(&stream, peer_addr);
                    if let Some(acceptor) = tls_acceptor {
                        let tls_res = tokio::select! {
                            biased;
                            _ = hub.shutdown.cancelled() => return,
                            res = tokio::time::timeout(hub.config.handshake_timeout, acceptor.accept(stream)) => res,
                        };
                        match tls_res {
                            Ok(Ok(tls_stream)) => {
                                hub.handle_stream_connection_inner(
                                    tls_stream,
                                    peer_addr,
                                    Some(permit),
                                )
                                .await;
                            }
                            Ok(Err(err)) => {
                                debug!(%peer_addr, error = %err, "signaling TLS handshake failed");
                            }
                            Err(_) => {
                                debug!(%peer_addr, "signaling TLS handshake timed out");
                            }
                        }
                    } else {
                        hub.handle_stream_connection_inner(stream, peer_addr, Some(permit))
                            .await;
                    }
                });
            };

            spawn_conn(stream, peer_addr, permit);

            // Drain up to ACCEPT_BURST_CAP - 1 additional already-queued connections per wakeup
            // (absorbing reconnect storms without starving the accept loop) while acquiring a
            // semaphore permit before every non-blocking poll_accept.
            for _ in 1..crate::net::ACCEPT_BURST_CAP {
                if self.shutdown.is_cancelled() {
                    return Ok(());
                }
                let ext_done = std::future::poll_fn(|cx| {
                    std::task::Poll::Ready(
                        std::future::Future::poll(external_shutdown.as_mut(), cx).is_ready(),
                    )
                })
                .await;
                if ext_done {
                    return Ok(());
                }
                let Ok(burst_permit) = self.conn_semaphore.clone().try_acquire_owned() else {
                    break;
                };
                let next = std::future::poll_fn(|cx| match listener.poll_accept(cx) {
                    std::task::Poll::Ready(res) => std::task::Poll::Ready(Some(res)),
                    std::task::Poll::Pending => std::task::Poll::Ready(None),
                })
                .await;
                match next {
                    Some(Ok((s2, p2))) => spawn_conn(s2, p2, burst_permit),
                    Some(Err(err))
                        if matches!(
                            err.kind(),
                            io::ErrorKind::ConnectionReset
                                | io::ErrorKind::ConnectionAborted
                                | io::ErrorKind::Interrupted
                        ) =>
                    {
                        drop(burst_permit);
                    }
                    Some(Err(err)) => {
                        drop(burst_permit);
                        warn!(error = %err, "TCP signaling accept error; backing off 50ms");
                        tokio::select! {
                            biased;
                            _ = &mut server_shutdown => return Ok(()),
                            _ = &mut external_shutdown => return Ok(()),
                            _ = tokio::time::sleep(ACCEPT_ERROR_BACKOFF) => {}
                        }
                        break;
                    }
                    None => {
                        drop(burst_permit);
                        break;
                    }
                }
            }
        }
    }

    fn spawn_peer_writer<S>(
        &self,
        mut writer: WriteHalf<S>,
        mut rx: mpsc::Receiver<SignalMsg>,
        cancel: &PeerCancel,
        writer_device_id: String,
    ) -> (JoinHandle<()>, oneshot::Receiver<()>)
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (writer_done_tx, writer_done_rx) = oneshot::channel::<()>();
        let mut writer_cancel_rx = cancel.subscribe();
        let write_timeout = self.config.write_timeout;
        let handle = tokio::spawn(async move {
            let mut kicked_reason: Option<String> = None;

            loop {
                let next_msg = tokio::select! {
                    biased;
                    reason = wait_kicked(&mut writer_cancel_rx) => {
                        kicked_reason = Some(reason);
                        break;
                    }
                    msg = rx.recv() => match msg {
                        Some(msg) => msg,
                        None => break,
                    },
                };

                let is_kicked = matches!(next_msg, SignalMsg::Kicked { .. });

                // H5: Encode before writing and skip unencodable/oversized frames instead of
                // tearing down the victim peer's connection.
                let encoded = match encode_signal_frame(&next_msg) {
                    Ok(frame) => frame,
                    Err(err @ (SignalError::FrameTooLarge(_) | SignalError::Json(_))) => {
                        warn!(
                            device_id = %writer_device_id,
                            error = %err,
                            "skipping oversized or unencodable outbound signaling frame"
                        );
                        continue;
                    }
                    Err(err) => {
                        warn!(
                            device_id = %writer_device_id,
                            error = %err,
                            "skipping invalid outbound signaling frame"
                        );
                        continue;
                    }
                };

                let write_outcome = tokio::select! {
                    biased;
                    _ = wait_kicked(&mut writer_cancel_rx) => {
                        // Cancelled while blocked mid-write on a stalled socket; abort immediately.
                        break;
                    }
                    res = tokio::time::timeout(write_timeout, async {
                        writer.write_all(&encoded).await?;
                        writer.flush().await
                    }) => res,
                };

                match write_outcome {
                    Ok(Ok(())) => {
                        if is_kicked {
                            break;
                        }
                    }
                    Ok(Err(_)) | Err(_) => {
                        break;
                    }
                }
            }

            if let Some(reason) = kicked_reason {
                write_frame_with_timeout(&mut writer, &SignalMsg::Kicked { reason }, write_timeout)
                    .await;
            }

            let _ = writer.shutdown().await;
            let _ = writer_done_tx.send(());
        });
        (handle, writer_done_rx)
    }

    async fn run_peer_reader_loop<S>(
        self: &Arc<Self>,
        reader: &mut ReadHalf<S>,
        writer_done_rx: &mut oneshot::Receiver<()>,
        ctx: &PeerLoopCtx<'_>,
    ) -> (String, bool)
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let mut reader_cancel_rx = ctx.cancel.subscribe();
        let mut abort_writer_immediately = false;
        let disconnect_reason: String;
        loop {
            if ctx.cancel.is_kicked() {
                disconnect_reason = ctx
                    .cancel
                    .kick_reason()
                    .map(|r| format!("kicked:{r}"))
                    .unwrap_or_else(|| "kicked".to_string());
                break;
            }
            if self.shutdown.is_cancelled() {
                disconnect_reason = "server_shutdown".to_string();
                break;
            }
            let next = tokio::select! {
                biased;
                reason = wait_kicked(&mut reader_cancel_rx) => {
                    disconnect_reason = format!("kicked:{reason}");
                    break;
                }
                _ = self.shutdown.cancelled() => {
                    disconnect_reason = "server_shutdown".to_string();
                    ctx.cancel.kick(err_code::SERVER_SHUTDOWN);
                    break;
                }
                _ = &mut *writer_done_rx => {
                    disconnect_reason = "writer_closed".to_string();
                    break;
                }
                res = tokio::time::timeout(
                    self.config.read_idle_timeout,
                    read_signal_frame(reader),
                ) => res,
            };

            match next {
                Ok(Ok(Some(msg))) => {
                    if !self.is_active_conn(ctx.device_id, ctx.conn_id, ctx.cancel) {
                        disconnect_reason = ctx
                            .cancel
                            .kick_reason()
                            .map(|r| format!("kicked:{r}"))
                            .unwrap_or_else(|| "replaced".to_string());
                        break;
                    }
                    self.handle_peer_message(ctx.device_id, ctx.conn_id, ctx.cancel, ctx.tx, msg)
                        .await;
                }
                Ok(Ok(None)) => {
                    disconnect_reason = "eof".to_string();
                    break;
                }
                Ok(Err(err)) => {
                    disconnect_reason = format!("read_error:{err}");
                    debug!(device_id = %ctx.device_id, remote_addr = %ctx.remote_addr, error = %err, "signaling read error");
                    let _ = ctx.tx.try_send(SignalMsg::Error {
                        code: err_code::INVALID_FRAME.into(),
                        message: err.to_string(),
                        session_id: None,
                    });
                    break;
                }
                Err(_) => {
                    disconnect_reason = "read_idle_timeout".to_string();
                    debug!(device_id = %ctx.device_id, remote_addr = %ctx.remote_addr, "signaling peer idle timeout");
                    abort_writer_immediately = true;
                    break;
                }
            }
        }
        (disconnect_reason, abort_writer_immediately)
    }

    async fn cleanup_disconnected_peer(&self, device_id: &str, conn_id: u64) -> Option<ActivePeer> {
        // Cleanup (M4): serialized under per-device stripe lock so we only clear ephemeral
        // online status when this connection is still the active one.
        let removed = {
            let _guard = self.lock_device(device_id).await;
            let removed = self
                .peers
                .remove_if(device_id, |_, peer| peer.conn_id == conn_id)
                .map(|(_, p)| p);
            if removed.is_some() {
                self.purge_pending_tcp_punches_for_peer(device_id);
                if !self.peers.contains_key(device_id) {
                    if let Err(err) = self.ephemeral.remove_online(device_id).await {
                        warn!(%device_id, error = %err, "failed to remove offline device from ephemeral store");
                    }
                }
            }
            removed
        };
        if let Some(ref peer) = removed {
            self.cleanup_pending_power_actions_for_peer(device_id, conn_id);
            if !peer.active_controllers.is_empty() {
                self.broadcast_device_control_state(peer.owner_user_id, device_id, Vec::new());
            }
            // Normal signaling disconnects do NOT immediately purge this device from hosts'
            // `active_controllers` so transient signaling blips during active P2P/LAN/relay
            // media sessions preserve `in_session` across `offline_controller_grace_ttl`.
            self.record_recent_peer_disconnect(device_id);
        }
        removed
    }

    async fn shutdown_writer<W: AsyncWrite + Unpin>(&self, writer: &mut W) {
        let _ = tokio::time::timeout(self.config.write_timeout, writer.shutdown()).await;
    }

    async fn handle_tcp_probe<W: AsyncWrite + Unpin>(
        &self,
        writer: &mut W,
        remote_addr: SocketAddr,
        device_id: String,
        probe_token: String,
        nonce: String,
    ) {
        let canonical_remote = canonical_socket_addr(remote_addr);

        // Rate-limit BEFORE authentication using a dedicated bounded per-IP (/32 v4, /64 v6) sliding window.
        if !check_sliding_window_rate_limit(
            &self.tcp_probe_rate_limits,
            crate::net::rate_limit_ip_key(canonical_remote.ip()),
            self.config.udp_rate_limit_max,
            self.config.udp_rate_limit_window,
        ) {
            self.send_error_frame(
                writer,
                err_code::RATE_LIMITED,
                "too many tcp_probe requests",
            )
            .await;
            self.shutdown_writer(writer).await;
            return;
        }

        let norm_device_id = normalize_device_id(&device_id);
        if !is_valid_device_id(&norm_device_id) {
            self.send_error_frame(
                writer,
                err_code::INVALID_PAYLOAD,
                "device_id must be a valid 9-digit device ID",
            )
            .await;
            self.shutdown_writer(writer).await;
            return;
        }

        if nonce.is_empty() {
            self.send_error_frame(writer, err_code::INVALID_PAYLOAD, "nonce must not be empty")
                .await;
            self.shutdown_writer(writer).await;
            return;
        }
        if let Err(reason) = validate_ascii_token(&nonce, MAX_NONCE_LEN, "nonce") {
            self.send_error_frame(writer, err_code::INVALID_PAYLOAD, reason)
                .await;
            self.shutdown_writer(writer).await;
            return;
        }

        let mut token_bytes = [0u8; UDP_PROBE_TOKEN_LEN];
        if probe_token.len() != UDP_PROBE_TOKEN_LEN * 2
            || !probe_token.bytes().all(|b| b.is_ascii_hexdigit())
            || hex::decode_to_slice(&probe_token, &mut token_bytes).is_err()
        {
            self.send_error_frame(
                writer,
                err_code::INVALID_PAYLOAD,
                "probe_token must be 32 hex characters",
            )
            .await;
            self.shutdown_writer(writer).await;
            return;
        }

        let authorized = self.peers.get(&norm_device_id).is_some_and(|peer| {
            peer.udp_probe_token
                .is_some_and(|expected| constant_time_eq_bytes(&expected, &token_bytes))
        });
        if !authorized {
            self.send_error_frame(
                writer,
                err_code::UNAUTHORIZED,
                "unknown peer or invalid probe token",
            )
            .await;
            self.shutdown_writer(writer).await;
            return;
        }

        write_frame_with_timeout(
            writer,
            &SignalMsg::TcpProbeAck {
                observed_tcp_addr: canonical_remote.to_string(),
                nonce,
            },
            self.config.write_timeout,
        )
        .await;
        self.shutdown_writer(writer).await;
    }

    async fn handle_stream_connection_inner<S>(
        self: Arc<Self>,
        stream: S,
        remote_addr: SocketAddr,
        _permit: Option<OwnedSemaphorePermit>,
    ) where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let remote_addr = canonical_socket_addr(remote_addr);

        if self.shutdown.is_cancelled() {
            return;
        }

        let (mut reader, mut writer) = tokio::io::split(stream);

        let Some(first_frame) = self.read_first_signal_frame(&mut reader, &mut writer).await else {
            self.shutdown_writer(&mut writer).await;
            return;
        };

        let parsed = match first_frame {
            SignalMsg::TcpProbe {
                device_id,
                probe_token,
                nonce,
            } => {
                self.handle_tcp_probe(&mut writer, remote_addr, device_id, probe_token, nonce)
                    .await;
                return;
            }
            reg @ SignalMsg::Register { .. } => {
                match self.parse_register_frame(reg, &mut writer).await {
                    Some(parsed) => parsed,
                    None => {
                        self.shutdown_writer(&mut writer).await;
                        return;
                    }
                }
            }
            _ => {
                self.send_error_frame(
                    &mut writer,
                    err_code::EXPECTED_REGISTER,
                    "first signaling frame must be register",
                )
                .await;
                self.shutdown_writer(&mut writer).await;
                return;
            }
        };

        let authed_user_id = match self
            .authenticate_signal_token(parsed.access_token.as_deref())
            .await
        {
            Ok(uid) => uid,
            Err((code, message)) => {
                self.send_error_frame(&mut writer, code, message).await;
                self.shutdown_writer(&mut writer).await;
                return;
            }
        };

        let Some(device_id) = self
            .verify_and_bind_device(
                &mut writer,
                parsed.claimed_id.as_deref(),
                parsed.register_input,
                authed_user_id,
                parsed.device_pubkey.as_deref(),
            )
            .await
        else {
            self.shutdown_writer(&mut writer).await;
            return;
        };

        let conn_id = self.next_conn_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel::<SignalMsg>(self.config.channel_capacity);
        let cancel = PeerCancel::new();

        let activation = ActivationInput {
            device_id: device_id.clone(),
            conn_id,
            remote_addr,
            authed_user_id,
            access_token: parsed.access_token,
            device_pubkey: parsed.device_pubkey,
            initial_lan_addrs: parsed.initial_lan_addrs,
            allow_remote_assist_opt: parsed.allow_remote_assist_opt,
            allow_remote_control_opt: parsed.allow_remote_control_opt,
            mac_addr_opt: parsed.mac_addr_opt,
            wol_enabled_opt: parsed.wol_enabled_opt,
            nat_type_opt: parsed.nat_type_opt,
            nat_port_delta_opt: parsed.nat_port_delta_opt,
            nat_port_range_opt: parsed.nat_port_range_opt,
            nat_filtering_opt: parsed.nat_filtering_opt,
            rcp2_v2: parsed.rcp2_v2,
            tcp_punch: parsed.tcp_punch,
            power_control_capable: parsed.power_control_capable,
        };

        let peer_status = match self
            .activate_peer_under_lock(activation, &tx, &cancel)
            .await
        {
            Ok(Some(status)) => status,
            Ok(None) => return,
            Err((code, message)) => {
                self.send_error_frame(&mut writer, code, message).await;
                return;
            }
        };

        let connected_instant = Instant::now();
        info!(
            %device_id,
            %remote_addr,
            conn_id,
            owner_user_id = ?peer_status.owner_user_id,
            "signaling peer registered"
        );

        self.broadcast_user_device_status(peer_status.as_broadcast(&device_id, true));

        let (mut writer_handle, mut writer_done_rx) =
            self.spawn_peer_writer(writer, rx, &cancel, device_id.clone());

        let loop_ctx = PeerLoopCtx {
            device_id: &device_id,
            conn_id,
            remote_addr,
            cancel: &cancel,
            tx: &tx,
        };
        let (disconnect_reason, abort_writer_immediately) = self
            .run_peer_reader_loop(&mut reader, &mut writer_done_rx, &loop_ctx)
            .await;

        let removed_peer = self.cleanup_disconnected_peer(&device_id, conn_id).await;

        info!(
            %device_id,
            %remote_addr,
            conn_id,
            reason = %disconnect_reason,
            connected_secs = connected_instant.elapsed().as_secs(),
            "signaling peer disconnected"
        );

        if let Some(peer) = removed_peer {
            let status = peer.to_owned_status();
            self.broadcast_user_device_status(status.as_broadcast(&device_id, false));
        }

        drop(tx);
        if abort_writer_immediately
            || tokio::time::timeout(
                self.config.write_timeout + Duration::from_millis(250),
                &mut writer_handle,
            )
            .await
            .is_err()
        {
            writer_handle.abort();
            let _ = writer_handle.await;
        }
    }
}
