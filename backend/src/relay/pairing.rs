use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use chrono::Utc;
use dashmap::mapref::entry::Entry;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{oneshot, watch, OwnedSemaphorePermit};
use tracing::{debug, info, warn};

use crate::ephemeral::RelayTokenRecord;

use super::copy::copy_bidirectional_pooled;
use super::guards::{
    ActiveRelaySession, ActiveSessionGuard, MatchedPeer, PendingPeer, PendingResolveGuard,
    PendingSlot, ResolveState,
};
use super::server::RelayServer;
use super::types::{
    is_relay_stream_disconnected, read_handshake, send_reply_best_effort, write_reply,
    CancellationFlag, RelayStream, MAX_PENDING_PREFETCH_BYTES, REPLY_ERR, REPLY_OK, ROLE_HOST,
};

enum WaitingPeerEvent {
    Disconnected(Option<io::Error>),
    StopMonitoring,
    Continue,
}

async fn monitor_waiting_peer(
    stream: &mut RelayStream,
    pending_rx_buf: &mut Vec<u8>,
) -> WaitingPeerEvent {
    match stream {
        RelayStream::Tls(tls) => {
            let remaining = MAX_PENDING_PREFETCH_BYTES.saturating_sub(pending_rx_buf.len());
            if remaining == 0 {
                return WaitingPeerEvent::StopMonitoring;
            }
            let mut scratch = [0u8; 1024];
            let read_len = remaining.min(scratch.len());
            match tls.read(&mut scratch[..read_len]).await {
                Ok(0) => WaitingPeerEvent::Disconnected(None),
                Ok(n) => {
                    pending_rx_buf.extend_from_slice(&scratch[..n]);
                    if pending_rx_buf.len() >= MAX_PENDING_PREFETCH_BYTES {
                        WaitingPeerEvent::StopMonitoring
                    } else {
                        WaitingPeerEvent::Continue
                    }
                }
                Err(err)
                    if matches!(
                        err.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) =>
                {
                    WaitingPeerEvent::Continue
                }
                Err(err) => WaitingPeerEvent::Disconnected(Some(err)),
            }
        }
        RelayStream::Plain(tcp) => {
            let mut peek_buf = [0u8; 1];
            match tcp.peek(&mut peek_buf).await {
                Ok(0) => WaitingPeerEvent::Disconnected(None),
                Ok(_) => WaitingPeerEvent::StopMonitoring,
                Err(err)
                    if matches!(
                        err.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) =>
                {
                    WaitingPeerEvent::Continue
                }
                Err(err) => WaitingPeerEvent::Disconnected(Some(err)),
            }
        }
    }
}

impl RelayServer {
    pub(super) async fn handle_relay_stream_inner(
        self: Arc<Self>,
        mut stream: RelayStream,
        peer_addr: SocketAddr,
        permit: Option<OwnedSemaphorePermit>,
        verified_device_id: Option<String>,
        connect_kick_seq: u64,
    ) {
        // Step 1: Read RCR1 binary handshake within handshake_timeout.
        let handshake = tokio::select! {
            biased;
            _ = self.shutdown.cancelled() => {
                debug!(%peer_addr, "relay handshake cancelled by shutdown");
                send_reply_best_effort(&mut stream, REPLY_ERR).await;
                return;
            }
            res = tokio::time::timeout(self.config.handshake_timeout, read_handshake(&mut stream)) => res,
        };
        let (role, token) = match handshake {
            Ok(Ok(parsed)) => parsed,
            Ok(Err(err)) => {
                debug!(%peer_addr, error = %err, "relay handshake failed");
                send_reply_best_effort(&mut stream, REPLY_ERR).await;
                return;
            }
            Err(_) => {
                debug!(%peer_addr, "relay handshake timed out");
                send_reply_best_effort(&mut stream, REPLY_ERR).await;
                return;
            }
        };

        // Step 2: Validate token & pair with complementary role without race conditions.
        enum PairingAction {
            WaitResolve(watch::Receiver<ResolveState>),
            ResolveToken(PendingResolveGuard),
            Matched(PendingPeer),
            Reject(&'static str),
        }

        loop {
            if self.shutdown.is_cancelled() {
                send_reply_best_effort(&mut stream, REPLY_ERR).await;
                return;
            }

            let action = match self.pending.entry(token.clone()) {
                Entry::Vacant(vacant) => {
                    if !self.try_reserve_pending_slot() {
                        PairingAction::Reject("pending_full")
                    } else {
                        let (tx, _rx) = watch::channel(ResolveState::Pending);
                        vacant.insert(PendingSlot::Resolving(tx.clone()));
                        PairingAction::ResolveToken(PendingResolveGuard::new(
                            Arc::clone(&self),
                            token.clone(),
                            tx,
                        ))
                    }
                }
                Entry::Occupied(occ) => match occ.get() {
                    PendingSlot::Resolving(tx) => PairingAction::WaitResolve(tx.subscribe()),
                    PendingSlot::Waiting(peer) => {
                        if peer.cancel.is_cancelled() {
                            let _ = occ.remove();
                            self.pending_count.fetch_sub(1, Ordering::AcqRel);
                            PairingAction::Reject("device_kicked")
                        } else if peer.role == role {
                            PairingAction::Reject("duplicate_role")
                        } else if let Some(ref cert_did) = verified_device_id {
                            let expected = if role == ROLE_HOST {
                                &peer.expected_host_id
                            } else {
                                &peer.expected_client_id
                            };
                            if cert_did != expected {
                                PairingAction::Reject("cert_device_id_mismatch")
                            } else {
                                match occ.remove() {
                                    PendingSlot::Waiting(peer) => {
                                        self.pending_count.fetch_sub(1, Ordering::AcqRel);
                                        PairingAction::Matched(peer)
                                    }
                                    PendingSlot::Resolving(_) => unreachable!(),
                                }
                            }
                        } else {
                            match occ.remove() {
                                PendingSlot::Waiting(peer) => {
                                    self.pending_count.fetch_sub(1, Ordering::AcqRel);
                                    PairingAction::Matched(peer)
                                }
                                PendingSlot::Resolving(_) => unreachable!(),
                            }
                        }
                    }
                },
            };

            match action {
                PairingAction::Reject(reason) => {
                    debug!(%peer_addr, role, reason, "rejecting relay peer");
                    send_reply_best_effort(&mut stream, REPLY_ERR).await;
                    return;
                }

                PairingAction::WaitResolve(mut rx) => {
                    let state = tokio::select! {
                        biased;
                        _ = self.shutdown.cancelled() => None,
                        res = tokio::time::timeout(
                            self.config.handshake_timeout,
                            rx.wait_for(|state| !matches!(state, ResolveState::Pending)),
                        ) => res.ok().and_then(|r| r.ok().map(|guard| *guard)),
                    };
                    match state {
                        Some(ResolveState::Ready) => {
                            // First peer finished validating and placed Waiting; loop to pair.
                            continue;
                        }
                        _ => {
                            send_reply_best_effort(&mut stream, REPLY_ERR).await;
                            return;
                        }
                    }
                }

                PairingAction::Matched(peer) => {
                    match peer.pair_tx.send(MatchedPeer {
                        stream,
                        permit,
                        arriving_kick_seq: connect_kick_seq,
                    }) {
                        Ok(()) => {
                            // Stream and permit transferred to the waiting peer's task; we are done.
                            return;
                        }
                        Err(mut returned) => {
                            // Waiting peer exited right before handoff.
                            send_reply_best_effort(&mut returned.stream, REPLY_ERR).await;
                            return;
                        }
                    }
                }

                PairingAction::ResolveToken(resolve_guard) => {
                    self.resolve_token_and_pair(
                        resolve_guard,
                        token,
                        role,
                        stream,
                        peer_addr,
                        permit,
                        verified_device_id,
                        connect_kick_seq,
                    )
                    .await;
                    return;
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn resolve_token_and_pair(
        self: Arc<Self>,
        resolve_guard: PendingResolveGuard,
        token: String,
        role: u8,
        mut stream: RelayStream,
        peer_addr: SocketAddr,
        permit: Option<OwnedSemaphorePermit>,
        verified_device_id: Option<String>,
        connect_kick_seq: u64,
    ) {
        let lookup = tokio::select! {
            biased;
            _ = self.shutdown.cancelled() => {
                drop(resolve_guard);
                debug!(%peer_addr, "relay token lookup cancelled by shutdown");
                send_reply_best_effort(&mut stream, REPLY_ERR).await;
                return;
            }
            res = tokio::time::timeout(
                self.config.handshake_timeout,
                self.ephemeral.take_relay_token(&token),
            ) => res,
        };
        let record = match lookup {
            Ok(Ok(Some(rec))) => rec,
            Ok(Ok(None)) => {
                drop(resolve_guard);
                debug!(%peer_addr, "unknown or expired relay token");
                send_reply_best_effort(&mut stream, REPLY_ERR).await;
                return;
            }
            Ok(Err(err)) => {
                drop(resolve_guard);
                warn!(%peer_addr, error = %err, "ephemeral store error during relay token lookup");
                send_reply_best_effort(&mut stream, REPLY_ERR).await;
                return;
            }
            Err(_) => {
                drop(resolve_guard);
                warn!(%peer_addr, "ephemeral store timed out during relay token lookup");
                send_reply_best_effort(&mut stream, REPLY_ERR).await;
                return;
            }
        };

        if let Some(ref cert_did) = verified_device_id {
            let expected = if role == ROLE_HOST {
                &record.host_id
            } else {
                &record.client_id
            };
            if cert_did != expected {
                drop(resolve_guard);
                debug!(
                    %peer_addr,
                    role,
                    cert_device_id = %cert_did,
                    expected_device_id = %expected,
                    "rejecting relay peer due to certificate device_id mismatch"
                );
                send_reply_best_effort(&mut stream, REPLY_ERR).await;
                return;
            }
        }

        if self.was_kicked_since(
            &record.session_id,
            &record.host_id,
            &record.client_id,
            connect_kick_seq,
        ) {
            drop(resolve_guard);
            debug!(%peer_addr, session_id = %record.session_id, "rejecting relay peer kicked during token resolve");
            send_reply_best_effort(&mut stream, REPLY_ERR).await;
            return;
        }

        let wait_cancel = CancellationFlag::new();
        let mut pending_rx_buf: Vec<u8> = Vec::new();
        let matched = {
            let wait_id = self.next_id.fetch_add(1, Ordering::Relaxed);
            let (pair_tx, mut pair_rx) = oneshot::channel();
            let mut wait_guard = resolve_guard.into_waiting(
                wait_id,
                record.session_id.clone(),
                role,
                record.host_id.clone(),
                record.client_id.clone(),
                wait_cancel.clone(),
                pair_tx,
            );

            // Dekker re-check after transitioning `Resolving -> Waiting` so a concurrent
            // `kick_session` / `kick_device_sessions` cannot miss this newly inserted slot.
            if self.was_kicked_since(
                &record.session_id,
                &record.host_id,
                &record.client_id,
                connect_kick_seq,
            ) {
                drop(wait_guard);
                pair_rx.close();
                if let Ok(mut orphan) = pair_rx.try_recv() {
                    send_reply_best_effort(&mut orphan.stream, REPLY_ERR).await;
                }
                debug!(%peer_addr, session_id = %record.session_id, "rejecting relay peer kicked during waiting registration");
                send_reply_best_effort(&mut stream, REPLY_ERR).await;
                return;
            }

            let deadline = tokio::time::sleep(self.config.pair_timeout);
            tokio::pin!(deadline);
            let shutdown_wait = self.shutdown.cancelled();
            tokio::pin!(shutdown_wait);
            let kicked_wait = wait_cancel.cancelled();
            tokio::pin!(kicked_wait);
            let mut monitor_peer = true;

            loop {
                tokio::select! {
                    biased;
                    _ = &mut kicked_wait => {
                        drop(wait_guard);
                        pair_rx.close();
                        if let Ok(mut orphan) = pair_rx.try_recv() {
                            send_reply_best_effort(&mut orphan.stream, REPLY_ERR).await;
                        }
                        debug!(%peer_addr, session_id = %record.session_id, "waiting relay peer kicked");
                        send_reply_best_effort(&mut stream, REPLY_ERR).await;
                        return;
                    }
                    res = &mut pair_rx => {
                        match res {
                            Ok(other) => {
                                wait_guard.disarm();
                                break other;
                            }
                            Err(_) => {
                                drop(wait_guard);
                                send_reply_best_effort(&mut stream, REPLY_ERR).await;
                                return;
                            }
                        }
                    }
                    _ = &mut shutdown_wait => {
                        drop(wait_guard);
                        pair_rx.close();
                        if let Ok(mut orphan) = pair_rx.try_recv() {
                            send_reply_best_effort(&mut orphan.stream, REPLY_ERR).await;
                        }
                        debug!(%peer_addr, session_id = %record.session_id, "relay peer-wait cancelled by shutdown");
                        send_reply_best_effort(&mut stream, REPLY_ERR).await;
                        return;
                    }
                    _ = &mut deadline => {
                        drop(wait_guard);
                        pair_rx.close();
                        if let Ok(mut orphan) = pair_rx.try_recv() {
                            send_reply_best_effort(&mut orphan.stream, REPLY_ERR).await;
                        }
                        debug!(%peer_addr, session_id = %record.session_id, "relay peer-wait timed out");
                        send_reply_best_effort(&mut stream, REPLY_ERR).await;
                        return;
                    }
                    ev = monitor_waiting_peer(&mut stream, &mut pending_rx_buf), if monitor_peer => {
                        match ev {
                            WaitingPeerEvent::Disconnected(None) => {
                                drop(wait_guard);
                                pair_rx.close();
                                if let Ok(mut orphan) = pair_rx.try_recv() {
                                    send_reply_best_effort(&mut orphan.stream, REPLY_ERR).await;
                                }
                                debug!(%peer_addr, session_id = %record.session_id, "waiting relay peer disconnected (EOF / close_notify)");
                                return;
                            }
                            WaitingPeerEvent::Disconnected(Some(err)) => {
                                drop(wait_guard);
                                pair_rx.close();
                                if let Ok(mut orphan) = pair_rx.try_recv() {
                                    send_reply_best_effort(&mut orphan.stream, REPLY_ERR).await;
                                }
                                debug!(%peer_addr, session_id = %record.session_id, error = %err, "waiting relay peer disconnected");
                                return;
                            }
                            WaitingPeerEvent::StopMonitoring => {
                                monitor_peer = false;
                            }
                            WaitingPeerEvent::Continue => {}
                        }
                    }
                }
            }
        };

        let pair_kick_seq = connect_kick_seq.min(matched.arriving_kick_seq);
        self.run_paired_session(
            record,
            role,
            stream,
            matched.stream,
            pending_rx_buf,
            permit,
            matched.permit,
            wait_cancel,
            pair_kick_seq,
        )
        .await;
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn run_paired_session(
        self: Arc<Self>,
        record: RelayTokenRecord,
        waiting_role: u8,
        mut waiting_stream: RelayStream,
        mut arriving_stream: RelayStream,
        mut pending_rx_buf: Vec<u8>,
        waiting_permit: Option<OwnedSemaphorePermit>,
        arriving_permit: Option<OwnedSemaphorePermit>,
        cancel: CancellationFlag,
        connect_kick_seq: u64,
    ) {
        if self.shutdown.is_cancelled()
            || cancel.is_cancelled()
            || self.was_kicked_since(
                &record.session_id,
                &record.host_id,
                &record.client_id,
                connect_kick_seq,
            )
        {
            let _ = tokio::join!(
                send_reply_best_effort(&mut waiting_stream, REPLY_ERR),
                send_reply_best_effort(&mut arriving_stream, REPLY_ERR),
            );
            return;
        }

        // Register in `active_sessions` BEFORE delivering REPLY_OK and re-check the monotonic
        // kick watermark so no concurrent `kick_session` / `kick_device_sessions` can miss the
        // Pending->Active transition.
        let started_at = Utc::now();
        let run_id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let bytes_up = Arc::new(AtomicU64::new(0));
        let bytes_down = Arc::new(AtomicU64::new(0));
        let mut active_guard = ActiveSessionGuard::register(
            Arc::clone(&self),
            run_id,
            ActiveRelaySession {
                session_id: record.session_id.clone(),
                host_id: record.host_id.clone(),
                client_id: record.client_id.clone(),
                started_at,
                bytes_up: Arc::clone(&bytes_up),
                bytes_down: Arc::clone(&bytes_down),
                cancel: cancel.clone(),
            },
        );
        if self.shutdown.is_cancelled()
            || cancel.is_cancelled()
            || self.was_kicked_since(
                &record.session_id,
                &record.host_id,
                &record.client_id,
                connect_kick_seq,
            )
        {
            active_guard.remove_now();
            let _ = tokio::join!(
                send_reply_best_effort(&mut waiting_stream, REPLY_ERR),
                send_reply_best_effort(&mut arriving_stream, REPLY_ERR),
            );
            return;
        }

        // Verify the waiting peer is not already broken and deliver its 0x00 OK first so that,
        // if Peer 1 disconnected right at handoff, Peer 2 receives REPLY_ERR instead of a phantom session.
        if is_relay_stream_disconnected(&mut waiting_stream, &mut pending_rx_buf).await {
            debug!(
                session_id = %record.session_id,
                "waiting peer already disconnected before REPLY_OK; notifying surviving peer"
            );
            active_guard.remove_now();
            send_reply_best_effort(&mut arriving_stream, REPLY_ERR).await;
            return;
        }

        let waiting_ok = tokio::time::timeout(
            self.config.handshake_timeout,
            write_reply(&mut waiting_stream, REPLY_OK),
        )
        .await;
        if !matches!(waiting_ok, Ok(Ok(()))) {
            debug!(
                session_id = %record.session_id,
                "failed to deliver 0x00 relay OK reply to waiting peer; notifying surviving peer"
            );
            active_guard.remove_now();
            send_reply_best_effort(&mut arriving_stream, REPLY_ERR).await;
            return;
        }

        let arriving_ok = tokio::time::timeout(
            self.config.handshake_timeout,
            write_reply(&mut arriving_stream, REPLY_OK),
        )
        .await;
        if !matches!(arriving_ok, Ok(Ok(()))) {
            debug!(
                session_id = %record.session_id,
                "failed to deliver 0x00 relay OK reply to arriving peer"
            );
            active_guard.remove_now();
            return;
        }

        if self.shutdown.is_cancelled() || cancel.is_cancelled() {
            cancel.cancel();
            active_guard.remove_now();
            return;
        }

        let (mut host_stream, mut client_stream) = if waiting_role == ROLE_HOST {
            (waiting_stream, arriving_stream)
        } else {
            (arriving_stream, waiting_stream)
        };

        self.total_sessions.fetch_add(1, Ordering::Relaxed);

        info!(
            session_id = %record.session_id,
            host_id = %record.host_id,
            client_id = %record.client_id,
            engine = Self::engine_name(),
            "relay session paired and started"
        );

        let mut prefetch_ok = true;
        if !pending_rx_buf.is_empty() {
            let prefetch_len = pending_rx_buf.len() as u64;
            let dst = if waiting_role == ROLE_HOST {
                &mut client_stream
            } else {
                &mut host_stream
            };
            let flush_res = tokio::select! {
                biased;
                _ = self.shutdown.cancelled() => Err(io::Error::new(io::ErrorKind::Interrupted, "shutdown")),
                _ = cancel.cancelled() => Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled")),
                res = tokio::time::timeout(self.config.handshake_timeout, async {
                    dst.write_all(&pending_rx_buf).await?;
                    dst.flush().await
                }) => match res {
                    Ok(inner) => inner,
                    Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, "prefetch flush timed out")),
                },
            };
            match flush_res {
                Ok(()) => {
                    if waiting_role == ROLE_HOST {
                        bytes_up.fetch_add(prefetch_len, Ordering::Relaxed);
                        self.total_bytes_up
                            .fetch_add(prefetch_len, Ordering::Relaxed);
                    } else {
                        bytes_down.fetch_add(prefetch_len, Ordering::Relaxed);
                        self.total_bytes_down
                            .fetch_add(prefetch_len, Ordering::Relaxed);
                    }
                }
                Err(err) => {
                    debug!(
                        session_id = %record.session_id,
                        error = %err,
                        "failed to flush prefetched waiting-peer bytes to complementary peer"
                    );
                    prefetch_ok = false;
                }
            }
        }

        if prefetch_ok {
            match (&mut host_stream, &mut client_stream) {
                (RelayStream::Plain(host_tcp), RelayStream::Plain(client_tcp)) => {
                    #[cfg(target_os = "linux")]
                    {
                        if let Err(err) = super::splice::splice_bidirectional(
                            host_tcp,
                            client_tcp,
                            Arc::clone(&bytes_up),
                            Arc::clone(&bytes_down),
                            Arc::clone(&self.total_bytes_up),
                            Arc::clone(&self.total_bytes_down),
                            cancel.clone(),
                            self.config.halfclose_grace,
                        )
                        .await
                        {
                            warn!(
                                session_id = %record.session_id,
                                error = %err,
                                "linux splice(2) setup failed; falling back to userspace copy"
                            );
                            let _ = copy_bidirectional_pooled(
                                host_tcp,
                                client_tcp,
                                Arc::clone(&bytes_up),
                                Arc::clone(&bytes_down),
                                Some(Arc::clone(&self.total_bytes_up)),
                                Some(Arc::clone(&self.total_bytes_down)),
                                cancel.clone(),
                                self.config.halfclose_grace,
                            )
                            .await;
                        }
                    }

                    #[cfg(not(target_os = "linux"))]
                    {
                        let _ = copy_bidirectional_pooled(
                            host_tcp,
                            client_tcp,
                            Arc::clone(&bytes_up),
                            Arc::clone(&bytes_down),
                            Some(Arc::clone(&self.total_bytes_up)),
                            Some(Arc::clone(&self.total_bytes_down)),
                            cancel.clone(),
                            self.config.halfclose_grace,
                        )
                        .await;
                    }
                }
                (host, client) => {
                    let _ = copy_bidirectional_pooled(
                        host,
                        client,
                        Arc::clone(&bytes_up),
                        Arc::clone(&bytes_down),
                        Some(Arc::clone(&self.total_bytes_up)),
                        Some(Arc::clone(&self.total_bytes_down)),
                        cancel.clone(),
                        self.config.halfclose_grace,
                    )
                    .await;
                }
            }
        }

        // Drop streams and connection permits promptly so peers observe closure immediately before DB logging.
        drop(host_stream);
        drop(client_stream);
        drop(waiting_permit);
        drop(arriving_permit);

        let ended_at = Utc::now();
        let final_up = bytes_up.load(Ordering::Relaxed);
        let final_down = bytes_down.load(Ordering::Relaxed);

        active_guard.remove_now();

        info!(
            session_id = %record.session_id,
            host_id = %record.host_id,
            client_id = %record.client_id,
            bytes_up = final_up,
            bytes_down = final_down,
            "relay session finished"
        );

        if let Err(err) = self
            .device_store
            .record_relay_end(
                &record.session_id,
                &record.host_id,
                &record.client_id,
                final_up,
                final_down,
                started_at,
                ended_at,
            )
            .await
        {
            warn!(
                session_id = %record.session_id,
                error = %err,
                "failed to persist relay session log"
            );
        }
    }
}
