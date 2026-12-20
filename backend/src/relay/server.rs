use std::collections::HashSet;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::Utc;
use dashmap::DashMap;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, Notify, OwnedSemaphorePermit, Semaphore};
use tokio_rustls::TlsAcceptor;
use tracing::{debug, info, warn};

use crate::ephemeral::EphemeralStore;
use crate::pki::parse_peer_cert_identity;
use crate::store::{normalize_device_id, AuthStore, DeviceStore, STATUS_ACTIVE};

use super::guards::{ActiveRelaySession, PendingSlot, TaskGuard};
use super::types::{
    tune_socket, wait_external_shutdown, CancellationFlag, RelayConfig, RelaySessionInfo,
    RelayStats, RelayStream,
};

const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(50);
const SESSION_KICK_SEQ_PRUNE_THRESHOLD: usize = 1024;
const MAX_SESSION_KICK_SEQ_ENTRIES: usize = 16_384;
const SESSION_KICK_SEQ_PRUNE_INTERVAL_SECS: u64 = 1;
const SESSION_KICK_SEQ_MIN_TTL: Duration = Duration::from_secs(60);

pub struct RelayServer {
    pub(super) device_store: Arc<dyn DeviceStore>,
    pub(super) ephemeral: Arc<dyn EphemeralStore>,
    pub(super) config: RelayConfig,
    pub(super) conn_semaphore: Arc<Semaphore>,
    pub(super) shutdown: CancellationFlag,
    pub(super) in_flight_tasks: AtomicUsize,
    pub(super) tasks_drained: Notify,
    pub(super) pending: DashMap<String, PendingSlot>,
    pub(super) pending_count: AtomicUsize,
    pub(super) active_sessions: DashMap<u64, ActiveRelaySession>,
    pub(super) active_session_count: AtomicUsize,
    pub(super) kick_seq: AtomicU64,
    pub(super) device_kick_seq: DashMap<String, u64>,
    pub(super) session_kick_seq: DashMap<String, (u64, Instant)>,
    pub(super) session_kick_seq_started_at: Instant,
    pub(super) last_session_kick_prune_sec: AtomicU64,
    pub(super) evicted_session_kick_floor: AtomicU64,
    pub(super) next_id: AtomicU64,
    pub(super) total_sessions: AtomicU64,
    pub(super) total_bytes_up: Arc<AtomicU64>,
    pub(super) total_bytes_down: Arc<AtomicU64>,
}

impl RelayServer {
    pub fn new(
        device_store: Arc<dyn DeviceStore>,
        ephemeral: Arc<dyn EphemeralStore>,
        config: RelayConfig,
    ) -> Self {
        let max_connections = config.max_connections.max(1);
        Self {
            device_store,
            ephemeral,
            config,
            conn_semaphore: Arc::new(Semaphore::new(max_connections)),
            shutdown: CancellationFlag::new(),
            in_flight_tasks: AtomicUsize::new(0),
            tasks_drained: Notify::new(),
            pending: DashMap::new(),
            pending_count: AtomicUsize::new(0),
            active_sessions: DashMap::new(),
            active_session_count: AtomicUsize::new(0),
            kick_seq: AtomicU64::new(0),
            device_kick_seq: DashMap::new(),
            session_kick_seq: DashMap::new(),
            session_kick_seq_started_at: Instant::now(),
            last_session_kick_prune_sec: AtomicU64::new(0),
            evicted_session_kick_floor: AtomicU64::new(0),
            next_id: AtomicU64::new(1),
            total_sessions: AtomicU64::new(0),
            total_bytes_up: Arc::new(AtomicU64::new(0)),
            total_bytes_down: Arc::new(AtomicU64::new(0)),
        }
    }

    pub fn engine_name() -> &'static str {
        #[cfg(target_os = "linux")]
        {
            "linux-splice"
        }
        #[cfg(not(target_os = "linux"))]
        {
            "userspace-copy"
        }
    }

    pub fn engine(&self) -> &'static str {
        Self::engine_name()
    }

    pub fn active_sessions(&self) -> Vec<RelaySessionInfo> {
        let now = Utc::now();
        let engine = Self::engine_name().to_string();
        let mut sessions: Vec<RelaySessionInfo> = self
            .active_sessions
            .iter()
            .map(|entry| {
                let s = entry.value();
                let duration_sec = (now - s.started_at).num_seconds().max(0) as u64;
                RelaySessionInfo {
                    session_id: s.session_id.clone(),
                    host_id: s.host_id.clone(),
                    client_id: s.client_id.clone(),
                    started_at: s.started_at,
                    duration_sec,
                    bytes_up: s.bytes_up.load(Ordering::Relaxed),
                    bytes_down: s.bytes_down.load(Ordering::Relaxed),
                    engine: engine.clone(),
                }
            })
            .collect();
        sessions.sort_by_key(|s| std::cmp::Reverse(s.started_at));
        sessions
    }

    pub fn in_session_device_ids(&self) -> HashSet<String> {
        let mut ids = HashSet::new();
        for entry in self.active_sessions.iter() {
            let s = entry.value();
            ids.insert(s.host_id.clone());
            ids.insert(s.client_id.clone());
        }
        ids
    }

    pub fn is_device_in_session(&self, device_id: &str) -> bool {
        let norm = normalize_device_id(device_id);
        self.active_sessions
            .iter()
            .any(|entry| entry.host_id == norm || entry.client_id == norm)
    }

    fn session_kick_seq_ttl(&self) -> Duration {
        let base = self
            .config
            .pair_timeout
            .max(self.config.handshake_timeout)
            .saturating_mul(2)
            .saturating_add(SESSION_KICK_SEQ_MIN_TTL);
        base.max(SESSION_KICK_SEQ_MIN_TTL)
    }

    fn prune_session_kick_seq_if_needed(&self, now: Instant) {
        let len = self.session_kick_seq.len();
        if len < SESSION_KICK_SEQ_PRUNE_THRESHOLD {
            return;
        }
        let over_hard_cap = len >= MAX_SESSION_KICK_SEQ_ENTRIES;
        if !over_hard_cap {
            let now_sec = now
                .saturating_duration_since(self.session_kick_seq_started_at)
                .as_secs();
            let last_sec = self.last_session_kick_prune_sec.load(Ordering::Acquire);
            if now_sec.saturating_sub(last_sec) < SESSION_KICK_SEQ_PRUNE_INTERVAL_SECS {
                return;
            }
            if self
                .last_session_kick_prune_sec
                .compare_exchange(last_sec, now_sec, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
            {
                return;
            }
        }

        let ttl = self.session_kick_seq_ttl();
        self.session_kick_seq
            .retain(|_, (_, recorded_at)| now.saturating_duration_since(*recorded_at) < ttl);

        // Enforce hard cap by batch-evicting the oldest 25% of entries and advancing the
        // monotonic `evicted_session_kick_floor` watermark so Dekker checks never miss a kick.
        if self.session_kick_seq.len() >= MAX_SESSION_KICK_SEQ_ENTRIES {
            let target_len = (MAX_SESSION_KICK_SEQ_ENTRIES * 3) / 4;
            let mut entries: Vec<(String, u64, Instant)> = self
                .session_kick_seq
                .iter()
                .map(|e| (e.key().clone(), e.value().0, e.value().1))
                .collect();
            if entries.len() > target_len {
                let to_evict = entries.len() - target_len;
                entries.select_nth_unstable_by_key(to_evict - 1, |(_, _, ts)| *ts);
                let mut max_evicted_seq = 0u64;
                for (key, seq, _) in entries.into_iter().take(to_evict) {
                    if let Some((_, (removed_seq, _))) = self
                        .session_kick_seq
                        .remove_if(&key, |_, (cur_seq, _)| *cur_seq <= seq)
                    {
                        max_evicted_seq = max_evicted_seq.max(removed_seq);
                    }
                }
                if max_evicted_seq > 0 {
                    self.evicted_session_kick_floor
                        .fetch_max(max_evicted_seq, Ordering::AcqRel);
                }
            }
        }
    }

    /// Force-terminate all active AND pending waiting relay sessions matching `session_id`,
    /// recording a bounded monotonic per-session kick watermark so in-flight `Pending -> Active`
    /// handoffs cannot slip through.
    pub fn kick_session(&self, session_id: &str) -> bool {
        if session_id.is_empty() {
            return false;
        }
        let seq = self.kick_seq.fetch_add(1, Ordering::AcqRel) + 1;
        let now = Instant::now();
        self.prune_session_kick_seq_if_needed(now);
        self.session_kick_seq
            .entry(session_id.to_string())
            .and_modify(|(v, ts)| {
                *v = (*v).max(seq);
                *ts = now;
            })
            .or_insert((seq, now));

        let mut kicked = false;
        for entry in self.active_sessions.iter() {
            if entry.session_id == session_id {
                entry.cancel.cancel();
                kicked = true;
            }
        }
        for entry in self.pending.iter() {
            if let PendingSlot::Waiting(ref peer) = *entry.value() {
                if peer.session_id == session_id {
                    peer.cancel.cancel();
                    kicked = true;
                }
            }
        }
        kicked
    }

    /// Force-terminate all active AND pending waiting relay sessions involving `device_id`,
    /// recording a monotonic per-device kick watermark so in-flight handoffs cannot slip through.
    pub fn kick_device_sessions(&self, device_id: &str) -> usize {
        let norm = normalize_device_id(device_id);
        let seq = self.kick_seq.fetch_add(1, Ordering::AcqRel) + 1;
        self.device_kick_seq
            .entry(norm.clone())
            .and_modify(|v| *v = (*v).max(seq))
            .or_insert(seq);
        let mut kicked = 0usize;
        for entry in self.active_sessions.iter() {
            if entry.host_id == norm || entry.client_id == norm {
                entry.cancel.cancel();
                kicked += 1;
            }
        }
        for entry in self.pending.iter() {
            if let PendingSlot::Waiting(ref peer) = *entry.value() {
                if peer.expected_host_id == norm || peer.expected_client_id == norm {
                    peer.cancel.cancel();
                    kicked += 1;
                }
            }
        }
        kicked
    }

    pub(super) fn was_kicked_since(
        &self,
        session_id: &str,
        host_id: &str,
        client_id: &str,
        since_seq: u64,
    ) -> bool {
        self.evicted_session_kick_floor.load(Ordering::Acquire) > since_seq
            || self
                .session_kick_seq
                .get(session_id)
                .is_some_and(|v| v.0 > since_seq)
            || self
                .device_kick_seq
                .get(host_id)
                .is_some_and(|v| *v > since_seq)
            || self
                .device_kick_seq
                .get(client_id)
                .is_some_and(|v| *v > since_seq)
    }

    /// O(1) strictly monotonic relay statistics snapshot.
    pub fn stats(&self) -> RelayStats {
        let total_bytes_up = self.total_bytes_up.load(Ordering::Relaxed);
        let total_bytes_down = self.total_bytes_down.load(Ordering::Relaxed);

        RelayStats {
            active_sessions: self.active_session_count.load(Ordering::Relaxed),
            total_sessions: self.total_sessions.load(Ordering::Relaxed),
            total_bytes_up,
            total_bytes_down,
            total_relay_bytes: total_bytes_up.saturating_add(total_bytes_down),
            pending_handshakes: self.pending_count.load(Ordering::Relaxed),
            engine: Self::engine_name().to_string(),
        }
    }

    /// Cancel accepting new connections, terminate all pending handshakes and active relay
    /// sessions, and drain all spawned connection tasks cleanly.
    pub async fn shutdown_all(&self) {
        self.shutdown.cancel();
        for entry in self.active_sessions.iter() {
            entry.cancel.cancel();
        }
        loop {
            let notified = self.tasks_drained.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            if self.in_flight_tasks.load(Ordering::Acquire) == 0 {
                break;
            }
            for entry in self.active_sessions.iter() {
                entry.cancel.cancel();
            }
            notified.await;
        }
    }

    pub(super) fn try_reserve_pending_slot(&self) -> bool {
        let mut current = self.pending_count.load(Ordering::Acquire);
        loop {
            if current >= self.config.max_pending {
                return false;
            }
            match self.pending_count.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(actual) => current = actual,
            }
        }
    }

    /// Serve TCP relay connections on a pre-bound `TcpListener` until `shutdown_all()` is invoked.
    pub async fn serve_on_listener(self: Arc<Self>, listener: TcpListener) -> io::Result<()> {
        self.serve_on_listener_inner(listener, None, None).await
    }

    /// Serve TCP relay connections on a pre-bound `TcpListener`, exiting cleanly when either
    /// `shutdown` transitions to `true` (or its sender drops) or `shutdown_all()` is invoked.
    pub async fn serve_on_listener_with_shutdown(
        self: Arc<Self>,
        listener: TcpListener,
        shutdown: watch::Receiver<bool>,
    ) -> io::Result<()> {
        self.serve_on_listener_inner(listener, None, Some(shutdown))
            .await
    }

    /// Serve mandatory TLS 1.3 mTLS relay connections on a pre-bound `TcpListener` until `shutdown_all()`.
    pub async fn serve_tls_on_listener(
        self: Arc<Self>,
        listener: TcpListener,
        tls_config: Arc<rustls::ServerConfig>,
        auth_store: Arc<dyn AuthStore>,
    ) -> io::Result<()> {
        self.serve_on_listener_inner(
            listener,
            Some((TlsAcceptor::from(tls_config), auth_store)),
            None,
        )
        .await
    }

    /// Serve mandatory TLS 1.3 mTLS relay connections on a pre-bound `TcpListener`, exiting cleanly
    /// when either `shutdown` transitions to `true` (or its sender drops) or `shutdown_all()` is invoked.
    pub async fn serve_tls_on_listener_with_shutdown(
        self: Arc<Self>,
        listener: TcpListener,
        tls_config: Arc<rustls::ServerConfig>,
        auth_store: Arc<dyn AuthStore>,
        shutdown: watch::Receiver<bool>,
    ) -> io::Result<()> {
        self.serve_on_listener_inner(
            listener,
            Some((TlsAcceptor::from(tls_config), auth_store)),
            Some(shutdown),
        )
        .await
    }

    async fn serve_on_listener_inner(
        self: Arc<Self>,
        listener: TcpListener,
        tls_ctx: Option<(TlsAcceptor, Arc<dyn AuthStore>)>,
        mut shutdown: Option<watch::Receiver<bool>>,
    ) -> io::Result<()> {
        let server_shutdown = self.shutdown.cancelled();
        tokio::pin!(server_shutdown);
        let external_shutdown = wait_external_shutdown(&mut shutdown);
        tokio::pin!(external_shutdown);

        loop {
            if self.shutdown.is_cancelled() {
                return Ok(());
            }

            // Acquire a connection permit before accept() so floods cannot exhaust file descriptors.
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
                    warn!(error = %err, "TCP relay accept error; backing off 50ms");
                    tokio::select! {
                        biased;
                        _ = &mut server_shutdown => return Ok(()),
                        _ = &mut external_shutdown => return Ok(()),
                        _ = tokio::time::sleep(ACCEPT_ERROR_BACKOFF) => {}
                    }
                    continue;
                }
            };

            let spawn_conn =
                |stream: TcpStream, peer_addr: SocketAddr, permit: OwnedSemaphorePermit| {
                    let server = Arc::clone(&self);
                    let task_guard = TaskGuard::enter(Arc::clone(&self));
                    let tls_ctx = tls_ctx.clone();
                    tokio::spawn(async move {
                        let _task_guard = task_guard;
                        if let Some((acceptor, auth_store)) = tls_ctx {
                            server
                                .handle_tls_connection_inner(
                                    stream,
                                    peer_addr,
                                    acceptor,
                                    auth_store,
                                    Some(permit),
                                )
                                .await;
                        } else {
                            tune_socket(&stream, peer_addr);
                            let connect_kick_seq = server.kick_seq.load(Ordering::Acquire);
                            server
                                .handle_relay_stream_inner(
                                    RelayStream::Plain(stream),
                                    peer_addr,
                                    Some(permit),
                                    None,
                                    connect_kick_seq,
                                )
                                .await;
                        }
                    });
                };

            spawn_conn(stream, peer_addr, permit);

            // Drain up to ACCEPT_BURST_CAP - 1 additional already-queued connections without
            // blocking, acquiring a semaphore permit before each non-blocking poll_accept so
            // max_connections is strictly respected.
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
                        warn!(error = %err, "TCP relay accept error; backing off 50ms");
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

    /// Bind a TCP listener on `addr` and serve `RCR1` relay connections.
    pub async fn serve(self: Arc<Self>, addr: SocketAddr) -> io::Result<()> {
        let listener = crate::bind_tcp_listener(addr, crate::DEFAULT_TCP_LISTEN_BACKLOG)?;
        info!(%addr, engine = Self::engine_name(), "TCP relay listener started");
        self.serve_on_listener(listener).await
    }

    pub async fn handle_connection(self: Arc<Self>, stream: TcpStream, peer_addr: SocketAddr) {
        let _task_guard = TaskGuard::enter(Arc::clone(&self));
        tune_socket(&stream, peer_addr);
        let connect_kick_seq = self.kick_seq.load(Ordering::Acquire);
        self.handle_relay_stream_inner(
            RelayStream::Plain(stream),
            peer_addr,
            None,
            None,
            connect_kick_seq,
        )
        .await;
    }

    async fn handle_tls_connection_inner(
        self: Arc<Self>,
        stream: TcpStream,
        peer_addr: SocketAddr,
        acceptor: TlsAcceptor,
        auth_store: Arc<dyn AuthStore>,
        permit: Option<OwnedSemaphorePermit>,
    ) {
        let connect_kick_seq = self.kick_seq.load(Ordering::Acquire);
        tune_socket(&stream, peer_addr);

        let tls_res = tokio::select! {
            biased;
            _ = self.shutdown.cancelled() => return,
            res = tokio::time::timeout(self.config.handshake_timeout, acceptor.accept(stream)) => res,
        };
        let tls_stream = match tls_res {
            Ok(Ok(s)) => s,
            Ok(Err(err)) => {
                debug!(%peer_addr, error = %err, "mTLS relay handshake failed");
                return;
            }
            Err(_) => {
                debug!(%peer_addr, "mTLS relay handshake timed out");
                return;
            }
        };

        let Some(leaf_der) = tls_stream
            .get_ref()
            .1
            .peer_certificates()
            .and_then(|certs| certs.first())
            .map(|c| c.as_ref().to_vec())
        else {
            debug!(%peer_addr, "mTLS relay peer presented no client certificate");
            return;
        };

        let identity = match parse_peer_cert_identity(&leaf_der) {
            Ok(id) => id,
            Err(err) => {
                debug!(%peer_addr, error = %err, "mTLS relay peer certificate identity invalid");
                return;
            }
        };

        match self.ephemeral.is_cert_revoked(&identity.serial_hex).await {
            Ok(true) => {
                debug!(%peer_addr, serial = %identity.serial_hex, "rejecting revoked relay cert (ephemeral cache)");
                return;
            }
            Ok(false) => {}
            Err(err) => {
                warn!(%peer_addr, error = %err, "failed checking ephemeral cert revocation; falling back to store");
            }
        }

        match auth_store.get_device_cert(&identity.serial_hex).await {
            Ok(Some(cert_rec)) => {
                if cert_rec.revoked_at.is_some()
                    || cert_rec.expires_at <= Utc::now()
                    || cert_rec.user_id != identity.user_id
                    || cert_rec.device_id != identity.device_id
                {
                    debug!(%peer_addr, serial = %identity.serial_hex, "rejecting revoked/expired/mismatched relay cert");
                    return;
                }
            }
            Ok(None) => {
                debug!(%peer_addr, serial = %identity.serial_hex, "rejecting unknown relay cert");
                return;
            }
            Err(err) => {
                warn!(%peer_addr, error = %err, "failed querying device cert from store");
                return;
            }
        }

        match auth_store.get_user_by_id(identity.user_id).await {
            Ok(Some(user)) if user.status == STATUS_ACTIVE => {}
            Ok(_) => {
                debug!(%peer_addr, user_id = %identity.user_id, "rejecting relay cert for inactive/missing user");
                return;
            }
            Err(err) => {
                warn!(%peer_addr, error = %err, "failed querying user for mTLS relay");
                return;
            }
        }

        match auth_store.get_by_id(&identity.device_id).await {
            Ok(Some(dev)) => {
                if dev.disabled || dev.owner_user_id != Some(identity.user_id) {
                    debug!(%peer_addr, device_id = %identity.device_id, "rejecting relay cert for disabled/unbound device");
                    return;
                }
            }
            Ok(None) => {
                debug!(%peer_addr, device_id = %identity.device_id, "rejecting relay cert for missing device");
                return;
            }
            Err(err) => {
                warn!(%peer_addr, error = %err, "failed querying device for mTLS relay");
                return;
            }
        }

        self.handle_relay_stream_inner(
            RelayStream::Tls(Box::new(tls_stream)),
            peer_addr,
            permit,
            Some(identity.device_id),
            connect_kick_seq,
        )
        .await;
    }
}
