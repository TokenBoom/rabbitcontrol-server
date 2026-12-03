use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use chrono::{DateTime, Utc};
use tokio::sync::{oneshot, watch, OwnedSemaphorePermit};

use super::server::RelayServer;
use super::types::{CancellationFlag, RelayStream};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ResolveState {
    Pending,
    Ready,
    Failed,
}

pub(super) struct MatchedPeer {
    pub(super) stream: RelayStream,
    pub(super) permit: Option<OwnedSemaphorePermit>,
    pub(super) arriving_kick_seq: u64,
}

pub(super) struct PendingPeer {
    pub(super) wait_id: u64,
    pub(crate) session_id: String,
    pub(super) role: u8,
    pub(super) expected_host_id: String,
    pub(super) expected_client_id: String,
    pub(super) cancel: CancellationFlag,
    pub(super) pair_tx: oneshot::Sender<MatchedPeer>,
}

pub(super) enum PendingSlot {
    Resolving(watch::Sender<ResolveState>),
    Waiting(PendingPeer),
}

pub(super) struct TaskGuard {
    server: Arc<RelayServer>,
}

impl TaskGuard {
    pub(super) fn enter(server: Arc<RelayServer>) -> Self {
        server.in_flight_tasks.fetch_add(1, Ordering::AcqRel);
        Self { server }
    }
}

impl Drop for TaskGuard {
    fn drop(&mut self) {
        if self.server.in_flight_tasks.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.server.tasks_drained.notify_waiters();
        }
    }
}

pub(super) struct ActiveSessionGuard {
    server: Arc<RelayServer>,
    run_id: u64,
    active: bool,
}

impl ActiveSessionGuard {
    pub(super) fn register(
        server: Arc<RelayServer>,
        run_id: u64,
        session: ActiveRelaySession,
    ) -> Self {
        server.active_sessions.insert(run_id, session);
        server.active_session_count.fetch_add(1, Ordering::AcqRel);
        Self {
            server,
            run_id,
            active: true,
        }
    }

    pub(super) fn remove_now(&mut self) {
        if self.active {
            self.active = false;
            if self.server.active_sessions.remove(&self.run_id).is_some() {
                self.server
                    .active_session_count
                    .fetch_sub(1, Ordering::AcqRel);
            }
        }
    }
}

impl Drop for ActiveSessionGuard {
    fn drop(&mut self) {
        self.remove_now();
    }
}

pub(super) struct PendingResolveGuard {
    server: Arc<RelayServer>,
    token: String,
    resolve_tx: watch::Sender<ResolveState>,
    armed: bool,
}

impl PendingResolveGuard {
    pub(super) fn new(
        server: Arc<RelayServer>,
        token: String,
        resolve_tx: watch::Sender<ResolveState>,
    ) -> Self {
        Self {
            server,
            token,
            resolve_tx,
            armed: true,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn into_waiting(
        mut self,
        wait_id: u64,
        session_id: String,
        role: u8,
        expected_host_id: String,
        expected_client_id: String,
        cancel: CancellationFlag,
        pair_tx: oneshot::Sender<MatchedPeer>,
    ) -> PendingWaitGuard {
        self.armed = false;
        let prev = self.server.pending.insert(
            self.token.clone(),
            PendingSlot::Waiting(PendingPeer {
                wait_id,
                session_id,
                role,
                expected_host_id,
                expected_client_id,
                cancel,
                pair_tx,
            }),
        );
        debug_assert!(matches!(prev, Some(PendingSlot::Resolving(_))));
        let _ = self.resolve_tx.send(ResolveState::Ready);
        PendingWaitGuard {
            server: Arc::clone(&self.server),
            token: self.token.clone(),
            wait_id,
            armed: true,
        }
    }
}

impl Drop for PendingResolveGuard {
    fn drop(&mut self) {
        if self.armed {
            self.armed = false;
            if self.server.pending.remove(&self.token).is_some() {
                self.server.pending_count.fetch_sub(1, Ordering::AcqRel);
            }
            let _ = self.resolve_tx.send(ResolveState::Failed);
        }
    }
}

pub(super) struct PendingWaitGuard {
    server: Arc<RelayServer>,
    token: String,
    wait_id: u64,
    armed: bool,
}

impl PendingWaitGuard {
    pub(super) fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for PendingWaitGuard {
    fn drop(&mut self) {
        if self.armed {
            self.armed = false;
            let removed = self.server.pending.remove_if(
                &self.token,
                |_, slot| matches!(slot, PendingSlot::Waiting(p) if p.wait_id == self.wait_id),
            );
            if removed.is_some() {
                self.server.pending_count.fetch_sub(1, Ordering::AcqRel);
            }
        }
    }
}

pub(super) struct ActiveRelaySession {
    pub(super) session_id: String,
    pub(super) host_id: String,
    pub(super) client_id: String,
    pub(super) started_at: DateTime<Utc>,
    pub(super) bytes_up: Arc<AtomicU64>,
    pub(super) bytes_down: Arc<AtomicU64>,
    pub(super) cancel: CancellationFlag,
}
