use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

use super::types::{CancellationFlag, DEFAULT_HALFCLOSE_GRACE};

pub(super) const COPY_BUF_SIZE: usize = 64 * 1024;
pub(super) const COPY_POOL_SHARDS: usize = 8;
pub(super) const COPY_POOL_SHARD_CAP: usize = 16;
const _: () = assert!(COPY_POOL_SHARDS * COPY_POOL_SHARD_CAP * COPY_BUF_SIZE == 8 * 1024 * 1024);
pub(super) const USERSPACE_YIELD_BYTES: usize = 128 * 1024;

pub(super) static COPY_BUF_POOL: CopyBufPool = CopyBufPool::new();

pub(super) struct CopyBufPool {
    pub(super) shards: [std::sync::Mutex<Vec<Vec<u8>>>; COPY_POOL_SHARDS],
    next_shard: AtomicUsize,
    /// Tracks whether `get()` was invoked since the last `shrink_idle()` sweep.
    /// Hot path performs a read-only `Relaxed` load when already true to avoid dirtying the cache line.
    active: AtomicBool,
    #[cfg(test)]
    pub(super) live: AtomicUsize,
}

impl CopyBufPool {
    pub(super) const fn new() -> Self {
        Self {
            shards: [const { std::sync::Mutex::new(Vec::new()) }; COPY_POOL_SHARDS],
            next_shard: AtomicUsize::new(0),
            active: AtomicBool::new(false),
            #[cfg(test)]
            live: AtomicUsize::new(0),
        }
    }

    pub(super) fn get(&self) -> PooledBuf<'_> {
        if !self.active.load(Ordering::Relaxed) {
            self.active.store(true, Ordering::Relaxed);
        }
        let start = self.next_shard.fetch_add(1, Ordering::Relaxed) % COPY_POOL_SHARDS;
        // Bind before branching so Rust 2021 drops shards[start]'s MutexGuard immediately.
        let first = self.shards[start]
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .pop()
            .filter(|buf| buf.len() == COPY_BUF_SIZE);
        let (shard, buf) = if let Some(buf) = first {
            (start, buf)
        } else {
            let mut found = None;
            for offset in 1..COPY_POOL_SHARDS {
                let idx = (start + offset) % COPY_POOL_SHARDS;
                if let Ok(mut guard) = self.shards[idx].try_lock() {
                    if let Some(buf) = guard.pop().filter(|b| b.len() == COPY_BUF_SIZE) {
                        found = Some((idx, buf));
                        break;
                    }
                }
            }
            found.unwrap_or_else(|| (start, vec![0u8; COPY_BUF_SIZE]))
        };
        #[cfg(test)]
        self.live.fetch_add(1, Ordering::SeqCst);
        PooledBuf {
            pool: self,
            shard,
            buf,
        }
    }

    fn put(&self, shard_hint: usize, buf: Vec<u8>) {
        #[cfg(test)]
        self.live.fetch_sub(1, Ordering::SeqCst);
        if buf.len() != COPY_BUF_SIZE {
            return;
        }
        let start = shard_hint % COPY_POOL_SHARDS;
        {
            let mut guard = self.shards[start]
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if guard.len() < COPY_POOL_SHARD_CAP {
                guard.push(buf);
                return;
            }
        }
        for offset in 1..COPY_POOL_SHARDS {
            let idx = (start + offset) % COPY_POOL_SHARDS;
            if let Ok(mut guard) = self.shards[idx].try_lock() {
                if guard.len() < COPY_POOL_SHARD_CAP {
                    guard.push(buf);
                    return;
                }
            }
        }
    }

    /// Reclaim all idle pooled 64 KiB buffers when no `get()` occurred since the previous sweep,
    /// returning `(freed_buffers, was_active_since_last_sweep)`.
    /// Buffers are dropped outside the shard mutexes to avoid stalling concurrent callers.
    pub(super) fn shrink_idle_with_activity(&self) -> (usize, bool) {
        if self.active.swap(false, Ordering::AcqRel) {
            return (0, true);
        }
        let mut freed = 0usize;
        for shard in &self.shards {
            let drained = {
                let mut guard = shard
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                freed += guard.len();
                std::mem::take(&mut *guard)
            };
            drop(drained);
        }
        (freed, false)
    }

    /// Reclaim all idle pooled 64 KiB buffers when no `get()` occurred since the previous sweep.
    /// Buffers are dropped outside the shard mutexes to avoid stalling concurrent callers.
    #[cfg(test)]
    pub(super) fn shrink_idle(&self) -> usize {
        self.shrink_idle_with_activity().0
    }
}

/// Periodically reclaim idle buffers from the global relay copy buffer pool (up to 8 MiB)
/// when no relay userspace copy activity occurred since the previous sweep.
pub fn shrink_idle_copy_pool() -> usize {
    COPY_BUF_POOL.shrink_idle_with_activity().0
}

/// Same as [`shrink_idle_copy_pool`], also reporting whether any userspace copy buffer was
/// borrowed since the previous sweep so callers can coordinate idle allocator reclamation.
pub fn shrink_idle_copy_pool_with_activity() -> (usize, bool) {
    COPY_BUF_POOL.shrink_idle_with_activity()
}

pub(super) struct PooledBuf<'a> {
    pool: &'a CopyBufPool,
    shard: usize,
    buf: Vec<u8>,
}

impl PooledBuf<'_> {
    fn as_slice(&self) -> &[u8] {
        &self.buf
    }

    fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.buf
    }
}

impl Drop for PooledBuf<'_> {
    fn drop(&mut self) {
        let buf = std::mem::take(&mut self.buf);
        self.pool.put(self.shard, buf);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DirPhase {
    Active,
    ShuttingDown,
    Done,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DirStep {
    Pending,
    Done,
    YieldBudget,
    Err,
}

struct DirState<'a> {
    buf: Option<PooledBuf<'a>>,
    pos: usize,
    cap: usize,
    need_flush: bool,
    phase: DirPhase,
}

impl DirState<'_> {
    fn new() -> Self {
        Self {
            buf: None,
            pos: 0,
            cap: 0,
            need_flush: false,
            phase: DirPhase::Active,
        }
    }

    fn clear_buf(&mut self) {
        self.buf = None;
        self.pos = 0;
        self.cap = 0;
    }
}

/// Bounded 32 KiB userspace bidirectional copy fallback with half-close propagation and
/// immediate cancellation wakeup (used on non-Linux targets or if Linux `splice(2)` setup fails).
pub async fn copy_bidirectional_userspace(
    a: &mut TcpStream,
    b: &mut TcpStream,
    bytes_a_to_b: Arc<AtomicU64>,
    bytes_b_to_a: Arc<AtomicU64>,
    cancel: CancellationFlag,
) -> io::Result<()> {
    copy_bidirectional_pooled(
        a,
        b,
        bytes_a_to_b,
        bytes_b_to_a,
        None,
        None,
        cancel,
        DEFAULT_HALFCLOSE_GRACE,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn copy_bidirectional_pooled<S>(
    a: &mut S,
    b: &mut S,
    bytes_a_to_b: Arc<AtomicU64>,
    bytes_b_to_a: Arc<AtomicU64>,
    total_a_to_b: Option<Arc<AtomicU64>>,
    total_b_to_a: Option<Arc<AtomicU64>>,
    cancel: CancellationFlag,
    halfclose_grace: Duration,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    copy_bidirectional_pooled_with_pool(
        a,
        b,
        bytes_a_to_b,
        bytes_b_to_a,
        total_a_to_b,
        total_b_to_a,
        cancel,
        halfclose_grace,
        &COPY_BUF_POOL,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn copy_bidirectional_pooled_with_pool<S>(
    a: &mut S,
    b: &mut S,
    bytes_a_to_b: Arc<AtomicU64>,
    bytes_b_to_a: Arc<AtomicU64>,
    total_a_to_b: Option<Arc<AtomicU64>>,
    total_b_to_a: Option<Arc<AtomicU64>>,
    cancel: CancellationFlag,
    halfclose_grace: Duration,
    pool: &CopyBufPool,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut ab = DirState::new();
    let mut ba = DirState::new();
    let mut ab_first = true;
    let mut halfclose_deadline: Option<Pin<Box<tokio::time::Sleep>>> = None;

    let cancel_wait = cancel.cancelled();
    tokio::pin!(cancel_wait);

    std::future::poll_fn(|cx| {
        if cancel.is_cancelled() || cancel_wait.as_mut().poll(cx).is_ready() {
            ab.clear_buf();
            ba.clear_buf();
            return Poll::Ready(Ok(()));
        }

        let mut poll_bytes: usize = 0;

        let (step_ab, step_ba) = if ab_first {
            let s_ab = poll_one_dir(
                cx,
                a,
                b,
                &mut ab,
                pool,
                &bytes_a_to_b,
                total_a_to_b.as_deref(),
                &mut poll_bytes,
            );
            if s_ab == DirStep::Err {
                cancel.cancel();
                ab.clear_buf();
                ba.clear_buf();
                return Poll::Ready(Ok(()));
            }
            let s_ba = poll_one_dir(
                cx,
                b,
                a,
                &mut ba,
                pool,
                &bytes_b_to_a,
                total_b_to_a.as_deref(),
                &mut poll_bytes,
            );
            (s_ab, s_ba)
        } else {
            let s_ba = poll_one_dir(
                cx,
                b,
                a,
                &mut ba,
                pool,
                &bytes_b_to_a,
                total_b_to_a.as_deref(),
                &mut poll_bytes,
            );
            if s_ba == DirStep::Err {
                cancel.cancel();
                ab.clear_buf();
                ba.clear_buf();
                return Poll::Ready(Ok(()));
            }
            let s_ab = poll_one_dir(
                cx,
                a,
                b,
                &mut ab,
                pool,
                &bytes_a_to_b,
                total_a_to_b.as_deref(),
                &mut poll_bytes,
            );
            (s_ab, s_ba)
        };
        ab_first = !ab_first;

        if step_ab == DirStep::Err || step_ba == DirStep::Err {
            cancel.cancel();
            ab.clear_buf();
            ba.clear_buf();
            return Poll::Ready(Ok(()));
        }

        if ab.phase == DirPhase::Done && ba.phase == DirPhase::Done {
            ab.clear_buf();
            ba.clear_buf();
            return Poll::Ready(Ok(()));
        }

        if (ab.phase == DirPhase::Done || ba.phase == DirPhase::Done)
            && halfclose_grace > Duration::ZERO
        {
            let deadline = halfclose_deadline
                .get_or_insert_with(|| Box::pin(tokio::time::sleep(halfclose_grace)));
            if deadline.as_mut().poll(cx).is_ready() {
                cancel.cancel();
                ab.clear_buf();
                ba.clear_buf();
                return Poll::Ready(Ok(()));
            }
        }

        if step_ab == DirStep::YieldBudget
            || step_ba == DirStep::YieldBudget
            || poll_bytes >= USERSPACE_YIELD_BYTES
        {
            cx.waker().wake_by_ref();
        }

        Poll::Pending
    })
    .await
}

fn poll_flush_writer<W: AsyncWrite + Unpin>(
    cx: &mut Context<'_>,
    writer: &mut W,
    need_flush: &mut bool,
) -> Poll<io::Result<()>> {
    loop {
        match Pin::new(&mut *writer).poll_flush(cx) {
            Poll::Ready(Err(e)) if e.kind() == io::ErrorKind::Interrupted => continue,
            Poll::Ready(Ok(())) => {
                *need_flush = false;
                return Poll::Ready(Ok(()));
            }
            other => return other,
        }
    }
}

fn poll_shutdown_writer<W: AsyncWrite + Unpin>(
    cx: &mut Context<'_>,
    writer: &mut W,
) -> Poll<io::Result<()>> {
    loop {
        match Pin::new(&mut *writer).poll_shutdown(cx) {
            Poll::Ready(Err(e)) if e.kind() == io::ErrorKind::Interrupted => continue,
            other => return other,
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn poll_one_dir<'a, R, W>(
    cx: &mut Context<'_>,
    reader: &mut R,
    writer: &mut W,
    state: &mut DirState<'a>,
    pool: &'a CopyBufPool,
    counter: &AtomicU64,
    total_counter: Option<&AtomicU64>,
    poll_bytes: &mut usize,
) -> DirStep
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    loop {
        match state.phase {
            DirPhase::Done => return DirStep::Done,
            DirPhase::ShuttingDown => {
                if state.need_flush {
                    match poll_flush_writer(cx, writer, &mut state.need_flush) {
                        Poll::Pending => return DirStep::Pending,
                        Poll::Ready(Err(_)) => {
                            state.clear_buf();
                            return DirStep::Err;
                        }
                        Poll::Ready(Ok(())) => {}
                    }
                }
                match poll_shutdown_writer(cx, writer) {
                    Poll::Pending => return DirStep::Pending,
                    Poll::Ready(Err(_)) => {
                        state.clear_buf();
                        return DirStep::Err;
                    }
                    Poll::Ready(Ok(())) => {
                        state.phase = DirPhase::Done;
                        return DirStep::Done;
                    }
                }
            }
            DirPhase::Active => {
                while state.pos < state.cap {
                    let Some(pooled) = state.buf.as_ref() else {
                        state.clear_buf();
                        break;
                    };
                    let slice = &pooled.as_slice()[state.pos..state.cap];
                    let write_res = loop {
                        match Pin::new(&mut *writer).poll_write(cx, slice) {
                            Poll::Ready(Err(e)) if e.kind() == io::ErrorKind::Interrupted => {
                                continue;
                            }
                            other => break other,
                        }
                    };
                    match write_res {
                        Poll::Pending => return DirStep::Pending,
                        Poll::Ready(Ok(0)) => {
                            state.clear_buf();
                            return DirStep::Err;
                        }
                        Poll::Ready(Ok(n)) => {
                            state.pos += n;
                            state.need_flush = true;
                            *poll_bytes += n;
                            let delta = n as u64;
                            counter.fetch_add(delta, Ordering::Relaxed);
                            if let Some(total) = total_counter {
                                total.fetch_add(delta, Ordering::Relaxed);
                            }
                            if state.pos == state.cap {
                                state.clear_buf();
                                break;
                            }
                        }
                        Poll::Ready(Err(_)) => {
                            state.clear_buf();
                            return DirStep::Err;
                        }
                    }
                }

                if *poll_bytes >= USERSPACE_YIELD_BYTES {
                    if state.need_flush {
                        match poll_flush_writer(cx, writer, &mut state.need_flush) {
                            Poll::Pending => return DirStep::Pending,
                            Poll::Ready(Err(_)) => return DirStep::Err,
                            Poll::Ready(Ok(())) => {}
                        }
                    }
                    return DirStep::YieldBudget;
                }

                let mut pooled = pool.get();
                let read_res = {
                    let mut read_buf = ReadBuf::new(pooled.as_mut_slice());
                    loop {
                        match Pin::new(&mut *reader).poll_read(cx, &mut read_buf) {
                            Poll::Ready(Err(e)) if e.kind() == io::ErrorKind::Interrupted => {
                                continue;
                            }
                            Poll::Ready(Ok(())) => break Poll::Ready(Ok(read_buf.filled().len())),
                            Poll::Ready(Err(e)) => break Poll::Ready(Err(e)),
                            Poll::Pending => break Poll::Pending,
                        }
                    }
                };

                match read_res {
                    Poll::Pending => {
                        drop(pooled);
                        if state.need_flush {
                            match poll_flush_writer(cx, writer, &mut state.need_flush) {
                                Poll::Pending => return DirStep::Pending,
                                Poll::Ready(Err(_)) => return DirStep::Err,
                                Poll::Ready(Ok(())) => {}
                            }
                        }
                        return DirStep::Pending;
                    }
                    Poll::Ready(Ok(0)) => {
                        drop(pooled);
                        state.phase = DirPhase::ShuttingDown;
                    }
                    Poll::Ready(Ok(n)) => {
                        state.buf = Some(pooled);
                        state.pos = 0;
                        state.cap = n;
                    }
                    Poll::Ready(Err(_)) => {
                        drop(pooled);
                        return DirStep::Err;
                    }
                }
            }
        }
    }
}
