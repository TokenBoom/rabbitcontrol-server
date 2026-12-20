#![deny(clippy::undocumented_unsafe_blocks)]

//! Binary-scoped mimalloc cross-thread idle reclamation helpers.
//!
//! Kept exclusively in the `rc-server` binary crate (which installs `mimalloc::MiMalloc` as
//! `#[global_allocator]`) so the `rc_server` library crate and its `--lib` / `--doc` tests never
//! link against `mi_collect` without owning the global allocator.

use std::cell::Cell;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::watch;

extern "C" {
    fn mi_collect(force: bool);
}

static MI_COLLECT_EPOCH: AtomicU64 = AtomicU64::new(0);
static MI_COLLECT_IN_FLIGHT: AtomicBool = AtomicBool::new(false);

thread_local! {
    static LAST_MI_COLLECT_EPOCH: Cell<u64> = const { Cell::new(0) };
    static LAST_BARRIER_EPOCH: Cell<u64> = const { Cell::new(0) };
}

struct InFlightGuard;

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        MI_COLLECT_IN_FLIGHT.store(false, Ordering::Release);
    }
}

#[allow(unsafe_code)]
fn call_mi_collect_force() {
    // SAFETY: `rc-server` installs `mimalloc::MiMalloc` as its `#[global_allocator]`.
    // `mi_collect(true)` is thread-safe and reclaims unused pages/segments belonging to the
    // calling thread's mimalloc heap without invalidating any live allocation.
    unsafe {
        mi_collect(true);
    }
}

/// Reclaim this thread's mimalloc heap if the global reclamation epoch has advanced since the
/// thread last collected.
///
/// Intended for Tokio's `on_thread_park` hook as well as barrier tasks: the steady-state hot path
/// is a single atomic `Acquire` load and a thread-local integer comparison.
pub(crate) fn mi_collect_if_stale() -> bool {
    let epoch = MI_COLLECT_EPOCH.load(Ordering::Acquire);
    LAST_MI_COLLECT_EPOCH.with(|last| {
        if last.get() != epoch {
            last.set(epoch);
            call_mi_collect_force();
            true
        } else {
            false
        }
    })
}

/// Advance the reclamation epoch across all Tokio worker threads in two passes so both thread-local
/// free lists (`xthread_free`) and cross-thread freed segments are returned to the OS.
///
/// Only invoked from the maintenance task when the relay is confirmed idle (`!relay_busy`), so
/// active low-latency media streams are never perturbed. Returns promptly on `shutdown`.
pub(crate) async fn trigger_all_worker_mi_collect(shutdown: watch::Receiver<bool>) {
    if MI_COLLECT_IN_FLIGHT
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return;
    }
    let guard = InFlightGuard;

    if *shutdown.borrow() {
        return;
    }

    let Ok(handle) = tokio::runtime::Handle::try_current() else {
        return;
    };
    let workers = handle.metrics().num_workers().max(1);

    // Single-worker / `current_thread` fast path: run two local reclamation passes without
    // spawning blocking threads or spinning.
    if workers <= 1 {
        for _ in 0..2 {
            if *shutdown.borrow() {
                break;
            }
            MI_COLLECT_EPOCH.fetch_add(1, Ordering::Release);
            mi_collect_if_stale();
        }
        return;
    }

    let join = tokio::task::spawn_blocking(move || {
        // Move `guard` into the blocking closure so `MI_COLLECT_IN_FLIGHT` stays set until all
        // passes actually finish (even if the awaiting future is aborted on shutdown timeout).
        let _guard = guard;

        for _pass in 0..2 {
            if *shutdown.borrow() {
                break;
            }
            let target_epoch = MI_COLLECT_EPOCH.fetch_add(1, Ordering::Release) + 1;
            let remaining = Arc::new(AtomicUsize::new(workers));
            let done = Arc::new(AtomicBool::new(false));
            let mut joins = Vec::with_capacity(workers);

            for _ in 0..workers {
                let rem = Arc::clone(&remaining);
                let dn = Arc::clone(&done);
                let task_shutdown = shutdown.clone();
                joins.push(handle.spawn(async move {
                    // Collect if `on_thread_park` has not already done so for `target_epoch`.
                    mi_collect_if_stale();
                    // Track barrier arrival separately from `LAST_MI_COLLECT_EPOCH` so a worker
                    // that already ran `on_thread_park` still decrements `remaining` once and
                    // avoids stalling the barrier for the full 5ms budget.
                    let first_on_this_worker = LAST_BARRIER_EPOCH.with(|cell| {
                        if cell.get() < target_epoch {
                            cell.set(target_epoch);
                            true
                        } else {
                            false
                        }
                    });
                    if first_on_this_worker {
                        if rem.fetch_sub(1, Ordering::AcqRel) == 1 {
                            dn.store(true, Ordering::Release);
                            return;
                        }
                        let start = Instant::now();
                        while !dn.load(Ordering::Acquire)
                            && !*task_shutdown.borrow()
                            && start.elapsed() < Duration::from_millis(5)
                        {
                            std::thread::yield_now();
                        }
                    }
                }));
            }

            let wait_start = Instant::now();
            while !done.load(Ordering::Acquire)
                && !*shutdown.borrow()
                && wait_start.elapsed() < Duration::from_millis(8)
            {
                std::thread::sleep(Duration::from_millis(1));
            }
            done.store(true, Ordering::Release);
            drop(joins);
        }
    });

    let _ = join.await;
}

#[cfg(test)]
pub(crate) fn current_epoch_for_test() -> u64 {
    MI_COLLECT_EPOCH.load(Ordering::Acquire)
}

#[cfg(test)]
pub(crate) fn is_in_flight_for_test() -> bool {
    MI_COLLECT_IN_FLIGHT.load(Ordering::Acquire)
}

#[cfg(test)]
#[path = "main_mem_tests.rs"]
mod tests;
