use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use tokio::sync::{watch, Mutex};

use super::{
    current_epoch_for_test, is_in_flight_for_test, mi_collect_if_stale,
    trigger_all_worker_mi_collect, MI_COLLECT_EPOCH,
};

/// Serialize all tests touching process-global `MI_COLLECT_EPOCH` / `MI_COLLECT_IN_FLIGHT`
/// across independent Tokio runtimes when running under `cargo test`.
static TEST_LOCK: Mutex<()> = Mutex::const_new(());

#[tokio::test]
async fn mi_collect_if_stale_is_idempotent_within_same_epoch() {
    let _guard = TEST_LOCK.lock().await;

    // Synchronize this thread's TLS first, then advance one epoch and verify exact edge behavior.
    let _ = mi_collect_if_stale();
    assert!(!mi_collect_if_stale(), "same epoch must be a no-op");

    MI_COLLECT_EPOCH.fetch_add(1, Ordering::Release);
    assert!(
        mi_collect_if_stale(),
        "first call after epoch increment must collect"
    );
    assert!(
        !mi_collect_if_stale(),
        "second call within same epoch must be a no-op"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn trigger_all_worker_mi_collect_runs_two_passes_on_current_thread() {
    let _guard = TEST_LOCK.lock().await;
    let (_tx, rx) = watch::channel(false);

    let before = current_epoch_for_test();
    trigger_all_worker_mi_collect(rx).await;
    let after = current_epoch_for_test();

    assert_eq!(after, before + 2);
    assert!(!is_in_flight_for_test());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn trigger_all_worker_mi_collect_runs_two_passes_on_multi_thread_and_resets_guard() {
    let _guard = TEST_LOCK.lock().await;
    let (_tx, rx) = watch::channel(false);

    let before = current_epoch_for_test();
    let start = Instant::now();
    trigger_all_worker_mi_collect(rx).await;
    let after = current_epoch_for_test();

    assert_eq!(after, before + 2);
    assert!(!is_in_flight_for_test());
    assert!(
        start.elapsed() < Duration::from_secs(1),
        "two-pass worker collect must complete promptly"
    );
}

#[tokio::test]
async fn trigger_all_worker_mi_collect_exits_immediately_when_shutdown_signaled() {
    let _guard = TEST_LOCK.lock().await;
    let (_tx, rx) = watch::channel(true);

    let before = current_epoch_for_test();
    trigger_all_worker_mi_collect(rx).await;
    let after = current_epoch_for_test();

    assert_eq!(
        after, before,
        "already-signaled shutdown must skip reclamation passes"
    );
    assert!(!is_in_flight_for_test());
}
