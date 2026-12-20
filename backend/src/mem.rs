#![deny(clippy::undocumented_unsafe_blocks)]

//! Process-level memory hygiene helpers for `rc-server`:
//! - Linux Transparent Huge Page (THP) opt-out during single-threaded startup so hosts with
//!   `THP=[always]` do not merge sparse 4 KiB heap pages into 2 MiB huge pages on small VPSes.
//! - Hysteresis-guarded sparse container shrinking for `DashMap`, `HashMap`, and `VecDeque`.

use std::collections::{HashMap, VecDeque};
use std::hash::{BuildHasher, Hash};

use dashmap::DashMap;

/// Minimum bucket/slot capacity before non-empty sparse containers are shrunk.
///
/// Shrinking only when empty or when `cap > SPARSE_SHRINK_MIN_CAP` and load factor `<= 25%`
/// avoids rehash churn on steady-state active maps while reclaiming post-burst memory.
pub const SPARSE_SHRINK_MIN_CAP: usize = 64;

#[cfg(any(target_os = "linux", test))]
const TWO_MIB: usize = 2 * 1024 * 1024;

/// Return `true` unless `RC_ALLOW_THP` explicitly opts out of disabling Linux THP.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn should_disable_thp(allow_thp_env: Option<&str>) -> bool {
    let Some(raw) = allow_thp_env.map(str::trim).filter(|s| !s.is_empty()) else {
        return true;
    };
    !matches!(
        raw.to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}

/// Parse `/proc/self/maps` lines and collect anonymous private read-write VMAs of at least
/// 2 MiB (`perms == "rw-p"`, `inode == "0"`, unnamed or `[anon:*]` such as `[anon:mimalloc]`).
#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_anon_large_vmas(maps: &str) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    for line in maps.lines() {
        let mut cols = line.split_whitespace();
        let Some(range) = cols.next() else { continue };
        let Some(perms) = cols.next() else { continue };
        let Some(_offset) = cols.next() else { continue };
        let Some(_dev) = cols.next() else { continue };
        let Some(inode) = cols.next() else { continue };
        if let Some(name) = cols.next() {
            if !name.starts_with("[anon:") {
                continue;
            }
        }
        if perms != "rw-p" || inode != "0" {
            continue;
        }
        let Some((s_hex, e_hex)) = range.split_once('-') else {
            continue;
        };
        let (Ok(start), Ok(end)) = (
            usize::from_str_radix(s_hex, 16),
            usize::from_str_radix(e_hex, 16),
        ) else {
            continue;
        };
        if start != 0 && end > start && end - start >= TWO_MIB {
            out.push((start, end - start));
        }
    }
    out
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
fn prctl_disable_thp() {
    const PRCTL_ONE: libc::c_ulong = 1;
    const PRCTL_ZERO: libc::c_ulong = 0;
    // SAFETY: `prctl(PR_SET_THP_DISABLE, 1, 0, 0, 0)` is a standard process-wide Linux kernel
    // hint that takes no user pointers. Passing explicit `libc::c_ulong` arguments matches the
    // C `unsigned long` variadic ABI on both glibc and musl.
    unsafe {
        let _ = libc::prctl(
            libc::PR_SET_THP_DISABLE,
            PRCTL_ONE,
            PRCTL_ZERO,
            PRCTL_ZERO,
            PRCTL_ZERO,
        );
    }
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
fn madvise_nohugepage(start: usize, len: usize) {
    // SAFETY: Invoked during single-threaded startup on anonymous private `rw-p` VMAs owned by
    // this process (`start != 0`, `len >= 2 MiB`). `MADV_NOHUGEPAGE` only updates kernel VMA
    // flags without modifying, zeroing, or unmapping memory, and errors are ignored best-effort.
    unsafe {
        let _ = libc::madvise(start as *mut libc::c_void, len, libc::MADV_NOHUGEPAGE);
    }
}

/// Best-effort process-wide Linux THP opt-out to prevent RSS inflation on `THP=[always]` hosts.
///
/// Must be called during single-threaded startup before creating the Tokio runtime. Set
/// `RC_ALLOW_THP=1` (or `true`/`yes`/`on`) to opt out. Silently no-ops on non-Linux targets.
#[cfg(target_os = "linux")]
pub fn disable_thp_if_needed() {
    if !should_disable_thp(std::env::var("RC_ALLOW_THP").ok().as_deref()) {
        return;
    }
    prctl_disable_thp();
    if let Ok(maps) = std::fs::read_to_string("/proc/self/maps") {
        for (start, len) in parse_anon_large_vmas(&maps) {
            madvise_nohugepage(start, len);
        }
    }
}

/// No-op on non-Linux platforms.
#[cfg(not(target_os = "linux"))]
pub fn disable_thp_if_needed() {}

/// Shrink a `DashMap` when empty with residual capacity or when load factor drops to `<= 25%`
/// above [`SPARSE_SHRINK_MIN_CAP`].
pub fn shrink_dashmap_if_sparse<K, V, S>(map: &DashMap<K, V, S>)
where
    K: Eq + Hash,
    S: BuildHasher + Clone,
{
    let cap = map.capacity();
    if cap == 0 {
        return;
    }
    let len = map.len();
    if len == 0 || (cap > SPARSE_SHRINK_MIN_CAP && len.saturating_mul(4) <= cap) {
        map.shrink_to_fit();
    }
}

/// Shrink a `HashMap` using the same hysteresis policy as [`shrink_dashmap_if_sparse`].
pub fn shrink_hashmap_if_sparse<K, V, S>(map: &mut HashMap<K, V, S>)
where
    K: Eq + Hash,
    S: BuildHasher,
{
    let cap = map.capacity();
    if cap == 0 {
        return;
    }
    let len = map.len();
    if len == 0 || (cap > SPARSE_SHRINK_MIN_CAP && len.saturating_mul(4) <= cap) {
        map.shrink_to_fit();
    }
}

/// Shrink a `VecDeque` using the same hysteresis policy as [`shrink_dashmap_if_sparse`].
pub fn shrink_vecdeque_if_sparse<T>(deque: &mut VecDeque<T>) {
    let cap = deque.capacity();
    if cap == 0 {
        return;
    }
    let len = deque.len();
    if len == 0 || (cap > SPARSE_SHRINK_MIN_CAP && len.saturating_mul(4) <= cap) {
        deque.shrink_to_fit();
    }
}

#[cfg(test)]
#[path = "mem_tests.rs"]
mod tests;
