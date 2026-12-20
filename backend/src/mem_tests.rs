use std::collections::{HashMap, VecDeque};

use dashmap::DashMap;

use super::{
    parse_anon_large_vmas, should_disable_thp, shrink_dashmap_if_sparse, shrink_hashmap_if_sparse,
    shrink_vecdeque_if_sparse, SPARSE_SHRINK_MIN_CAP,
};

#[test]
fn should_disable_thp_defaults_true_and_honors_opt_out_env() {
    for val in [
        None,
        Some(""),
        Some("   "),
        Some("0"),
        Some("false"),
        Some("no"),
        Some("off"),
    ] {
        assert!(should_disable_thp(val), "expected THP disable for {val:?}");
    }
    for val in [
        Some("1"),
        Some(" 1 "),
        Some("true"),
        Some("TRUE"),
        Some("yes"),
        Some("On"),
    ] {
        assert!(!should_disable_thp(val), "expected THP opt-out for {val:?}");
    }
}

#[test]
fn parse_anon_large_vmas_filters_only_valid_anonymous_large_rw_mappings() {
    let sample = "\
00000000-00400000 rw-p 00000000 00:00 0
7f0000000000-7f0000400000 rw-p 00000000 00:00 0
7f0001000000-7f0001200000 rw-p 00000000 00:00 0                          [anon:mimalloc]
7f0002000000-7f0002200000 rw-p 00000000 00:00 0                          [anon:mimalloc arena]
7f0003000000-7f00031ff000 rw-p 00000000 00:00 0
7f0004000000-7f0004400000 r--p 00000000 00:00 0
7f0005000000-7f0005400000 rw-s 00000000 00:00 0
7f0006000000-7f0006400000 rw-p 00000000 08:01 12345                      /usr/lib/libfoo.so
7f0007000000-7f0007400000 rw-p 00000000 00:00 0                          [heap]
7f0008000000-7f0008400000 rw-p 00000000 00:00 0                          [stack]
7f0009000000-7f0009400000 rw-p 00000000 00:00 0                          /dev/zero (deleted)
malformed-line
zzzz-yyyy rw-p 00000000 00:00 0
7f000a000000-7f0009000000 rw-p 00000000 00:00 0
";

    let vmas = parse_anon_large_vmas(sample);
    assert_eq!(
        vmas,
        vec![
            (0x7f00_0000_0000, 0x0040_0000),
            (0x7f00_0100_0000, 0x0020_0000),
            (0x7f00_0200_0000, 0x0020_0000),
        ]
    );
}

#[test]
fn shrink_dashmap_if_sparse_reclaims_empty_and_sparse_without_churning_dense_maps() {
    let map: DashMap<usize, usize> = DashMap::new();
    // Empty untouched map is a no-op.
    shrink_dashmap_if_sparse(&map);

    for i in 0..4096usize {
        map.insert(i, i);
    }
    let peak_cap = map.capacity();
    assert!(peak_cap >= 4096);

    // Dense map (> 25% load factor) must NOT shrink.
    map.retain(|k, _| *k < (peak_cap / 2));
    let cap_before_dense = map.capacity();
    shrink_dashmap_if_sparse(&map);
    assert_eq!(
        map.capacity(),
        cap_before_dense,
        "dense DashMap must not shrink"
    );

    // Sparse map (<= 25% load factor and cap > SPARSE_SHRINK_MIN_CAP) must shrink.
    map.retain(|k, _| *k < 16);
    assert!(map.capacity() > SPARSE_SHRINK_MIN_CAP);
    shrink_dashmap_if_sparse(&map);
    assert!(
        map.capacity() < peak_cap,
        "sparse DashMap capacity {} should drop below peak {}",
        map.capacity(),
        peak_cap
    );
    assert_eq!(map.len(), 16);

    // Emptied map must shrink all the way down to zero capacity.
    map.clear();
    shrink_dashmap_if_sparse(&map);
    assert_eq!(map.capacity(), 0);
}

#[test]
fn shrink_hashmap_and_vecdeque_if_sparse_respect_hysteresis() {
    let mut map: HashMap<usize, usize> = HashMap::with_capacity(1024);
    for i in 0..600usize {
        map.insert(i, i);
    }
    let cap_dense = map.capacity();
    shrink_hashmap_if_sparse(&mut map);
    assert_eq!(map.capacity(), cap_dense);

    map.retain(|k, _| *k < 8);
    shrink_hashmap_if_sparse(&mut map);
    assert!(map.capacity() < cap_dense);
    assert_eq!(map.len(), 8);

    map.clear();
    shrink_hashmap_if_sparse(&mut map);
    assert_eq!(map.capacity(), 0);

    let mut deque: VecDeque<usize> = VecDeque::with_capacity(1024);
    for i in 0..600usize {
        deque.push_back(i);
    }
    let dq_dense = deque.capacity();
    shrink_vecdeque_if_sparse(&mut deque);
    assert_eq!(deque.capacity(), dq_dense);

    deque.truncate(8);
    shrink_vecdeque_if_sparse(&mut deque);
    assert!(deque.capacity() < dq_dense);
    assert_eq!(deque.len(), 8);

    deque.clear();
    shrink_vecdeque_if_sparse(&mut deque);
    assert_eq!(deque.capacity(), 0);
}
