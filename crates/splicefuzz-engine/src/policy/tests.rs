/*
 * @file tests.rs
 * @brief Tests of the rule that decides which findings are saved.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

//! @brief Tests of the rule that decides which findings are saved.

use alloc::vec::Vec;
use core::num::NonZeroUsize;

use splicefuzz_core::Signal;

use super::{FindingCounts, FindingPolicy};
use crate::FindingKind;

/// @brief Room for two findings of each kind.
const TWO: NonZeroUsize = NonZeroUsize::MIN.saturating_add(1);

/// @brief Lists every kind there is.
///
/// @return A crash for each signal, the timeout, and a crash that was not
/// reproduced for each signal.
fn kinds() -> Vec<FindingKind> {
    let signals = || (0..=u8::MAX).filter_map(Signal::new);
    signals()
        .map(|signal| FindingKind::Crashed { signal })
        .chain([FindingKind::TimedOut])
        .chain(signals().map(|signal| FindingKind::NotReproduced { signal }))
        .collect()
}

#[test]
fn the_same_input_is_recorded_once_for_each_kind() {
    let mut policy = FindingPolicy::new(TWO);
    for kind in kinds() {
        assert!(policy.admit(kind, b"a"));
        assert!(!policy.admit(kind, b"a"));
        assert!(policy.admit(kind, b""));
    }
    let expected = FindingCounts {
        recorded: 2,
        duplicates: 1,
        over_limit: 0,
        known_trace: 0,
    };
    assert_eq!(expected.dropped(), 1);
    assert_eq!(
        policy.counts(),
        kinds().into_iter().map(|kind| (kind, expected)).collect()
    );
}

#[test]
fn a_full_bucket_drops_and_counts() {
    let mut policy = FindingPolicy::new(TWO);
    let admitted =
        [b"a", b"b", b"c", b"c", b"a"].map(|input| policy.admit(FindingKind::TimedOut, input));
    assert_eq!(admitted, [true, true, false, false, false]);

    let counts = policy.counts().get(&FindingKind::TimedOut).copied();
    let expected = FindingCounts {
        recorded: 2,
        duplicates: 1,
        over_limit: 2,
        known_trace: 0,
    };
    assert_eq!(counts, Some(expected));
    assert_eq!(expected.dropped(), 3);
}

#[test]
fn the_memory_is_bounded() {
    let mut policy = FindingPolicy::new(TWO);
    for input in 0_u32..100 {
        for kind in kinds() {
            policy.admit(kind, &input.to_le_bytes());
        }
    }
    assert_eq!(policy.buckets.len(), 129);
    for bucket in policy.buckets.values() {
        assert_eq!(bucket.inputs.len(), TWO.get());
        assert_eq!(bucket.counts.recorded, 2);
        assert_eq!(bucket.counts.over_limit, 98);
    }
}

#[test]
fn what_reached_nothing_new_is_counted_apart() {
    let mut policy = FindingPolicy::new(TWO);
    policy.drop_known(FindingKind::TimedOut);
    assert!(
        policy.admit(FindingKind::TimedOut, b"a"),
        "it takes no room"
    );
    policy.drop_known(FindingKind::TimedOut);
    let expected = FindingCounts {
        recorded: 1,
        known_trace: 2,
        ..FindingCounts::default()
    };
    let counts = policy.counts().get(&FindingKind::TimedOut).copied();
    assert_eq!(counts, Some(expected));
    assert_eq!(expected.dropped(), 2);
}
