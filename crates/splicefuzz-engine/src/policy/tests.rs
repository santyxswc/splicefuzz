/*
 * @file tests.rs
 * @brief Tests of the rule that decides which findings are saved.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

//! @brief Tests of the rule that decides which findings are saved.

use alloc::collections::BTreeMap;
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

#[test]
fn it_goes_on_with_the_findings_that_were_saved_and_with_no_others() {
    let kind = FindingKind::TimedOut;
    let restored = |recorded: u64, inputs: &[&[u8]]| {
        let counts = FindingCounts {
            recorded,
            known_trace: 5,
            ..FindingCounts::default()
        };
        let inputs = inputs.iter().map(|input| (kind, input.to_vec())).collect();
        FindingPolicy::restored(TWO, &BTreeMap::from([(kind, counts)]), inputs)
    };
    let mut policy = restored(2, &[b"a", b"b"]);
    let mut admit = |input| policy.as_mut().map(|policy| policy.admit(kind, input));
    assert_eq!(admit(b"a"), Some(false), "it is saved");
    assert_eq!(admit(b"c"), Some(false), "there is no room");
    let expected = FindingCounts {
        recorded: 2,
        duplicates: 1,
        over_limit: 1,
        known_trace: 5,
    };
    let counts = policy.map(|policy| policy.counts());
    assert_eq!(counts, Some(BTreeMap::from([(kind, expected)])));

    assert!(restored(1, &[b"a", b"b"]).is_none(), "one too many");
    assert!(restored(2, &[b"a"]).is_none(), "one is missing");
    assert!(restored(2, &[b"a", b"a"]).is_none(), "one is there twice");
    // As many as it says, and more than a campaign saves.
    assert!(restored(3, &[b"a", b"b", b"c"]).is_none());
    let unknown = [(kind, b"a".to_vec())].into();
    assert!(FindingPolicy::restored(TWO, &BTreeMap::new(), unknown).is_none());
}
