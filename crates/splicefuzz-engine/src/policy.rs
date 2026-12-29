/*
 * @file policy.rs
 * @brief Decides which findings are saved.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

//! @brief Decides which findings are saved.
//!
//! A blind fuzzer runs into the same bug thousands of times. The rule that
//! keeps that from filling the disk:
//!
//! * Findings are put in buckets by their [`FindingKind`].
//! * An input that was already recorded in its bucket is dropped.
//! * A bucket takes a limited number of inputs. The rest are dropped.
//! * What is dropped is counted.
//!
//! With coverage the campaign asks first whether the execution reached something
//! new for its ending. One that did not is only counted here, and the rule above
//! is for the others. A crash that was not reproduced has no trace of its own, so
//! it is not asked about.
//!
//! It counts too much, because different inputs that reach one bug are
//! different findings. It also counts too little, because two bugs with the
//! same signal share a bucket, and the first can fill it. Grouping by cause is
//! the task of the triage, planned for a later version.
//!
//! The memory is bounded: a bucket keeps a copy of what it recorded, and there
//! are at most 129 buckets: one for each signal, one for timeouts, and one for
//! each signal of a crash that was not reproduced.

#[cfg(test)]
mod tests;

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;
use core::num::NonZeroUsize;

use crate::FindingKind;

/// @brief What happened to the findings of one kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FindingCounts {
    /// @brief Those that were saved.
    pub recorded: u64,
    /// @brief Those that were dropped because the same input is saved.
    pub duplicates: u64,
    /// @brief Those that were dropped because enough of the kind are saved. An
    /// input that comes twice is counted twice: it is not remembered.
    pub over_limit: u64,
    /// @brief Those that were dropped because an execution with the same ending
    /// had reached all that they did. It is always zero without coverage.
    pub known_trace: u64,
}

impl FindingCounts {
    /// @brief Counts the findings that were not saved.
    ///
    /// @return The sum of the three reasons.
    #[must_use]
    pub const fn dropped(&self) -> u64 {
        self.duplicates
            .saturating_add(self.over_limit)
            .saturating_add(self.known_trace)
    }
}

/// @brief What was seen of one kind.
#[derive(Debug, Default)]
struct Bucket {
    /// @brief The inputs that were recorded.
    inputs: BTreeSet<Vec<u8>>,
    /// @brief The counts.
    counts: FindingCounts,
}

/// @brief Decides which findings are saved, and counts them all.
#[derive(Debug)]
pub struct FindingPolicy {
    /// @brief Most inputs of a bucket.
    limit: NonZeroUsize,
    /// @brief The buckets that have seen a finding.
    buckets: BTreeMap<FindingKind, Bucket>,
}

impl FindingPolicy {
    /// @brief Creates the policy of a campaign.
    ///
    /// @param limit Most findings of each kind that are saved.
    ///
    /// @return The policy, which has seen nothing.
    pub const fn new(limit: NonZeroUsize) -> Self {
        Self {
            limit,
            buckets: BTreeMap::new(),
        }
    }

    /// @brief Creates the policy of a campaign that goes on.
    ///
    /// @param limit Most findings of each kind that are saved.
    ///
    /// @param counts What [`FindingPolicy::counts`] gave.
    ///
    /// @param inputs The inputs that were recorded.
    ///
    /// @return The policy, or `None` if the inputs are not as many as were recorded of each
    /// kind, two of a kind are equal, or there are more than the limit.
    pub fn restored(
        limit: NonZeroUsize,
        counts: &BTreeMap<FindingKind, FindingCounts>,
        inputs: Vec<(FindingKind, Vec<u8>)>,
    ) -> Option<Self> {
        let mut policy = Self::new(limit);
        for (kind, counts) in counts {
            policy.buckets.entry(*kind).or_default().counts = *counts;
        }
        for (kind, input) in inputs {
            if !policy.buckets.get_mut(&kind)?.inputs.insert(input) {
                return None;
            }
        }
        let is_right = |Bucket { inputs, counts }: &Bucket| {
            inputs.len() <= limit.get() && u64::try_from(inputs.len()) == Ok(counts.recorded)
        };
        policy.buckets.values().all(is_right).then_some(policy)
    }

    /// @brief Decides about one finding and counts it.
    ///
    /// @param kind Its kind.
    ///
    /// @param input Its input. It is copied only if the answer is yes.
    ///
    /// @return Whether it has to be saved.
    pub fn admit(&mut self, kind: FindingKind, input: &[u8]) -> bool {
        let Bucket { inputs, counts } = self.buckets.entry(kind).or_default();
        let (count, admitted) = if inputs.contains(input) {
            (&mut counts.duplicates, false)
        } else if inputs.len() >= self.limit.get() {
            (&mut counts.over_limit, false)
        } else {
            inputs.insert(input.to_vec());
            (&mut counts.recorded, true)
        };
        *count = count.saturating_add(1);
        admitted
    }

    /// @brief Counts a finding that reached nothing new, which is not saved.
    ///
    /// @param kind Its kind.
    pub fn drop_known(&mut self, kind: FindingKind) {
        let count = &mut self.buckets.entry(kind).or_default().counts.known_trace;
        *count = count.saturating_add(1);
    }

    /// @brief Gives the counts.
    ///
    /// @return Those of each kind that was seen.
    pub fn counts(&self) -> BTreeMap<FindingKind, FindingCounts> {
        self.buckets
            .iter()
            .map(|(kind, bucket)| (*kind, bucket.counts))
            .collect()
    }
}
