/*
 * @file event.rs
 * @brief What a campaign tells about itself while it runs.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

//! @brief What a campaign tells about itself while it runs.

use alloc::collections::BTreeMap;
use core::time::Duration;

use splicefuzz_core::Verdict;
use splicefuzz_core::lineage::EntryId;

use crate::{CampaignConfig, FindingCounts, FindingKind, Summary};

/// @brief Something that happened in a campaign.
///
/// The order is fixed. [`Event::Started`] is the first and [`Event::Finished`]
/// the last. What comes from one execution is announced in the order of the
/// variants below. A campaign that ends with an error emits no
/// [`Event::Finished`], and one without entries emits nothing.
///
/// @note No event has bytes that the target chose. What it has of an execution
/// is numbers that the executor observed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// @brief The campaign is about to run its first seed.
    Started {
        /// @brief The configuration, which has the seed.
        config: CampaignConfig,
        /// @brief How many entries the corpus has.
        entries: u32,
    },
    /// @brief A seed was run. There is one for each entry, unless the campaign
    /// ends before.
    SeedRun {
        /// @brief The entry.
        entry: EntryId,
        /// @brief How it ended. If it is a finding, the entry is not mutated.
        verdict: Verdict,
    },
    /// @brief The first timeout. It is emitted at most once.
    ///
    /// @see [`Reproducibility`](crate::Reproducibility)
    ReproducibilityLost {
        /// @brief The number of the execution that timed out.
        execution: u64,
    },
    /// @brief A finding was saved. Those that are dropped are only counted.
    FindingRecorded {
        /// @brief How the execution ended.
        kind: FindingKind,
        /// @brief The number of the execution.
        execution: u64,
        /// @brief Where the input comes from.
        origin: Origin,
    },
    /// @brief The state of the campaign, at the pace of
    /// [`CampaignConfig::progress`].
    Progress {
        /// @brief Executions so far, those of the seeds included.
        executions: u64,
        /// @brief The findings of each kind that was seen.
        findings: BTreeMap<FindingKind, FindingCounts>,
        /// @brief What the clock says. It is an observation, and it differs when
        /// the campaign is repeated.
        elapsed: Duration,
    },
    /// @brief The campaign ended without an error.
    Finished(Summary),
}

/// @brief Where the input of a finding comes from, without the operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    /// @brief It is an entry of the corpus as it was given.
    Seed {
        /// @brief The entry.
        entry: EntryId,
    },
    /// @brief It was made from an entry.
    Derived {
        /// @brief The entry.
        parent: EntryId,
        /// @brief How many operations were performed on it.
        operations: usize,
    },
}

/// @brief Receives the events of a campaign.
///
/// `()` ignores them, and a pair of sinks gives each event to both.
///
/// @example
///
/// ```
/// use splicefuzz_engine::{Event, EventSink};
///
/// #[derive(Default)]
/// struct Count(u32);
///
/// impl EventSink for Count {
///     fn emit(&mut self, _: &Event) {
///         self.0 += 1;
///     }
/// }
///
/// let mut sinks = (Count::default(), ((), Count::default()));
/// sinks.emit(&Event::ReproducibilityLost { execution: 7 });
/// assert_eq!((sinks.0.0, sinks.1.1.0), (1, 1));
/// ```
pub trait EventSink {
    /// @brief Receives one event.
    ///
    /// The campaign waits for the call to return. A sink that can fail has to
    /// keep its error: watching a campaign is no reason to end it.
    ///
    /// @param event The event.
    fn emit(&mut self, event: &Event);
}

impl EventSink for () {
    /// @brief Does nothing.
    ///
    /// @param _event The event.
    fn emit(&mut self, _event: &Event) {}
}

impl<A: EventSink, B: EventSink> EventSink for (A, B) {
    /// @brief Gives the event to the first sink and then to the second.
    ///
    /// @param event The event.
    fn emit(&mut self, event: &Event) {
        self.0.emit(event);
        self.1.emit(event);
    }
}
