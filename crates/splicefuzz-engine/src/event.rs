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
use splicefuzz_core::coverage::Novelty;
use splicefuzz_core::lineage::EntryId;

use crate::{CampaignConfig, Coverage, FindingCounts, FindingKind, QueueWork, Summary, TakenBack};

/// @brief Something that happened in a campaign.
///
/// The order is fixed. [`Event::Started`] or [`Event::Resumed`] is the first and
/// [`Event::Finished`] the last. What comes from one execution is announced in the order of the
/// variants below. An entry that is trimmed is added after its calibration and its
/// trimming, so the three events come together then, and the findings and the
/// progress of those executions come before them. A campaign that ends with an error emits no
/// [`Event::Finished`], and one without entries emits nothing.
///
/// @note No event has bytes that the target chose. What it has of an execution
/// is numbers that the executor observed, or counted in the trace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// @brief The campaign is about to run its first seed.
    Started {
        /// @brief The configuration, which has the seed and the table of the
        /// buckets.
        config: CampaignConfig,
        /// @brief How many entries the corpus has.
        entries: u32,
        /// @brief How many positions the executor reports. With zero the campaign
        /// is blind.
        map_len: usize,
    },
    /// @brief A campaign that had ended, or was cut, goes on. It comes before everything
    /// else that the process says about it, and instead of [`Event::Started`].
    Resumed {
        /// @brief The configuration. Its budget can be another one than before.
        config: CampaignConfig,
        /// @brief How many times it was resumed, with this one.
        times: u32,
        /// @brief Executions before it. What came after them in the process before is done
        /// again.
        executions: u64,
        /// @brief Entries of the queue.
        entries: u32,
        /// @brief Positions that the executor reports.
        map_len: usize,
        /// @brief What was newer and is gone.
        taken_back: TakenBack,
    },
    /// @brief A seed was run for the first time. There is one for each entry that
    /// the campaign starts with, unless it ends before.
    SeedRun {
        /// @brief The entry.
        entry: EntryId,
        /// @brief How it ended. If it is not [`Verdict::Completed`], the entry is
        /// not mutated.
        verdict: Verdict,
        /// @brief Whether it had not ended at the deadline, but did within a
        /// longer one. Then it is not mutated either.
        slow: bool,
    },
    /// @brief The first time that a deadline passed, also if the input ended
    /// within a longer one. It is emitted at most once.
    ///
    /// @see [`Reproducibility`](crate::Reproducibility)
    ReproducibilityLost {
        /// @brief The number of the execution whose deadline passed.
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
    /// @brief An input is an entry now, because it reached something new, or because
    /// it is what trimming left of a seed. Without coverage there is none. The
    /// seeds have no such event.
    EntryAdded {
        /// @brief The new entry.
        entry: EntryId,
        /// @brief The one that it was made from.
        parent: EntryId,
        /// @brief How many operations were performed on it, with the removals of the
        /// trimming.
        operations: usize,
        /// @brief The number of the execution that reached it, before any trimming.
        execution: u64,
        /// @brief How new what it reached was. [`Novelty::Nothing`] for a trimmed
        /// seed.
        novelty: Novelty,
        /// @brief Positions that were reached up to that execution.
        positions: usize,
    },
    /// @brief An entry was run several times: a seed that completed, or a new
    /// entry. Without coverage there is none.
    Calibrated(Calibration),
    /// @brief Blocks of an entry were removed, or it was tried. There is one for each
    /// entry for which that took an execution.
    EntryTrimmed(Trimming),
    /// @brief The scheduler began another cycle through the queue. Only the cycles
    /// 1, 2, 4, 8 and so on are announced: with a small queue and a quick target
    /// there are hundreds in each second. A scheduler without cycles has none.
    CycleStarted {
        /// @brief The number of the cycle.
        cycle: u64,
        /// @brief Executions before it.
        executions: u64,
        /// @brief Entries that can be chosen.
        entries: usize,
        /// @brief Those of them that are favored.
        favored: usize,
    },
    /// @brief Every seed was run, and the deadline of an execution was taken from
    /// them. It is emitted at most once, before the first input that is not a
    /// seed, and only with [`Deadline::Calibrated`](crate::Deadline::Calibrated).
    DeadlineChosen {
        /// @brief The longest run of a seed that completed.
        slowest: Duration,
        /// @brief The deadline from now on.
        timeout: Duration,
    },
    /// @brief The state of the campaign, at the pace of
    /// [`CampaignConfig::progress`].
    Progress {
        /// @brief Executions so far, those of the seeds included.
        executions: u64,
        /// @brief The findings of each kind that was seen.
        findings: BTreeMap<FindingKind, FindingCounts>,
        /// @brief Executions that did not end at the deadline, and did within a
        /// longer one.
        slow: u64,
        /// @brief Executions that ended at a limit of the fuzzer.
        limited: u64,
        /// @brief What was reached. `None` if the executor reports no coverage.
        coverage: Option<Coverage>,
        /// @brief How the campaign has gone through its queue.
        queue: QueueWork,
        /// @brief What the clock says. It is an observation, and it differs when
        /// the campaign is repeated.
        elapsed: Duration,
    },
    /// @brief The campaign ended without an error.
    Finished(Summary),
}

/// @brief What running an entry several times showed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Calibration {
    /// @brief The entry.
    pub entry: EntryId,
    /// @brief The number of its last run.
    pub execution: u64,
    /// @brief How many times it was run in all.
    pub runs: u32,
    /// @brief Positions that at least one of the runs reached, without a run that
    /// was a finding.
    pub reached: usize,
    /// @brief Those that were not the same in all of these runs. They are not
    /// judged from now on. Some may have been known from another entry.
    pub unstable: usize,
    /// @brief The conclusion.
    pub outcome: CalibrationOutcome,
    /// @brief Positions that the campaign has reached so far.
    pub positions: usize,
}

/// @brief The conclusion of a [`Calibration`]. Whatever it is, the entry stays
/// and can be mutated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CalibrationOutcome {
    /// @brief All the runs reached the same.
    Stable,
    /// @brief Some position changed between runs.
    Unstable,
    /// @brief A run crashed or timed out, and it was the last one. The entry is
    /// unstable in what matters most: the same input completes and does not.
    /// The run was treated as any other finding.
    Finding(FindingKind),
    /// @brief A run did not end at the deadline, and did within a longer one. It
    /// was the last one, because each of the others could wait as long.
    Slow,
    /// @brief A run went over a limit of the fuzzer, and it was the last one. Each of
    /// the others could use as much.
    Limited,
    /// @brief The campaign ended before the last run.
    Unfinished,
}

/// @brief What trimming an entry did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Trimming {
    /// @brief The entry. For a seed that got shorter it is the new entry, which is
    /// mutated in its place.
    pub entry: EntryId,
    /// @brief The number of the last execution that it took.
    pub execution: u64,
    /// @brief How many executions it took.
    pub executions: u32,
    /// @brief The length before.
    pub before: usize,
    /// @brief The length after.
    pub after: usize,
}

/// @brief Where the input of a finding comes from, without the operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    /// @brief It is a seed, which was run for the first time.
    Seed {
        /// @brief The entry.
        entry: EntryId,
    },
    /// @brief It was made from an entry.
    Derived {
        /// @brief The entry.
        parent: EntryId,
        /// @brief How many operations were performed on it. There are none if the
        /// entry itself ended so when it was calibrated.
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

    /// @brief Says how many bytes were written, if the events are kept somewhere that
    /// only grows. It is asked before a campaign is written down, and what is before
    /// this place has to survive as long as the memento.
    ///
    /// @return The number, without an event that was written in part. `None` by default.
    fn position(&mut self) -> Option<u64> {
        None
    }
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

    /// @brief Asks both.
    ///
    /// @return What the first one that knows says.
    fn position(&mut self) -> Option<u64> {
        let (first, second) = (self.0.position(), self.1.position());
        first.or(second)
    }
}
