/*
 * @file config.rs
 * @brief What a campaign is told to do, and what it says at the end.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

//! @brief What a campaign is told to do, and what it says at the end.

use alloc::collections::BTreeMap;
use core::num::{NonZeroU32, NonZeroU64, NonZeroUsize};
use core::time::Duration;

use splicefuzz_core::coverage::Buckets;

use crate::{FindingCounts, FindingKind};

/// @brief When a campaign ends by itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Budget {
    /// @brief After exactly so many executions. Those of the seeds count, so a
    /// small budget can end before every seed was run.
    Executions(u64),
    /// @brief Before the first execution that would start when the clock has
    /// reached this time.
    Duration(Duration),
}

/// @brief How often [`Event::Progress`](crate::Event::Progress) is emitted.
///
/// Whether it is time is looked at after each execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProgressInterval {
    /// @brief Each time that the number of executions is a multiple of this.
    Executions(NonZeroU64),
    /// @brief When at least this time has passed since the last one, or since
    /// the campaign started.
    Duration(Duration),
}

/// @brief Where the deadline of an execution comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Deadline {
    /// @brief The executor keeps the one that it was created with.
    #[default]
    Fixed,
    /// @brief The seeds are run with the one of the executor. Then it gets
    /// another one, from the time that they took. What times out depends on the
    /// machine then, so such a campaign is not deterministic.
    Calibrated(DeadlineRule),
}

/// @brief How a deadline follows from the slowest run of a seed.
///
/// It is a multiple, rounded up to a step, and not less than a minimum nor more
/// than a maximum.
///
/// @example
///
/// ```
/// use core::time::Duration;
///
/// use splicefuzz_engine::DeadlineRule;
///
/// let rule = DeadlineRule::default();
/// let after = |micros| rule.deadline(Duration::from_micros(micros)).as_millis();
/// assert_eq!([after(10), after(12_345), after(400_000)], [100, 130, 1000]);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeadlineRule {
    /// @brief How many times the slowest run. 10 by default.
    pub factor: u32,
    /// @brief The deadline is a multiple of so many milliseconds. 10 by default.
    pub step_ms: NonZeroU32,
    /// @brief The shortest one. 100 ms by default.
    pub minimum: Duration,
    /// @brief The longest one. 1 second by default.
    pub maximum: Duration,
}

impl Default for DeadlineRule {
    /// @brief Gives ten times the slowest run, in steps of 10 ms, from 100 ms to
    /// one second.
    ///
    /// The minimum is for the scheduler: on a machine with other work, a process
    /// can wait for tens of milliseconds without having done anything.
    ///
    /// @return The rule.
    fn default() -> Self {
        Self {
            factor: 10,
            step_ms: NonZeroU32::MIN.saturating_add(9),
            minimum: Duration::from_millis(100),
            maximum: Duration::from_secs(1),
        }
    }
}

impl DeadlineRule {
    /// @brief Computes the deadline.
    ///
    /// @param slowest The slowest run of a seed.
    ///
    /// @return The deadline. If the minimum is over the maximum, the maximum
    /// counts.
    #[must_use]
    pub fn deadline(&self, slowest: Duration) -> Duration {
        let step = u128::from(self.step_ms.get()).saturating_mul(1_000_000);
        let steps = slowest
            .saturating_mul(self.factor)
            .as_nanos()
            .div_ceil(step);
        let nanos = u64::try_from(steps.saturating_mul(step)).unwrap_or(u64::MAX);
        Duration::from_nanos(nanos)
            .max(self.minimum)
            .min(self.maximum)
    }
}

/// @brief Which entry is mutated next, and how many inputs are made from it.
///
/// @see [`Configured`](crate::Configured), which is the scheduler of each one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Schedule {
    /// @brief The queue in cycles, with more energy for the entries that look good:
    /// [`Power::Explore`](crate::Power::Explore).
    #[default]
    Explore,
    /// @brief The queue in cycles, with more energy for the entries whose path is
    /// rare: [`Power::Fast`](crate::Power::Fast).
    Fast,
    /// @brief Any entry with the same probability, and one input from it:
    /// [`Uniform`](crate::Uniform). It is what version 0.4.0 did.
    Uniform,
}

impl Schedule {
    /// @brief Gives the name.
    ///
    /// @return `explore`, `fast` or `uniform`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Explore => "explore",
            Self::Fast => "fast",
            Self::Uniform => "uniform",
        }
    }
}

/// @brief What the effort of an execution is measured in.
///
/// The effort times the length is what an entry costs, and the cheapest entry
/// that reaches a position is favored.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Cost {
    /// @brief In what the trace says: the sum of the smallest count of each bucket.
    /// It stands for the time that the execution took, and it is the same each time
    /// that the campaign is repeated.
    #[default]
    Work,
    /// @brief In time: the shortest run of the entry. The choices of the campaign
    /// depend on the machine then.
    Time,
}

impl Cost {
    /// @brief Gives the name.
    ///
    /// @return `work` or `time`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Work => "work",
            Self::Time => "time",
        }
    }
}

/// @brief How long the blocks are that a random mutation inserts, removes or
/// writes over.
///
/// @see `Havoc` in `splicefuzz-mutators`, which draws them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum BlockSizes {
    /// @brief Short ones most of the time, and now and then one of any length.
    #[default]
    Small,
    /// @brief Every number of bits with the same probability, up to the largest
    /// block. It is what version 0.4.0 did.
    Even,
}

impl BlockSizes {
    /// @brief Gives the name.
    ///
    /// @return `small` or `even`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Small => "small",
            Self::Even => "even",
        }
    }
}

/// @brief What the stages of a campaign do to an entry.
///
/// The campaign works through the stages in its ports and does not look at this.
/// It is here so that one value says all that decides a campaign, like
/// [`CampaignConfig::schedule`]. `stages` in `splicefuzz-mutators` makes the
/// stages of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Mutations {
    /// @brief How long the blocks of the random mutations are.
    pub blocks: BlockSizes,
    /// @brief Whether an entry is joined with another one in a cycle that comes
    /// after one without a new entry. It needs a schedule that has cycles, so it
    /// decides nothing with [`Schedule::Uniform`].
    pub splice: bool,
    /// @brief Most inputs of the walks that an entry gets in its first turn. With
    /// `None` it gets none.
    pub walk: Option<NonZeroU32>,
    /// @brief How many words of a dictionary there are.
    pub tokens: usize,
    /// @brief Whether an entry gets, in its first turn, the inputs in which a value
    /// that the target compared is replaced by the one that it was compared with.
    /// It changes nothing if the executor cannot tell the comparisons.
    pub comparisons: bool,
    /// @brief Whether what the target compares with becomes words of the random
    /// mutations. It changes nothing if the executor cannot tell the comparisons.
    pub auto_dictionary: bool,
}

impl Mutations {
    /// @brief Most inputs of the walks of an entry, if there are walks and nothing
    /// else is said.
    ///
    /// All the walks take about 440 inputs for each byte, without the words of a
    /// dictionary. So this is enough for all of them on an entry of 140 bytes.
    pub const WALK_INPUTS: NonZeroU32 = match NonZeroU32::new(1 << 16) {
        Some(inputs) => inputs,
        None => NonZeroU32::MIN,
    };

    /// @brief Gives what a campaign does if nothing else is said.
    ///
    /// @return Small blocks, splicing, no walks, no words, and no use of the
    /// comparisons.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            blocks: BlockSizes::Small,
            splice: true,
            walk: None,
            tokens: 0,
            comparisons: false,
            auto_dictionary: false,
        }
    }
}

impl Default for Mutations {
    /// @brief The same as [`Mutations::new`].
    ///
    /// @return The values.
    fn default() -> Self {
        Self::new()
    }
}

/// @brief What decides how a campaign runs, apart from its ports.
///
/// @example
///
/// ```
/// use core::time::Duration;
///
/// use splicefuzz_engine::{Budget, CampaignConfig};
///
/// let mut config = CampaignConfig::new(7, Budget::Executions(100_000));
/// assert_eq!(config.max_findings_per_kind.get(), 8);
/// assert!(config.is_deterministic());
///
/// config.budget = Budget::Duration(Duration::from_secs(60));
/// assert!(!config.is_deterministic());
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CampaignConfig {
    /// @brief The seed of every random decision.
    pub seed: u64,
    /// @brief When the campaign ends.
    pub budget: Budget,
    /// @brief How often it says how it is going.
    pub progress: ProgressInterval,
    /// @brief Most findings of each [`FindingKind`] that are saved. A copy of
    /// their inputs stays in memory.
    pub max_findings_per_kind: NonZeroUsize,
    /// @brief How the counts of a trace are grouped. Without coverage it decides
    /// nothing.
    pub buckets: Buckets,
    /// @brief How many times each entry is run in all when it enters, to find
    /// what changes between runs. With 1 it is not repeated. Without coverage it
    /// decides nothing, and each seed is run once.
    pub calibration_runs: NonZeroU32,
    /// @brief Where the deadline of an execution comes from.
    pub deadline: Deadline,
    /// @brief Which entry is mutated next.
    ///
    /// The campaign asks the scheduler in its ports and does not look at this. It
    /// is here so that one value says all that decides a campaign:
    /// [`Configured::new`](crate::Configured::new) makes the scheduler of it.
    pub schedule: Schedule,
    /// @brief Whether the entries that are the cheapest ones for some position come
    /// first. If not, every entry gets the same number of turns. It is for the
    /// scheduler, like `schedule`, and decides nothing if that is
    /// [`Schedule::Uniform`].
    pub favored: bool,
    /// @brief What the effort of an entry is measured in.
    pub cost: Cost,
    /// @brief Most executions that are used to make an entry shorter when it
    /// enters. With `None` no entry is trimmed. Without coverage it decides
    /// nothing.
    ///
    /// @note Each execution can add one operation to the lineage of the entry. The
    /// limits of whoever reads the record have to allow for them.
    pub trim: Option<NonZeroU32>,
    /// @brief What the stages do. It is for whoever makes them, like `schedule`.
    pub mutations: Mutations,
}

impl CampaignConfig {
    /// @brief Executions to trim an entry, if nothing else is said.
    ///
    /// If nothing can be removed, they are enough for blocks of 1/256 of the entry,
    /// because the passes before that take 2 + 4 + ... + 256 = 510.
    const TRIM_EXECUTIONS: NonZeroU32 = match NonZeroU32::new(512) {
        Some(executions) => executions,
        None => NonZeroU32::MIN,
    };

    /// @brief Findings of each kind that are saved, if nothing else is said.
    const MAX_FINDINGS_PER_KIND: NonZeroUsize = match NonZeroUsize::new(8) {
        Some(limit) => limit,
        None => NonZeroUsize::MIN,
    };

    /// @brief Executions between two progress events, if nothing else is said.
    const PROGRESS_EXECUTIONS: NonZeroU64 = match NonZeroU64::new(1000) {
        Some(executions) => executions,
        None => NonZeroU64::MIN,
    };

    /// @brief Runs of each entry, if nothing else is said.
    ///
    /// A position that is reached in half of the runs looks the same in all of
    /// `n` runs with a probability of 2 / 2^n. That is 1 in 16 with 5 runs. Each
    /// run after them would halve it again for the same price, which every
    /// entry pays, and what is missed has another chance with the next entry.
    const CALIBRATION_RUNS: NonZeroU32 = match NonZeroU32::new(5) {
        Some(runs) => runs,
        None => NonZeroU32::MIN,
    };

    /// @brief Configures a campaign with the default values.
    ///
    /// @param seed The seed.
    ///
    /// @param budget When it ends.
    ///
    /// @return The configuration: progress every 1000 executions, at most 8
    /// findings of each kind, the classic buckets, 5 runs of each entry, the
    /// deadline of the executor, the schedule [`Schedule::Explore`] with favored
    /// entries and without the clock, up to 512 executions to trim an entry, and
    /// the stages of [`Mutations::new`].
    ///
    /// @note These are the defaults of this library, and not all of them are the
    /// ones of the command `splicefuzz fuzz`: it does not trim unless it is asked
    /// to, and its entries cost their time unless the campaign is deterministic.
    /// `docs/ablation.md` has the measurement behind that.
    #[must_use]
    pub const fn new(seed: u64, budget: Budget) -> Self {
        Self {
            seed,
            budget,
            progress: ProgressInterval::Executions(Self::PROGRESS_EXECUTIONS),
            max_findings_per_kind: Self::MAX_FINDINGS_PER_KIND,
            buckets: Buckets::Classic,
            calibration_runs: Self::CALIBRATION_RUNS,
            deadline: Deadline::Fixed,
            schedule: Schedule::Explore,
            favored: true,
            cost: Cost::Work,
            trim: Some(Self::TRIM_EXECUTIONS),
            mutations: Mutations::new(),
        }
    }

    /// @brief Turns off what came after version 0.4.0.
    ///
    /// @return The same configuration with [`Schedule::Uniform`], without trimming,
    /// and with [`BlockSizes::Even`] and nothing else in its mutations. With the
    /// scheduler and the stages of it, a campaign saves the same inputs as one of
    /// 0.4.0.
    #[must_use]
    pub const fn uniform(self) -> Self {
        Self {
            schedule: Schedule::Uniform,
            trim: None,
            mutations: Mutations {
                blocks: BlockSizes::Even,
                splice: false,
                walk: None,
                tokens: 0,
                comparisons: false,
                auto_dictionary: false,
            },
            ..self
        }
    }

    /// @brief Tells whether no decision of the campaign looks at the clock.
    ///
    /// @return `true` if both the budget and the progress are counted in
    /// executions, the deadline does not come from the time of the seeds, and the
    /// scheduler is not told how long an entry takes.
    #[must_use]
    pub const fn is_deterministic(&self) -> bool {
        !self.schedule_has_clock()
            && matches!(
                (self.budget, self.progress, self.deadline),
                (
                    Budget::Executions(_),
                    ProgressInterval::Executions(_),
                    Deadline::Fixed
                )
            )
    }

    /// @brief Tells whether entries are joined with others.
    ///
    /// @return Whether that is asked for and the schedule has cycles.
    #[must_use]
    pub const fn splices(&self) -> bool {
        self.mutations.splice && !matches!(self.schedule, Schedule::Uniform)
    }

    /// @brief Tells whether the target is asked what it compares.
    ///
    /// @return Whether some part of the campaign has a use for it.
    #[must_use]
    pub const fn compares(&self) -> bool {
        self.mutations.comparisons || self.mutations.auto_dictionary
    }

    /// @brief Tells whether the choice of the entries looks at the clock.
    ///
    /// Such a campaign cannot be repeated by its number of executions.
    ///
    /// @return Whether the cost is a time and the schedule has a use for it.
    #[must_use]
    pub const fn schedule_has_clock(&self) -> bool {
        matches!(self.cost, Cost::Time) && !matches!(self.schedule, Schedule::Uniform)
    }
}

/// @brief Why a campaign ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopReason {
    /// @brief The budget was spent. It is also the reason if a stop was
    /// requested when nothing was left to do.
    BudgetSpent,
    /// @brief Somebody asked for it.
    StopRequested,
}

/// @brief Whether the findings of a campaign can be had again.
///
/// Repeating means the same version, seed, corpus, stages, executor and
/// configuration, and a budget of [`Summary::executions`]. That works too for a
/// campaign that was stopped by the clock or by a request: neither changes what
/// was done before.
///
/// @note This is about what was observed. If the configuration lets the clock
/// choose the entries, [`CampaignConfig::schedule_has_clock`] says so, and the
/// campaign does not repeat whatever this value is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reproducibility {
    /// @brief Nothing that was observed depends on time.
    ///
    /// @note It assumes that the target depends only on its input. The engine
    /// cannot check that, and it cannot see that an execution almost timed out.
    /// Positions that are unstable, in [`Coverage`], are a sign that it does not.
    Kept,
    /// @brief The deadline of an execution passed, whether or not it ended within a
    /// longer one. Whether it does so again depends on the
    /// load of the machine, and so does what follows from it.
    Lost {
        /// @brief The first execution that did. What came before it can still be
        /// repeated.
        execution: u64,
    },
}

/// @brief What a campaign with coverage has so far.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Coverage {
    /// @brief Entries of the corpus, the seeds included.
    pub entries: u32,
    /// @brief Positions of the map.
    pub map_len: usize,
    /// @brief Those that an execution that completed has reached.
    pub positions: usize,
    /// @brief Those of them that changed between two runs of the same entry.
    pub unstable: usize,
}

impl Coverage {
    /// @brief Says which part of what was reached does not change between runs.
    ///
    /// @return The positions that are not unstable, in thousandths of the ones
    /// that were reached and rounded down: it is 1000 only if none is unstable.
    ///
    /// @example
    ///
    /// ```
    /// use splicefuzz_engine::Coverage;
    ///
    /// let coverage = Coverage { entries: 2, map_len: 4096, positions: 3000, unstable: 1 };
    /// assert_eq!(coverage.stability(), 999);
    /// ```
    #[must_use]
    pub fn stability(&self) -> u16 {
        let wide = |count: usize| u64::try_from(count).map_or(u128::MAX, u128::from);
        let stable = wide(self.positions.saturating_sub(self.unstable));
        stable
            .saturating_mul(1000)
            .checked_div(wide(self.positions))
            .and_then(|stability| u16::try_from(stability).ok())
            .unwrap_or(1000)
    }
}

/// @brief What trimming did so far.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Trimmed {
    /// @brief Executions that it took. They are part of all the executions.
    pub executions: u64,
    /// @brief Entries that are shorter now.
    pub entries: u64,
    /// @brief Bytes that were removed from all of them together.
    pub bytes: u64,
}

/// @brief How the campaign has gone through its queue so far.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct QueueWork {
    /// @brief The cycle, from 1. It is 0 before the first one, and always with a
    /// scheduler that has none.
    pub cycle: u64,
    /// @brief Entries that are favored.
    pub favored: usize,
    /// @brief What trimming did.
    pub trimmed: Trimmed,
}

/// @brief What a campaign did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Summary {
    /// @brief How many times the target was run, those of the seeds included.
    pub executions: u64,
    /// @brief The findings of each kind that was seen.
    pub findings: BTreeMap<FindingKind, FindingCounts>,
    /// @brief Executions that did not end at the deadline, and did within a longer
    /// one. They are no findings, and none of their inputs became an entry.
    pub slow: u64,
    /// @brief Executions in which the target went over a limit of the fuzzer
    /// ([`Verdict::LimitReached`](splicefuzz_core::Verdict::LimitReached)). They are no
    /// findings either, and none of their inputs became an entry.
    pub limited: u64,
    /// @brief Why it ended.
    pub stop: StopReason,
    /// @brief Whether it can be repeated.
    pub reproducibility: Reproducibility,
    /// @brief What it reached. `None` if the executor reports no coverage.
    pub coverage: Option<Coverage>,
    /// @brief How it went through its queue.
    pub queue: QueueWork,
    /// @brief What the clock said at the end. It is an observation, and it
    /// differs when the campaign is repeated.
    pub elapsed: Duration,
}
