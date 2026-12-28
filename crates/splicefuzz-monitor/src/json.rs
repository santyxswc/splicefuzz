/*
 * @file json.rs
 * @brief The parts that the JSON outputs of splicefuzz have in common.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

//! @brief The parts that the JSON outputs of splicefuzz have in common.
//!
//! The names of the fields are part of the interface. Text that somebody else
//! chose is always a value, escaped by [`escaped`], and never a name.

use std::collections::BTreeMap;
use std::time::Duration;

use serde::Serialize;
use splicefuzz_core::coverage::{Buckets, Novelty};
use splicefuzz_core::{Escaped, Resource, Signal, Verdict};
use splicefuzz_engine::{
    Budget, CampaignConfig, Coverage as Reached, FindingCounts, FindingKind, ProgressInterval,
    QueueWork, Reproducibility, Schedule, StopReason,
};
use splicefuzz_os::probe::signal_name;

/// @brief Escapes bytes that somebody else chose.
///
/// @param bytes Any bytes.
///
/// @return Printable ASCII. A JSON reader that undoes the escapes of JSON finds
/// this text, and no control character.
///
/// @example
///
/// ```
/// assert_eq!(splicefuzz_monitor::json::escaped(b"a\x1b\xff"), r"a\x1b\xff");
/// ```
#[must_use]
pub fn escaped(bytes: &[u8]) -> String {
    Escaped::new(bytes).to_string()
}

/// @brief Gives a time as a whole number of microseconds.
///
/// @param time The time.
///
/// @return The number, or the largest one if it does not fit.
#[must_use]
pub fn microseconds(time: Duration) -> u64 {
    u64::try_from(time.as_micros()).unwrap_or(u64::MAX)
}

/// @brief How an execution ended.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Ending {
    /// @brief The target exited.
    Completed {
        /// @brief The exit code.
        exit_code: u8,
    },
    /// @brief A signal ended it.
    Crashed {
        /// @brief Number of the signal.
        signal: u8,
        /// @brief Its name, if it has one.
        signal_name: Option<&'static str>,
    },
    /// @brief It was killed at the deadline.
    TimedOut,
    /// @brief It went over a limit of the fuzzer, and the kernel ended it.
    LimitReached {
        /// @brief What the limit was about.
        resource: &'static str,
    },
    /// @brief A signal ended a process of the target, and a new process did not
    /// die with the same input.
    NotReproduced {
        /// @brief Number of the signal.
        signal: u8,
        /// @brief Its name, if it has one.
        signal_name: Option<&'static str>,
    },
}

impl Ending {
    /// @brief Describes a crash.
    ///
    /// @param signal The signal.
    ///
    /// @return Its number and its name.
    fn crashed(signal: Signal) -> Self {
        Self::Crashed {
            signal: signal.number(),
            signal_name: signal_name(signal),
        }
    }
}

impl From<Verdict> for Ending {
    /// @brief Describes a verdict.
    ///
    /// @param verdict The verdict.
    ///
    /// @return Its serialized form.
    fn from(verdict: Verdict) -> Self {
        match verdict {
            Verdict::Completed { exit_code } => Self::Completed { exit_code },
            Verdict::Crashed { signal } => Self::crashed(signal),
            Verdict::TimedOut => Self::TimedOut,
            Verdict::LimitReached { resource } => Self::LimitReached {
                resource: match resource {
                    Resource::FileSize => "file_size",
                },
            },
        }
    }
}

impl From<FindingKind> for Ending {
    /// @brief Describes how the execution of a finding ended.
    ///
    /// @param kind The kind of the finding.
    ///
    /// @return Its serialized form.
    fn from(kind: FindingKind) -> Self {
        match kind {
            FindingKind::Crashed { signal } => Self::crashed(signal),
            FindingKind::TimedOut => Self::TimedOut,
            FindingKind::NotReproduced { signal } => Self::NotReproduced {
                signal: signal.number(),
                signal_name: signal_name(signal),
            },
        }
    }
}

/// @brief What happened to the findings of one kind.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Findings {
    /// @brief The kind, whose fields are part of this object.
    #[serde(flatten)]
    pub ending: Ending,
    /// @brief Those that were saved.
    pub saved: u64,
    /// @brief Those that were not, because the same input is saved.
    pub duplicates: u64,
    /// @brief Those that were not, because enough of the kind are.
    pub over_limit: u64,
    /// @brief Those that were not, because they reached nothing new. The field is
    /// left out if there is no coverage.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub known_trace: Option<u64>,
}

/// @brief Describes the findings of a campaign.
///
/// @param counts The counts of each kind.
///
/// @param coverage Whether the campaign has coverage.
///
/// @return One object for each: the crashes by the number of their signal, then
/// the timeouts, and then what was not reproduced, by the signal.
#[must_use]
pub fn findings(counts: &BTreeMap<FindingKind, FindingCounts>, coverage: bool) -> Vec<Findings> {
    counts
        .iter()
        .map(|(kind, counts)| Findings {
            ending: (*kind).into(),
            saved: counts.recorded,
            duplicates: counts.duplicates,
            over_limit: counts.over_limit,
            known_trace: coverage.then_some(counts.known_trace),
        })
        .collect()
}

/// @brief What a campaign with coverage has so far.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Coverage {
    /// @brief Entries of the queue, the seeds included.
    pub entries: u32,
    /// @brief Positions of the map.
    pub map_len: usize,
    /// @brief Those that an execution that completed has reached.
    pub positions: usize,
    /// @brief Those of them that changed between two runs of an entry.
    pub unstable: usize,
    /// @brief The others, in thousandths of the ones that were reached.
    pub stability_permille: u16,
}

impl From<Reached> for Coverage {
    /// @brief Describes what the engine says.
    ///
    /// @param coverage The numbers of the engine.
    ///
    /// @return Its serialized form.
    fn from(coverage: Reached) -> Self {
        Self {
            entries: coverage.entries,
            map_len: coverage.map_len,
            positions: coverage.positions,
            unstable: coverage.unstable,
            stability_permille: coverage.stability(),
        }
    }
}

/// @brief How a campaign with coverage has gone through its queue so far.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Queue {
    /// @brief The cycle, from 1. It is 0 with the schedule `uniform`, which has
    /// none.
    pub cycle: u64,
    /// @brief Entries that are the cheapest one for some position.
    pub favored: usize,
    /// @brief Executions that trimming took.
    pub trim_executions: u64,
    /// @brief Entries that trimming made shorter.
    pub trimmed_entries: u64,
    /// @brief Bytes that it removed from them.
    pub trimmed_bytes: u64,
}

impl From<QueueWork> for Queue {
    /// @brief Describes what the engine says.
    ///
    /// @param queue The numbers of the engine.
    ///
    /// @return Its serialized form.
    fn from(queue: QueueWork) -> Self {
        Self {
            cycle: queue.cycle,
            favored: queue.favored,
            trim_executions: queue.trimmed.executions,
            trimmed_entries: queue.trimmed.entries,
            trimmed_bytes: queue.trimmed.bytes,
        }
    }
}

/// @brief Which entry is mutated next, and what is done to it when it enters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Scheduling {
    /// @brief `explore`, `fast` or `uniform`.
    pub schedule: &'static str,
    /// @brief Whether the cheapest entry of each position comes first. Always
    /// `false` with `uniform`.
    pub favored: bool,
    /// @brief `time` or `work`: what an entry costs. With `time` the choices depend
    /// on the clock. Left out with `uniform`, which does not ask.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cost: Option<&'static str>,
    /// @brief Most executions to make an entry shorter. `null` without trimming.
    pub trim_executions: Option<u32>,
}

impl From<&CampaignConfig> for Scheduling {
    /// @brief Takes what decides it.
    ///
    /// @param config The configuration.
    ///
    /// @return Its serialized form.
    fn from(config: &CampaignConfig) -> Self {
        let cycles = config.schedule != Schedule::Uniform;
        Self {
            schedule: config.schedule.name(),
            favored: cycles && config.favored,
            cost: cycles.then(|| config.cost.name()),
            trim_executions: config.trim.map(Into::into),
        }
    }
}

/// @brief What is done to an entry in its turn.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Mutating {
    /// @brief `small` or `even`: how long the blocks of the random changes are.
    pub block_sizes: &'static str,
    /// @brief Whether entries are joined with others. Always `false` with the
    /// schedule `uniform`.
    pub splice: bool,
    /// @brief Most inputs of the walks of an entry. `null` without walks.
    pub walk_inputs: Option<u32>,
    /// @brief Words of the dictionaries. 0 without one.
    pub dictionary_tokens: usize,
    /// @brief Whether values that the target compared are replaced. Always `false`
    /// if it cannot tell them.
    pub comparisons: bool,
    /// @brief Whether they give words. Always `false` if the target cannot tell them.
    pub auto_dictionary: bool,
}

impl From<&CampaignConfig> for Mutating {
    /// @brief Takes what decides it.
    ///
    /// @param config The configuration.
    ///
    /// @return Its serialized form.
    fn from(config: &CampaignConfig) -> Self {
        Self {
            block_sizes: config.mutations.blocks.name(),
            splice: config.splices(),
            walk_inputs: config.mutations.walk.map(Into::into),
            dictionary_tokens: config.mutations.tokens,
            comparisons: config.mutations.comparisons,
            auto_dictionary: config.mutations.auto_dictionary,
        }
    }
}

/// @brief Names a table of buckets.
///
/// @param buckets The table.
///
/// @return `classic` or `v5`, which is also what the command line takes.
#[must_use]
pub const fn buckets(buckets: Buckets) -> &'static str {
    match buckets {
        Buckets::Classic => "classic",
        Buckets::V5 => "v5",
    }
}

/// @brief Names how new a trace is.
///
/// @param novelty How new it is.
///
/// @return `nothing`, `new_bucket` or `new_position`.
#[must_use]
pub const fn novelty(novelty: Novelty) -> &'static str {
    match novelty {
        Novelty::Nothing => "nothing",
        Novelty::NewBucket => "new_bucket",
        Novelty::NewPosition => "new_position",
    }
}

/// @brief A quantity of executions or of time: a budget, or an interval.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Amount {
    /// @brief So many executions.
    Executions(u64),
    /// @brief So much time, in microseconds.
    DurationUs(u64),
}

impl Amount {
    /// @brief Describes a budget.
    ///
    /// @param budget The budget.
    ///
    /// @return `None` if it has the largest number of executions, which is how a
    /// campaign without a budget is configured.
    #[must_use]
    pub fn of_budget(budget: Budget) -> Option<Self> {
        match budget {
            Budget::Executions(u64::MAX) => None,
            Budget::Executions(executions) => Some(Self::Executions(executions)),
            Budget::Duration(time) => Some(Self::DurationUs(microseconds(time))),
        }
    }
}

impl From<ProgressInterval> for Amount {
    /// @brief Describes an interval.
    ///
    /// @param interval The interval.
    ///
    /// @return Its serialized form.
    fn from(interval: ProgressInterval) -> Self {
        match interval {
            ProgressInterval::Executions(executions) => Self::Executions(executions.get()),
            ProgressInterval::Duration(time) => Self::DurationUs(microseconds(time)),
        }
    }
}

/// @brief Names the reason why a campaign ended.
///
/// @param reason The reason.
///
/// @return `budget_spent` or `stop_requested`.
#[must_use]
pub const fn stop(reason: StopReason) -> &'static str {
    match reason {
        StopReason::BudgetSpent => "budget_spent",
        StopReason::StopRequested => "stop_requested",
    }
}

/// @brief Gives the execution from which on a campaign may not repeat.
///
/// @param reproducibility What the campaign says.
///
/// @return The number of the first one that reached a deadline, or `None`.
#[must_use]
pub const fn first_timeout(reproducibility: Reproducibility) -> Option<u64> {
    match reproducibility {
        Reproducibility::Kept => None,
        Reproducibility::Lost { execution } => Some(execution),
    }
}
