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
use splicefuzz_core::{Escaped, Signal, Verdict};
use splicefuzz_engine::{
    Budget, FindingCounts, FindingKind, ProgressInterval, Reproducibility, StopReason,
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
}

/// @brief Describes the findings of a campaign.
///
/// @param counts The counts of each kind.
///
/// @return One object for each, the crashes by the number of their signal and
/// then the timeouts.
#[must_use]
pub fn findings(counts: &BTreeMap<FindingKind, FindingCounts>) -> Vec<Findings> {
    counts
        .iter()
        .map(|(kind, counts)| Findings {
            ending: (*kind).into(),
            saved: counts.recorded,
            duplicates: counts.duplicates,
            over_limit: counts.over_limit,
        })
        .collect()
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
/// @return The number of the first one that timed out, or `None`.
#[must_use]
pub const fn first_timeout(reproducibility: Reproducibility) -> Option<u64> {
    match reproducibility {
        Reproducibility::Kept => None,
        Reproducibility::Lost { execution } => Some(execution),
    }
}
