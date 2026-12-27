/*
 * @file report.rs
 * @brief What the battery found.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

//! @brief What the battery found.

use std::fmt;
use std::time::Duration;

use splicefuzz_core::{Escaped, Verdict};

/// @brief A point of the contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Point {
    /// @brief An execution has the verdict of what happened. A target that could
    /// not be started is an error and has no verdict.
    Verdicts,
    /// @brief The target receives exactly the bytes it was given.
    Input,
    /// @brief The verdict does not depend on earlier executions.
    Independence,
    /// @brief A target that does not end is stopped at the deadline: not before,
    /// and at most [`TOLERANCE`](crate::TOLERANCE) after it. The time that the
    /// executor gives agrees with that.
    Deadline,
    /// @brief The diagnostics are what the last execution wrote to its standard
    /// error, up to a limit.
    ///
    /// @note Zeros at the end may be missing. An executor that takes the length
    /// from the contents cannot tell them from what was never written.
    Diagnostics,
    /// @brief A target cannot change the bytes that the caller holds, nor what
    /// the next execution receives.
    Untouched,
    /// @brief No process of the target is alive when the executor returns, apart
    /// from the ones that take the next input.
    ///
    /// @note A target that creates processes faster than they are killed is a
    /// known gap, and no case is about it.
    Cleanup,
    /// @brief A trace has exactly as many positions as the executor said, however
    /// the execution ended.
    TraceLength,
    /// @brief A trace has only the counts of its own execution.
    TraceOwn,
    /// @brief The same input gives the same trace, if the target is
    /// deterministic.
    TraceSame,
    /// @brief The comparisons are those of the last execution, if they were asked
    /// for before it. Asking for them changes nothing else, and the same input
    /// gives the same ones, if the target is deterministic.
    Comparisons,
}

impl fmt::Display for Point {
    /// @brief Writes a short name.
    ///
    /// @param f Destination.
    ///
    /// @return The result of writing.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(match self {
            Self::Verdicts => "verdicts",
            Self::Input => "input",
            Self::Independence => "independence",
            Self::Deadline => "deadline",
            Self::Diagnostics => "diagnostics",
            Self::Untouched => "untouched",
            Self::Cleanup => "cleanup",
            Self::TraceLength => "trace length",
            Self::TraceOwn => "trace own",
            Self::TraceSame => "trace same",
            Self::Comparisons => "comparisons",
        })
    }
}

/// @brief How an executor broke the contract.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Breach {
    /// @brief It gave a verdict for a program that does not exist.
    Started(Verdict),
    /// @brief It could not run the target. This is its message.
    Failed(String),
    /// @brief It gave another verdict.
    Verdict {
        /// @brief The one of the table.
        expected: Verdict,
        /// @brief The one that it gave.
        found: Verdict,
    },
    /// @brief The times do not agree with the deadline or with each other.
    Time {
        /// @brief The deadline.
        deadline: Duration,
        /// @brief What the executor said.
        elapsed: Duration,
        /// @brief What was measured around the call.
        measured: Duration,
    },
    /// @brief The diagnostics are not what the target wrote.
    Diagnostics {
        /// @brief What it wrote.
        expected: Vec<u8>,
        /// @brief What the executor gave.
        found: Vec<u8>,
    },
    /// @brief The diagnostics are longer than the limit.
    Unbounded {
        /// @brief The limit.
        limit: usize,
        /// @brief Their length.
        found: usize,
    },
    /// @brief The bytes of the caller are not the same as before the execution.
    InputChanged,
    /// @brief These processes of the target were alive after the execution.
    Alive(Vec<u32>),
    /// @brief The trace has another length than the map.
    TraceLength {
        /// @brief The length of the map.
        expected: usize,
        /// @brief The length of the trace, or the one of the map if it changed.
        found: usize,
    },
    /// @brief The executor reports coverage, and the target reached nothing.
    NothingReached,
    /// @brief A trace is not equal to the one that it had to be equal to.
    TraceDiffers {
        /// @brief The first position with another count.
        position: usize,
    },
    /// @brief It gave comparisons that nobody had asked for, or before the first
    /// execution.
    Unasked,
    /// @brief The target tells what it compares, and here it told nothing.
    NothingCompared,
    /// @brief The comparisons are not equal to those that they had to be equal to.
    ComparisonsDiffer {
        /// @brief How many there had to be.
        expected: usize,
        /// @brief How many there were.
        found: usize,
    },
}

impl fmt::Display for Breach {
    /// @brief Writes what was expected and what happened.
    ///
    /// @param f Destination.
    ///
    /// @return The result of writing.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Started(verdict) => {
                write!(f, "a program that does not exist gave {verdict:?}")
            }
            Self::Failed(error) => write!(f, "the target was not run: {error}"),
            Self::Verdict { expected, found } => {
                write!(f, "expected {expected:?} and got {found:?}")
            }
            Self::Time {
                deadline,
                elapsed,
                measured,
            } => write!(
                f,
                "with a deadline of {deadline:?}, the executor said {elapsed:?} and the call \
                 took {measured:?}"
            ),
            Self::Diagnostics { expected, found } => write!(
                f,
                "expected {} bytes of diagnostics, `{}`, and got {}, `{}`",
                expected.len(),
                Escaped::truncated(expected, 80),
                found.len(),
                Escaped::truncated(found, 80)
            ),
            Self::Unbounded { limit, found } => {
                write!(f, "{found} bytes of diagnostics, and the limit is {limit}")
            }
            Self::InputChanged => f.write_str("the bytes of the caller changed"),
            Self::Alive(pids) => write!(f, "still alive: {pids:?}"),
            Self::TraceLength { expected, found } => {
                write!(
                    f,
                    "a trace had {found} positions, and the map has {expected}"
                )
            }
            Self::NothingReached => f.write_str("the trace had no counts"),
            Self::TraceDiffers { position } => {
                write!(f, "the trace had another count at position {position}")
            }
            Self::Unasked => f.write_str("it told comparisons that nobody had asked for"),
            Self::NothingCompared => f.write_str("it told no comparisons"),
            Self::ComparisonsDiffer { expected, found } => write!(
                f,
                "it told {found} comparisons, which are not the {expected} expected"
            ),
        }
    }
}

/// @brief A breach and the execution in which it was seen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Broken {
    /// @brief What the target was doing.
    pub during: String,
    /// @brief What was wrong.
    pub breach: Breach,
}

/// @brief What happened with a case.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// @brief The executor kept the contract.
    Kept,
    /// @brief The executor broke it.
    Broken(Broken),
    /// @brief The case was not run, for this reason.
    Skipped(&'static str),
}

/// @brief One case of the battery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Case {
    /// @brief The point of the contract that it is about.
    pub point: Point,
    /// @brief What it tries.
    pub name: String,
    /// @brief What happened.
    pub outcome: Outcome,
}

/// @brief Every case of the battery, also the ones that were not run.
///
/// Its text has one line for each case.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use = "a broken contract is only told here"]
pub struct Report {
    /// @brief The cases, in the order of the points.
    pub cases: Vec<Case>,
}

impl Report {
    /// @brief Gives the names of the cases that were skipped.
    ///
    /// @return The names, in order.
    #[must_use]
    pub fn skipped(&self) -> Vec<&str> {
        self.cases
            .iter()
            .filter(|case| matches!(case.outcome, Outcome::Skipped(_)))
            .map(|case| case.name.as_str())
            .collect()
    }

    /// @brief Counts the cases that were run.
    ///
    /// @return How many there are.
    #[must_use]
    pub fn ran(&self) -> usize {
        self.cases.len() - self.skipped().len()
    }

    /// @brief Gives the cases in which the contract was broken.
    ///
    /// @return The point, the name and the breach of each one, in order.
    #[must_use]
    pub fn broken(&self) -> Vec<(Point, &str, &Breach)> {
        self.cases
            .iter()
            .filter_map(|case| match &case.outcome {
                Outcome::Broken(broken) => Some((case.point, case.name.as_str(), &broken.breach)),
                Outcome::Kept | Outcome::Skipped(_) => None,
            })
            .collect()
    }

    /// @brief Fails the test if the contract was broken.
    ///
    /// # Panics
    ///
    /// It was. The message is the whole report.
    pub fn assert_kept(&self) {
        assert!(self.broken().is_empty(), "\n{self}");
    }
}

impl fmt::Display for Report {
    /// @brief Writes one line for each case, and the totals.
    ///
    /// @param f Destination.
    ///
    /// @return The result of writing.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for case in &self.cases {
            let word = match case.outcome {
                Outcome::Kept => "kept",
                Outcome::Broken(_) => "BROKEN",
                Outcome::Skipped(_) => "skipped",
            };
            write!(f, "{word:<8}{:<14}{}", case.point, case.name)?;
            match &case.outcome {
                Outcome::Kept => writeln!(f)?,
                Outcome::Broken(Broken { during, breach }) => {
                    writeln!(f, ": when it {during}, {breach}")?;
                }
                Outcome::Skipped(reason) => writeln!(f, ": {reason}")?,
            }
        }
        write!(
            f,
            "{} cases run, {} broken, {} skipped",
            self.ran(),
            self.broken().len(),
            self.skipped().len()
        )
    }
}
