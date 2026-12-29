/*
 * @file error.rs
 * @brief Why a campaign ended before its time.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

//! @brief Why a campaign ended before its time.

use core::error::Error;
use core::fmt;

use splicefuzz_core::coverage::LengthMismatch;
use splicefuzz_core::lineage::EntryId;

/// @brief Why a campaign ended before its time.
///
/// `X`, `C` and `F` are the errors of the executor, of the corpus and of the
/// sink of findings.
///
/// @note The findings and the entries that were saved before the error stay
/// saved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CampaignError<X, C, F> {
    /// @brief The corpus has no entries.
    NoSeeds,
    /// @brief Every seed crashed, did not end at its deadline or went over a limit, so
    /// there is nothing to mutate. The crashes and the timeouts were given to the sink
    /// of findings. A seed that is only slow, or went over a limit, was not.
    NoUsableSeed {
        /// @brief How many seeds there are.
        seeds: u32,
    },
    /// @brief The target could not be run. It says nothing about the input, and
    /// nothing is recorded.
    Executor {
        /// @brief The number that the execution would have had.
        execution: u64,
        /// @brief The error of the executor.
        source: X,
    },
    /// @brief An entry of the corpus could not be read.
    Corpus {
        /// @brief The entry.
        entry: EntryId,
        /// @brief The error of the corpus.
        source: C,
    },
    /// @brief An input that reached something new could not be added to the
    /// corpus.
    Entry {
        /// @brief The number of the execution that reached it.
        execution: u64,
        /// @brief The error of the corpus.
        source: C,
    },
    /// @brief A finding could not be saved.
    Findings {
        /// @brief The number of the execution that gave it.
        execution: u64,
        /// @brief The error of the sink.
        source: F,
    },
    /// @brief Where the campaign is could not be stored. The memento before it, if there
    /// is one, still can be resumed.
    Checkpoint {
        /// @brief Executions so far.
        execution: u64,
        /// @brief The error of the sink.
        source: F,
    },
    /// @brief The executor gave a trace of another length than the one it had
    /// announced. It is a bug of the executor, and nothing of the execution is
    /// used.
    Trace {
        /// @brief The number of the execution.
        execution: u64,
        /// @brief The two lengths.
        source: LengthMismatch,
    },
    /// @brief The feedback is about a map of another length than the one of the
    /// executor. Whoever put the ports together made a mistake.
    Feedback {
        /// @brief The number of the execution.
        execution: u64,
        /// @brief The two lengths.
        source: LengthMismatch,
    },
    /// @brief The scheduler chose a parent that does not exist. It is a bug of
    /// the scheduler.
    Scheduler {
        /// @brief The position that it chose.
        chosen: usize,
        /// @brief How many parents there are.
        parents: usize,
    },
}

impl<X, C, F> fmt::Display for CampaignError<X, C, F> {
    /// @brief Writes the reason as one line. The error of a port is not part of
    /// it: [`Error::source`] gives it.
    ///
    /// @param f Destination.
    ///
    /// @return The result of writing.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoSeeds => f.write_str("the corpus has no seeds"),
            Self::NoUsableSeed { seeds } => write!(
                f,
                "no seed is left to mutate: all {seeds} crashed, timed out or went over a limit"
            ),
            Self::Executor { execution, .. } => {
                write!(f, "execution {execution} could not take place")
            }
            Self::Corpus { entry, .. } => {
                write!(f, "entry {} of the corpus cannot be read", entry.number())
            }
            Self::Entry { execution, .. } => {
                write!(
                    f,
                    "the input of execution {execution} cannot be added to the corpus"
                )
            }
            Self::Trace { execution, .. } => {
                write!(f, "the trace of execution {execution} has the wrong length")
            }
            Self::Feedback { execution, .. } => {
                write!(f, "the feedback cannot judge execution {execution}")
            }
            Self::Findings { execution, .. } => {
                write!(f, "the finding of execution {execution} cannot be saved")
            }
            Self::Checkpoint { execution, .. } => {
                write!(
                    f,
                    "the checkpoint after execution {execution} cannot be saved"
                )
            }
            Self::Scheduler { chosen, parents } => write!(
                f,
                "the scheduler chose position {chosen} among {parents} parents"
            ),
        }
    }
}

impl<X, C, F> Error for CampaignError<X, C, F>
where
    X: Error + 'static,
    C: Error + 'static,
    F: Error + 'static,
{
    /// @brief Gives the error of the port that failed.
    ///
    /// @return The error, or `None` if no port reported one.
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Executor { source, .. } => Some(source),
            Self::Corpus { source, .. } | Self::Entry { source, .. } => Some(source),
            Self::Trace { source, .. } | Self::Feedback { source, .. } => Some(source),
            Self::Findings { source, .. } | Self::Checkpoint { source, .. } => Some(source),
            Self::NoSeeds | Self::NoUsableSeed { .. } | Self::Scheduler { .. } => None,
        }
    }
}
