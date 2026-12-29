/*
 * @file finding.rs
 * @brief What a finding is, and the port through which it is saved.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

//! @brief What a finding is, and the port through which it is saved.

use alloc::vec::Vec;

use splicefuzz_core::lineage::Lineage;
use splicefuzz_core::{Signal, Verdict};

/// @brief How the execution of a finding ended.
///
/// It says little about the cause: two bugs that end with the same signal have the same kind,
/// and one bug can end in several ways. Grouping by cause is the task of the
/// triage, planned for a later version.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FindingKind {
    /// @brief A signal killed the target.
    Crashed {
        /// @brief The signal.
        signal: Signal,
    },
    /// @brief The target was still running at the deadline.
    TimedOut,
    /// @brief A signal killed a process of the target, and a new process with the
    /// same input did not crash. The cause can be in the inputs that the process
    /// had run before, in a thread, or outside of the target.
    NotReproduced {
        /// @brief The signal.
        signal: Signal,
    },
}

impl FindingKind {
    /// @brief Classifies a verdict.
    ///
    /// @param verdict How an execution ended.
    ///
    /// @return The kind, or `None` if the target completed. It is a finding
    /// exactly when [`Verdict::is_finding`] says so. No verdict is a
    /// [`FindingKind::NotReproduced`].
    ///
    /// @example
    ///
    /// ```
    /// use splicefuzz_core::Verdict;
    /// use splicefuzz_engine::FindingKind;
    ///
    /// assert_eq!(FindingKind::of(Verdict::TimedOut), Some(FindingKind::TimedOut));
    /// assert_eq!(FindingKind::of(Verdict::Completed { exit_code: 1 }), None);
    /// ```
    #[must_use]
    pub const fn of(verdict: Verdict) -> Option<Self> {
        match verdict {
            Verdict::Completed { .. } | Verdict::LimitReached { .. } => None,
            Verdict::Crashed { signal } => Some(Self::Crashed { signal }),
            Verdict::TimedOut => Some(Self::TimedOut),
        }
    }
}

/// @brief One finding, as it is given to be saved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Finding<'a> {
    /// @brief How the execution ended.
    pub kind: FindingKind,
    /// @brief The number of the execution, from 1.
    pub execution: u64,
    /// @brief The input, from the buffer of the campaign. It was never in memory
    /// that the target can write.
    pub input: &'a [u8],
    /// @brief Where the input comes from. The operations rebuild it from the
    /// bytes of its parent, with the maximum length of the mutator.
    ///
    /// The campaign always gives a [`Lineage::Derived`]. An entry that is itself a
    /// finding, when it is run as it is, comes from that entry with an empty list
    /// of operations.
    /// [`Lineage::Seed`] is for the entries of the corpus.
    pub lineage: &'a Lineage,
    /// @brief What [`Executor::diagnostics`](crate::Executor::diagnostics) gave
    /// for this execution.
    ///
    /// For a crash that was not reproduced, it is what the process that crashed
    /// had written: [`Evidence::diagnostics`](crate::Evidence::diagnostics).
    ///
    /// @warning The target chose these bytes. Escape them before they are shown.
    pub diagnostics: &'a [u8],
    /// @brief For a crash that was not reproduced, the last inputs that the same
    /// process had run before this one, the oldest one first. Any other finding
    /// has none.
    pub earlier: &'a [Vec<u8>],
}

/// @brief Saves findings.
///
/// The campaign decides which findings are worth saving, so an implementation
/// saves every one that it gets.
pub trait FindingSink {
    /// @brief Why a finding could not be saved.
    type Error: core::error::Error;

    /// @brief Saves one finding.
    ///
    /// Within a campaign the calls come in the order of
    /// [`Finding::execution`]. Two can have the same one only if the first is a
    /// crash that was not reproduced, and the second is how the new process
    /// ended. Two with the same input have different kinds.
    ///
    /// @param finding The finding. It is borrowed only for the call.
    ///
    /// @return Nothing.
    ///
    /// @retval `Err(_)` It was not saved. The campaign ends without trying
    /// again and without announcing the finding. Those saved before are not
    /// affected, and an implementation should leave nothing that looks like a
    /// complete finding.
    ///
    /// @post The finding is saved when the call returns, as far as the
    /// implementation promises: the campaign announces it right after.
    fn record(&mut self, finding: &Finding<'_>) -> Result<(), Self::Error>;
}

/// @brief A sink that also stores where the campaign is.
///
/// It is the same sink because the memento speaks of what was saved: what it counts has to
/// be there when it is.
pub trait CheckpointSink: FindingSink {
    /// @brief Stores a memento in the place of the one before.
    ///
    /// @param memento Its bytes: what [`Memento::encode`](crate::Memento::encode) gives.
    ///
    /// @return Nothing.
    ///
    /// @retval `Err(_)` It was not stored, and the campaign ends. The one before is still
    /// there.
    ///
    /// @post There is a whole memento at every moment, this one or the one before, also if
    /// the process ends in the middle.
    fn checkpoint(&mut self, memento: &[u8]) -> Result<(), Self::Error>;
}
