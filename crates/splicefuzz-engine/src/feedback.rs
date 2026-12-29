/*
 * @file feedback.rs
 * @brief The port that judges what an execution reached, and the maps that ship.
 * @author Santiago Caicedo
 * @date 2026-12-26
 * @since 0.3.0
 * @copyright Apache-2.0
 */

//! @brief The port that judges what an execution reached, and the maps that ship.

use splicefuzz_core::coverage::{Classified, LengthMismatch, Novelty, Positions, Seen, Trace};

use crate::FindingKind;
use crate::memento::{Expected, MementoError, Reader, Resumable, Writer};

/// @brief How an execution ended, as far as coverage is concerned.
///
/// What a crash reached says nothing about what is new for an input that
/// completes, and the other way round, so each one is judged on its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Ending {
    /// @brief The target exited, with any code.
    Completed,
    /// @brief A signal killed it. All the signals are one ending.
    Crashed,
    /// @brief It was still running at the deadline.
    TimedOut,
}

impl Ending {
    /// @brief Tells how the trace of a finding ended.
    ///
    /// @param kind The kind of the finding.
    ///
    /// @return The ending. `None` for a crash that was not reproduced: the trace
    /// is the one of another process, which did not crash.
    #[must_use]
    pub const fn of(kind: FindingKind) -> Option<Self> {
        match kind {
            FindingKind::Crashed { .. } => Some(Self::Crashed),
            FindingKind::TimedOut => Some(Self::TimedOut),
            FindingKind::NotReproduced { .. } => None,
        }
    }
}

/// @brief Positions of the map in numbers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PositionCounts {
    /// @brief Those that an execution that completed has reached.
    pub seen: usize,
    /// @brief Those that changed between two executions of the same input.
    pub unstable: usize,
}

/// @brief Judges what an execution reached.
///
/// A campaign asks only if its executor reports coverage. A pair of feedbacks
/// is a feedback: both judge every trace, the most novel answer wins, and the
/// first one gives the counts.
///
/// @example
///
/// ```
/// use splicefuzz_core::coverage::{Buckets, Novelty, Trace};
/// use splicefuzz_engine::{CoverageFeedback, Ending, Feedback as _};
///
/// let mut raw = Trace::new();
/// raw.reset(3);
/// raw.counts_mut()[1] = 1;
/// let trace = raw.classify(&Buckets::Classic);
///
/// let mut feedback = CoverageFeedback::new(3);
/// assert_eq!(feedback.judge(Ending::Completed, &trace)?, Novelty::NewPosition);
/// assert_eq!(feedback.judge(Ending::Completed, &trace)?, Novelty::Nothing);
/// assert_eq!(feedback.judge(Ending::Crashed, &trace)?, Novelty::NewPosition);
/// assert_eq!(feedback.counts().seen, 1);
/// # Ok::<(), splicefuzz_core::coverage::LengthMismatch>(())
/// ```
pub trait Feedback {
    /// @brief Says how new a trace is, and remembers it.
    ///
    /// @param ending How the execution ended.
    ///
    /// @param trace What it reached.
    ///
    /// @return How new it is among the executions with the same ending.
    ///
    /// @retval `Err(LengthMismatch)` The feedback was made for a map of another
    /// length. The campaign ends.
    ///
    /// @post The same trace with the same ending has nothing new any more,
    /// whatever the campaign does with the input.
    ///
    /// @post The result depends on nothing but the calls before it.
    fn judge(
        &mut self,
        ending: Ending,
        trace: &Trace<Classified>,
    ) -> Result<Novelty, LengthMismatch>;

    /// @brief Takes note of positions that say nothing about an input.
    ///
    /// @param positions They changed between two executions of the same input.
    ///
    /// @return Nothing.
    ///
    /// @retval `Err(LengthMismatch)` They are of a map of another length.
    ///
    /// @post They are never new again, for any ending.
    fn mark_unstable(&mut self, positions: &Positions) -> Result<(), LengthMismatch>;

    /// @brief Counts positions, for the reports.
    ///
    /// @return The counts.
    fn counts(&self) -> PositionCounts;
}

/// @brief The feedback of the fuzzer: a map of what was seen for each
/// [`Ending`], and the positions that are unstable.
///
/// **Every trace that is judged is merged**, also if its input is not kept: a
/// crash that is over the limit of its kind is not news when it comes again.
/// For an execution that completed there is no difference, because the campaign
/// keeps every input with something new.
#[derive(Debug, Clone)]
pub struct CoverageFeedback {
    /// @brief What the executions that completed reached.
    completed: Seen,
    /// @brief What the ones that crashed reached.
    crashed: Seen,
    /// @brief What the ones that timed out reached until then.
    timed_out: Seen,
    /// @brief Positions that are not judged.
    unstable: Positions,
}

impl CoverageFeedback {
    /// @brief Creates a feedback that has seen nothing.
    ///
    /// @param map_len How many positions the executor reports:
    /// [`Executor::map_len`](crate::Executor::map_len).
    ///
    /// @return The feedback. With zero positions it takes no memory.
    #[must_use]
    pub fn new(map_len: usize) -> Self {
        Self {
            completed: Seen::new(map_len),
            crashed: Seen::new(map_len),
            timed_out: Seen::new(map_len),
            unstable: Positions::new(map_len),
        }
    }
}

impl Feedback for CoverageFeedback {
    /// @brief Judges a trace in the map of its ending, and merges it there.
    ///
    /// @param ending How the execution ended.
    ///
    /// @param trace What it reached.
    ///
    /// @return How new it is without the positions that are unstable.
    fn judge(
        &mut self,
        ending: Ending,
        trace: &Trace<Classified>,
    ) -> Result<Novelty, LengthMismatch> {
        let seen = match ending {
            Ending::Completed => &mut self.completed,
            Ending::Crashed => &mut self.crashed,
            Ending::TimedOut => &mut self.timed_out,
        };
        seen.merge(trace, &self.unstable)
    }

    /// @brief Adds positions to the ones that are not judged.
    ///
    /// @param positions The positions.
    ///
    /// @return Nothing.
    fn mark_unstable(&mut self, positions: &Positions) -> Result<(), LengthMismatch> {
        self.unstable.add_all(positions)
    }

    /// @brief Counts positions.
    ///
    /// @return The counts.
    fn counts(&self) -> PositionCounts {
        PositionCounts {
            seen: self.completed.positions(),
            unstable: self.unstable.count(),
        }
    }
}

impl<A: Feedback, B: Feedback> Feedback for (A, B) {
    /// @brief Lets both judge.
    ///
    /// @param ending How the execution ended.
    ///
    /// @param trace What it reached.
    ///
    /// @return The most novel of the two answers.
    fn judge(
        &mut self,
        ending: Ending,
        trace: &Trace<Classified>,
    ) -> Result<Novelty, LengthMismatch> {
        let first = self.0.judge(ending, trace)?;
        let second = self.1.judge(ending, trace)?;
        Ok(first.max(second))
    }

    /// @brief Tells both.
    ///
    /// @param positions The positions.
    ///
    /// @return Nothing.
    fn mark_unstable(&mut self, positions: &Positions) -> Result<(), LengthMismatch> {
        self.0.mark_unstable(positions)?;
        self.1.mark_unstable(positions)
    }

    /// @brief Counts the positions of the first one.
    ///
    /// @return Its counts.
    fn counts(&self) -> PositionCounts {
        self.0.counts()
    }
}

impl Resumable for CoverageFeedback {
    /// @brief Writes the four maps.
    ///
    /// @param to Where they go.
    fn save(&self, to: &mut Writer) {
        for seen in [&self.completed, &self.crashed, &self.timed_out] {
            to.map(seen.bits());
        }
        to.map(self.unstable.marks());
    }

    /// @brief Takes the four maps.
    ///
    /// @param from Where they are.
    ///
    /// @param expected The length of a map.
    ///
    /// @return Nothing.
    fn restore(&mut self, from: &mut Reader<'_>, expected: &Expected) -> Result<(), MementoError> {
        for seen in [&mut self.completed, &mut self.crashed, &mut self.timed_out] {
            *seen = Seen::from_bits(from.map(expected.map_len)?);
        }
        self.unstable = Positions::from_marks(from.map(expected.map_len)?);
        Ok(())
    }
}

impl<A: Resumable, B: Resumable> Resumable for (A, B) {
    /// @brief Writes both, the first one first.
    ///
    /// @param to Where they go.
    fn save(&self, to: &mut Writer) {
        self.0.save(to);
        self.1.save(to);
    }

    /// @brief Restores both.
    ///
    /// @param from Where they are.
    ///
    /// @param expected What they have to agree with.
    ///
    /// @return Nothing.
    fn restore(&mut self, from: &mut Reader<'_>, expected: &Expected) -> Result<(), MementoError> {
        self.0.restore(from, expected)?;
        self.1.restore(from, expected)
    }
}
