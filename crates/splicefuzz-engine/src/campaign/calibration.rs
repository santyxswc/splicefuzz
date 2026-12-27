/*
 * @file calibration.rs
 * @brief Runs a new entry several times, and finds what changes between runs.
 * @author Santiago Caicedo
 * @date 2026-12-26
 * @since 0.3.0
 * @copyright Apache-2.0
 */

//! @brief Runs a new entry several times, and finds what changes between runs.

use alloc::vec::Vec;
use core::mem;

use splicefuzz_core::coverage::LengthMismatch;
use splicefuzz_core::lineage::{EntryId, Lineage};

use super::{CampaignError, Looked, PortsError, Run, StopReason};
use crate::{
    Calibration, CalibrationOutcome, Clock, Corpus, Ending, Event, EventSink, Executor, Feedback,
    FindingSink, Mutator, Origin, Scheduler, StopSignal,
};

impl<X, C, F, B, S, M, V, K, T> Run<'_, X, C, F, B, S, M, V, K, T>
where
    X: Executor,
    C: Corpus,
    F: FindingSink,
    B: Feedback,
    S: Scheduler,
    M: Mutator,
    V: EventSink,
    K: Clock,
    T: StopSignal,
{
    /// @brief Runs an entry again until it was run as often as the
    /// configuration says, and marks the positions that changed.
    ///
    /// The last execution was the first run of the entry, and it completed. Its
    /// progress is reported here, and so is the one of every other run.
    ///
    /// A run that is a finding ends the calibration: what it reached ends where
    /// the target died, so it cannot be compared, and more runs could each wait
    /// for the deadline. So does a run that is slow, for the second reason. The entry stays, because it completed at least once.
    ///
    /// @param entry The entry, whose bytes are in the working buffer.
    ///
    /// @return Why the campaign ends, if its budget was spent or a stop was
    /// requested before the last run.
    ///
    /// @retval `Err(_)` The errors of an execution and of a finding.
    pub(super) fn calibrate(
        &mut self,
        entry: EntryId,
    ) -> Result<Option<StopReason>, PortsError<X, C, F>> {
        // The buffer of the run before becomes the one of the next.
        mem::swap(&mut self.first, &mut self.last);
        self.changed.clear();
        let mut runs: u32 = 1;
        let mut looked = Looked::Completed;
        loop {
            let complete =
                looked != Looked::Completed || runs >= self.config.calibration_runs.get();
            let stop = if complete { None } else { self.stop_reason() };
            if complete || stop.is_some() {
                self.finish_calibration(entry, runs, looked, complete)?;
                self.report_progress();
                return Ok(stop);
            }
            self.report_progress();

            let execution = self.execute()?;
            runs = runs.saturating_add(1);
            let origin = Origin::Derived {
                parent: entry,
                operations: 0,
            };
            looked = self.look(execution, origin, || Lineage::Derived {
                parent: entry,
                ops: Vec::new(),
            })?;
            if looked == Looked::Completed {
                self.changed
                    .add_differences(&self.first, &self.last)
                    .map_err(self.feedback_error())?;
                // What only this run reached is seen too, and then marked. So
                // every unstable position is one that was seen.
                self.judge(Ending::Completed)?;
            }
        }
    }

    /// @brief Marks what changed, and tells what the calibration found.
    ///
    /// @param entry The entry.
    ///
    /// @param runs How many times it was run.
    ///
    /// @param looked How the last run ended.
    ///
    /// @param complete Whether no run is missing.
    ///
    /// @return Nothing.
    ///
    /// @retval `Err(CampaignError::Feedback { .. })` The feedback is about
    /// another map.
    fn finish_calibration(
        &mut self,
        entry: EntryId,
        runs: u32,
        looked: Looked,
        complete: bool,
    ) -> Result<(), PortsError<X, C, F>> {
        let unstable = self.changed.count();
        if unstable > 0 {
            self.ports
                .feedback
                .mark_unstable(&self.changed)
                .map_err(self.feedback_error())?;
        }
        let reached = self
            .changed
            .count_with(&self.first)
            .map_err(self.feedback_error())?;
        let outcome = match looked {
            Looked::Finding(kind) => CalibrationOutcome::Finding(kind),
            Looked::Slow => CalibrationOutcome::Slow,
            Looked::Completed if !complete => CalibrationOutcome::Unfinished,
            Looked::Completed if unstable > 0 => CalibrationOutcome::Unstable,
            Looked::Completed => CalibrationOutcome::Stable,
        };
        self.ports.events.emit(&Event::Calibrated(Calibration {
            entry,
            execution: self.executions,
            runs,
            reached,
            unstable,
            outcome,
            positions: self.ports.feedback.counts().seen,
        }));
        Ok(())
    }

    /// @brief Prepares the error for a map of another length.
    ///
    /// @return A function that adds the number of the last execution.
    pub(super) fn feedback_error(
        &self,
    ) -> impl FnOnce(LengthMismatch) -> PortsError<X, C, F> + use<X, C, F, B, S, M, V, K, T> {
        let execution = self.executions;
        move |source| CampaignError::Feedback { execution, source }
    }
}
