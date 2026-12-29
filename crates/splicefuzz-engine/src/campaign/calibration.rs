/*
 * @file calibration.rs
 * @brief Runs a new entry several times, and finds what changes between runs.
 * @author Santiago Caicedo
 * @date 2026-12-26
 * @since 0.3.0
 * @copyright Apache-2.0
 */

//! @brief Runs a new entry several times, and finds what changes between runs.

use core::mem;

use splicefuzz_core::coverage::LengthMismatch;
use splicefuzz_core::lineage::EntryId;

use super::entering::Newcomer;
use super::resuming::Place;
use super::{CampaignError, Looked, PortsError, Run, StopReason};
use crate::{
    Calibration, CalibrationOutcome, Clock, Corpus, Ending, EventSink, Executor, Feedback,
    FindingSink, Scheduler, Stage, StopSignal,
};

impl<X, C, F, B, S, G, V, K, T> Run<'_, X, C, F, B, S, G, V, K, T>
where
    X: Executor,
    C: Corpus,
    F: FindingSink,
    B: Feedback,
    S: Scheduler,
    G: Stage,
    V: EventSink,
    K: Clock,
    T: StopSignal,
{
    /// @brief Runs an entry again until it was run as often as the
    /// configuration says, and marks the positions that changed.
    ///
    /// The last execution was the first run of the entry, and it completed. The
    /// progress of every run but the last one is reported here.
    ///
    /// A run that is a finding ends the calibration: what it reached ends where
    /// the target died, so it cannot be compared, and more runs could each wait
    /// for the deadline. So does a run that is slow, for the second reason, and one
    /// that goes over a limit, for the first. The entry stays, because it completed at
    /// least once.
    ///
    /// @param entry The entry, whose bytes are in the working buffer. It can be one
    /// that the corpus does not have yet.
    ///
    /// @param newcomer What is known about it.
    ///
    /// @param earlier How many times it was run before the campaign was cut, if that was in
    /// its calibration. Then this goes on with it.
    ///
    /// @return What it found, which was not announced yet, and why the campaign
    /// ends, if its budget was spent or a stop was requested before the last run.
    ///
    /// @retval `Err(_)` The errors of an execution and of a finding.
    pub(super) fn calibrate(
        &mut self,
        entry: EntryId,
        newcomer: Newcomer,
        earlier: Option<u32>,
    ) -> Result<(Calibration, Option<StopReason>), PortsError<X, C, F>> {
        if earlier.is_none() {
            // The buffer of the run before becomes the one of the next.
            mem::swap(&mut self.first, &mut self.last);
            self.changed.clear();
            self.quickest = self.took;
        }
        let mut runs = earlier.unwrap_or(1);
        let mut looked = Looked::Completed;
        loop {
            let complete =
                looked != Looked::Completed || runs >= self.config.calibration_runs.get();
            let stop = if complete {
                None
            } else {
                self.pause(&Place::Calibrating { newcomer, runs })?
            };
            if complete || stop.is_some() {
                let found = self.finish_calibration(entry, runs, looked, complete)?;
                return Ok((found, stop));
            }
            self.report_progress();

            let execution = self.execute()?;
            runs = runs.saturating_add(1);
            looked = self.look(execution, self.derived())?;
            if looked == Looked::Completed {
                self.quickest = self.quickest.min(self.took);
                self.changed
                    .add_differences(&self.first, &self.last)
                    .map_err(self.feedback_error())?;
                // What only this run reached is seen too, and then marked. So
                // every unstable position is one that was seen.
                self.judge(Ending::Completed)?;
            }
        }
    }

    /// @brief Marks what changed, and says what the calibration found.
    ///
    /// @param entry The entry.
    ///
    /// @param runs How many times it was run.
    ///
    /// @param looked How the last run ended.
    ///
    /// @param complete Whether no run is missing.
    ///
    /// @return The event.
    ///
    /// @retval `Err(CampaignError::Feedback { .. })` The feedback is about
    /// another map.
    fn finish_calibration(
        &mut self,
        entry: EntryId,
        runs: u32,
        looked: Looked,
        complete: bool,
    ) -> Result<Calibration, PortsError<X, C, F>> {
        let unstable = self.changed.count();
        if unstable > 0 {
            self.ports
                .feedback
                .mark_unstable(&self.changed)
                .and_then(|()| self.ports.scheduler.mark_unstable(&self.changed))
                .and_then(|()| self.unstable.add_all(&self.changed))
                .map_err(self.feedback_error())?;
        }
        let reached = self
            .changed
            .count_with(&self.first)
            .map_err(self.feedback_error())?;
        let outcome = match looked {
            Looked::Finding(kind) => CalibrationOutcome::Finding(kind),
            Looked::Slow => CalibrationOutcome::Slow,
            Looked::Limited => CalibrationOutcome::Limited,
            Looked::Completed if !complete => CalibrationOutcome::Unfinished,
            Looked::Completed if unstable > 0 => CalibrationOutcome::Unstable,
            Looked::Completed => CalibrationOutcome::Stable,
        };
        Ok(Calibration {
            entry,
            execution: self.executions,
            runs,
            reached,
            unstable,
            outcome,
            positions: self.ports.feedback.counts().seen,
        })
    }

    /// @brief Prepares the error for a map of another length.
    ///
    /// @return A function that adds the number of the last execution.
    pub(super) fn feedback_error(
        &self,
    ) -> impl FnOnce(LengthMismatch) -> PortsError<X, C, F> + use<X, C, F, B, S, G, V, K, T> {
        let execution = self.executions;
        move |source| CampaignError::Feedback { execution, source }
    }
}
