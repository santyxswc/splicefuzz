/*
 * @file entering.rs
 * @brief What happens to an input between its first run and its first turn.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.5.0
 * @copyright Apache-2.0
 */

//! @brief What happens to an input between its first run and its first turn.
//!
//! It is calibrated and trimmed, the corpus gets it, and the scheduler is told
//! about it.

use core::mem;
use core::num::NonZeroU32;

use splicefuzz_core::coverage::Novelty;
use splicefuzz_core::lineage::EntryId;
use splicefuzz_core::mutation::apply;

use super::resuming::{Place, TrimProgress};
use super::{CampaignError, Cost, Life, Looked, PortsError, Run, StopReason};
use crate::blocks::{Blocks, SMALLEST_BLOCK};
use crate::{
    Calibration, CalibrationOutcome, Candidate, Clock, Corpus, Event, EventSink, Executor,
    Feedback, FindingKind, FindingSink, Scheduler, Stage, Standing, StopSignal, Trimming,
};

/// @brief What trimming did, if it ran anything, and why the campaign ends, if it
/// does.
type TrimmedOr<E> = Result<(Option<Trimming>, Option<StopReason>), E>;

/// @brief An input that completed and can be mutated from now on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Newcomer {
    /// @brief The entry that it is, if it is a seed. The corpus does not have the
    /// others yet.
    pub(super) seed: Option<EntryId>,
    /// @brief How many entries there are between it and a seed.
    pub(super) depth: u32,
    /// @brief The number of its first execution.
    pub(super) execution: u64,
    /// @brief How new what it reached is.
    pub(super) novelty: Novelty,
    /// @brief Positions that were reached up to then.
    pub(super) positions: usize,
}

/// @brief What an execution without a block showed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Attempt {
    /// @brief It reaches the same. The block can go.
    Same,
    /// @brief It does something else. The block stays.
    Different,
    /// @brief It reached its deadline. The block stays, and nothing more is tried:
    /// each attempt could wait as long.
    Late,
}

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
    /// @brief Describes the input of the last execution, which completed.
    ///
    /// @param seed The entry that it is, if it is one.
    ///
    /// @param depth How many entries there are between it and a seed.
    ///
    /// @param novelty How new what it reached is.
    ///
    /// @return The description.
    pub(super) fn newcomer(&self, seed: Option<EntryId>, depth: u32, novelty: Novelty) -> Newcomer {
        Newcomer {
            seed,
            depth,
            execution: self.executions,
            novelty,
            positions: self.ports.feedback.counts().seen,
        }
    }

    /// @brief Makes the input in the working buffer an entry that has turns. It
    /// also reports the progress of its first execution.
    ///
    /// With trimming the corpus gets the input at the end, because it never writes
    /// an entry twice. If something fails before that, it still gets what there is,
    /// so that an input that reached something new is not lost.
    ///
    /// @param newcomer What is known about the input.
    ///
    /// @return Why the campaign ends, if it ends in the middle.
    ///
    /// @retval `Err(_)` The errors of an execution, of a finding and of the corpus.
    pub(super) fn enter(
        &mut self,
        newcomer: Newcomer,
    ) -> Result<Option<StopReason>, PortsError<X, C, F>> {
        self.enter_from(newcomer, None)
    }

    /// @brief Does the same with an input that may have entered in part before the campaign
    /// was cut.
    ///
    /// @param newcomer What is known about the input.
    ///
    /// @param from How far it was: [`Place::Calibrating`] or [`Place::Trimming`]. With
    /// `None` it starts.
    ///
    /// @return Why the campaign ends, if it ends in the middle.
    ///
    /// @retval `Err(_)` The errors of [`Run::enter`].
    pub(super) fn enter_from(
        &mut self,
        newcomer: Newcomer,
        from: Option<Place>,
    ) -> Result<Option<StopReason>, PortsError<X, C, F>> {
        if let Some(limit) = self.config.trim.filter(|_| self.map_len != 0) {
            return self.enter_trimmed(newcomer, limit, from);
        }
        let earlier = earlier_runs(from);
        let entry = match newcomer.seed {
            Some(seed) => seed,
            // It was added before its calibration, and comes from itself since then.
            None if earlier.is_some() => self.parent,
            None => self.add(&newcomer)?,
        };
        let mut stop = None;
        if self.map_len != 0 {
            let (calibration, reason) = self.calibrate(entry, newcomer, earlier)?;
            self.ports.events.emit(&Event::Calibrated(calibration));
            stop = reason;
        }
        self.report_progress();
        self.give_turns(entry, newcomer.depth)?;
        Ok(stop)
    }

    /// @brief Does the same with trimming.
    ///
    /// @param newcomer What is known about the input.
    ///
    /// @param limit Most executions of the trimming.
    ///
    /// @param from How far it was, as in [`Run::enter_from`].
    ///
    /// @return Why the campaign ends, if it ends in the middle.
    ///
    /// @retval `Err(_)` The errors of [`Run::enter`].
    fn enter_trimmed(
        &mut self,
        newcomer: Newcomer,
        limit: NonZeroU32,
        from: Option<Place>,
    ) -> Result<Option<StopReason>, PortsError<X, C, F>> {
        // The number that it will have. Nothing else is added before.
        let next = EntryId::new(self.ports.corpus.entry_count());
        let mut progress = None;
        let calibrated = if let Some(Place::Trimming {
            calibration,
            progress: reached,
            ..
        }) = from
        {
            progress = Some(reached);
            Ok((calibration, None))
        } else {
            self.kept.clone_from(&self.input);
            let entry = newcomer.seed.unwrap_or(next);
            self.calibrate(entry, newcomer, earlier_runs(from))
        };
        let mut trimmed = Ok((None, None));
        if let Ok((calibration, stop)) = &calibrated {
            if progress.is_none() {
                if newcomer.seed.is_some() {
                    self.ports.events.emit(&Event::Calibrated(*calibration));
                }
                self.report_progress();
            }
            trimmed = match calibration.outcome {
                CalibrationOutcome::Stable | CalibrationOutcome::Unstable => {
                    self.trim(limit, newcomer, *calibration, progress)
                }
                // It crashes, is late or uses too much now and then, or there is no time left.
                CalibrationOutcome::Finding(_)
                | CalibrationOutcome::Slow
                | CalibrationOutcome::Limited
                | CalibrationOutcome::Unfinished => Ok((None, *stop)),
            };
        }

        self.input.clone_from(&self.kept);
        let entry = match newcomer.seed {
            Some(seed) if self.ops.is_empty() => Ok(seed),
            _ => self.add(&newcomer),
        };
        // The first error is the one that counts.
        let (calibration, _) = calibrated?;
        let (trimming, stop) = trimmed?;
        let entry = entry?;
        if newcomer.seed.is_none() {
            self.ports.events.emit(&Event::Calibrated(calibration));
        }
        if let Some(trimming) = trimming {
            let trimming = Trimming { entry, ..trimming };
            self.ports.events.emit(&Event::EntryTrimmed(trimming));
        }
        self.give_turns(entry, newcomer.depth)?;
        Ok(stop)
    }

    /// @brief Adds the working buffer to the corpus.
    ///
    /// @param newcomer What is known about it.
    ///
    /// @return The new entry.
    ///
    /// @retval `Err(CampaignError::Entry { .. })` It cannot be added.
    ///
    /// @post The working buffer comes from the new entry, by no operations.
    fn add(&mut self, newcomer: &Newcomer) -> Result<EntryId, PortsError<X, C, F>> {
        let Newcomer {
            execution,
            novelty,
            positions,
            ..
        } = *newcomer;
        let entry = self
            .ports
            .corpus
            .add(&self.input, &self.lineage())
            .map_err(|source| CampaignError::Entry { execution, source })?;
        self.note_entry();
        self.ports.events.emit(&Event::EntryAdded {
            entry,
            parent: self.parent,
            operations: self.ops.len(),
            execution,
            novelty,
            positions,
        });
        self.parent = entry;
        self.ops.clear();
        Ok(entry)
    }

    /// @brief Tells the scheduler about an entry. Its trace is the one of its first
    /// run, which trimming did not change.
    ///
    /// @param entry The entry, whose bytes are in the working buffer.
    ///
    /// @param depth How many entries there are between it and a seed.
    ///
    /// @return Nothing.
    ///
    /// @retval `Err(CampaignError::Feedback { .. })` The scheduler is about another
    /// map.
    fn give_turns(&mut self, entry: EntryId, depth: u32) -> Result<(), PortsError<X, C, F>> {
        let work = self
            .first
            .work(&self.unstable, self.config.buckets)
            .map_err(self.feedback_error())?;
        let candidate = Candidate {
            len: self.input.len(),
            effort: match self.config.cost {
                // Nothing measured an entry of a blind campaign.
                Cost::Time if self.map_len != 0 => {
                    u64::try_from(self.quickest.as_nanos()).unwrap_or(u64::MAX)
                }
                Cost::Time | Cost::Work => work.passes,
            },
            reached: work.reached,
            depth,
        };
        self.ports
            .scheduler
            .add(&candidate, &self.first, &self.unstable)
            .map_err(self.feedback_error())?;
        self.parents.push(entry);
        self.lives.push(Life { depth, turns: 0 });
        Ok(())
    }

    /// @brief Removes blocks from the entry that was calibrated last, as long as it
    /// reaches the same.
    ///
    /// The traces are compared position by position with the first run, without the
    /// positions that are unstable. No hash takes part. What the other inputs reach
    /// is not judged, so something new in them stays new for later.
    ///
    /// @param limit Most executions.
    ///
    /// @param newcomer What is known about the entry.
    ///
    /// @param calibration What its calibration found.
    ///
    /// @param from How far it was before the campaign was cut, if it had begun.
    ///
    /// @return What it did, for the entry 0, or `None` if nothing was run, and why
    /// the campaign ends, if it does.
    ///
    /// @retval `Err(_)` The errors of an execution and of a finding.
    ///
    /// @post `kept` has the shortest form that was found, also after an error, and
    /// `ops` has the removals that lead to it.
    fn trim(
        &mut self,
        limit: NonZeroU32,
        newcomer: Newcomer,
        calibration: Calibration,
        from: Option<TrimProgress>,
    ) -> TrimmedOr<PortsError<X, C, F>> {
        let TrimProgress {
            mut blocks,
            mut executions,
            before,
        } = from.unwrap_or_else(|| TrimProgress {
            blocks: Blocks::new(self.kept.len(), SMALLEST_BLOCK),
            executions: 0,
            before: self.kept.len(),
        });
        let mut stop = None;
        while executions < limit.get() {
            let progress = TrimProgress {
                blocks,
                executions,
                before,
            };
            let Some(op) = blocks.next() else {
                break;
            };
            stop = self.pause(&Place::Trimming {
                newcomer,
                calibration,
                progress,
            })?;
            if stop.is_some() {
                break;
            }
            self.input.clone_from(&self.kept);
            // The block is inside the entry, so this is never refused.
            if apply(&mut self.input, &op, u32::MAX).is_err() {
                break;
            }
            self.ops.push(op);
            let attempt = self.attempt();
            if !matches!(attempt, Ok(Attempt::Same)) {
                self.ops.pop();
            }
            let attempt = attempt?;
            executions = executions.saturating_add(1);
            self.trimmed.executions = self.trimmed.executions.saturating_add(1);
            if attempt == Attempt::Same {
                if self.kept.len() == before {
                    self.trimmed.entries = self.trimmed.entries.saturating_add(1);
                }
                let removed = self.kept.len().saturating_sub(self.input.len());
                let removed = u64::try_from(removed).unwrap_or(u64::MAX);
                self.trimmed.bytes = self.trimmed.bytes.saturating_add(removed);
                mem::swap(&mut self.kept, &mut self.input);
                blocks.removed();
                self.quickest = self.quickest.min(self.took);
            }
            self.report_progress();
            if attempt == Attempt::Late {
                break;
            }
        }
        let trimming = (executions > 0).then(|| Trimming {
            entry: EntryId::new(0),
            execution: self.executions,
            executions,
            before,
            after: self.kept.len(),
        });
        Ok((trimming, stop))
    }

    /// @brief Runs the working buffer, from which a block was removed.
    ///
    /// @return What it showed.
    ///
    /// @retval `Err(_)` The errors of an execution and of a finding.
    fn attempt(&mut self) -> Result<Attempt, PortsError<X, C, F>> {
        let execution = self.execute()?;
        Ok(match self.look(execution, self.derived())? {
            Looked::Finding(FindingKind::TimedOut) | Looked::Slow => Attempt::Late,
            // A process died with it, even if another one did not.
            Looked::Finding(_) | Looked::Limited => Attempt::Different,
            Looked::Completed if execution.standing != Standing::Firm => Attempt::Different,
            Looked::Completed => {
                let same = self
                    .first
                    .is_same(&self.last, &self.unstable)
                    .map_err(self.feedback_error())?;
                if same {
                    Attempt::Same
                } else {
                    Attempt::Different
                }
            }
        })
    }
}

/// @brief Says how often an input was run before the campaign was cut.
///
/// @param from How far it was.
///
/// @return The number, or `None` if its calibration did not begin.
const fn earlier_runs(from: Option<Place>) -> Option<u32> {
    match from {
        Some(Place::Calibrating { runs, .. }) => Some(runs),
        _ => None,
    }
}
