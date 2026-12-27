/*
 * @file campaign.rs
 * @brief The use case that fuzzes a target.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

//! @brief The use case that fuzzes a target.

mod calibration;
mod config;
mod error;

use alloc::vec::Vec;
use core::mem;
use core::num::NonZeroUsize;
use core::time::Duration;

use splicefuzz_core::coverage::{Classified, LengthMismatch, Novelty, Positions, Raw, Trace};
use splicefuzz_core::lineage::{EntryId, Lineage};
use splicefuzz_core::mutation::MutationOp;
use splicefuzz_core::rng::Streams;

use crate::policy::FindingPolicy;
use crate::{
    Clock, Corpus, Ending, Event, EventSink, Evidence, Execution, Executor, Feedback, Finding,
    FindingKind, FindingSink, Mutator, Origin, PositionCounts, Scheduler, Standing, StopSignal,
};

pub use config::{
    Budget, CampaignConfig, Coverage, Deadline, DeadlineRule, ProgressInterval, Reproducibility,
    StopReason, Summary,
};
pub use error::CampaignError;

/// @brief Everything that a campaign works through.
///
/// The campaign borrows it, so what the ports gathered can be looked at
/// afterwards.
#[derive(Debug)]
pub struct Ports<X, C, F, B, S, M, V, K, T> {
    /// @brief Runs the target: an [`Executor`].
    pub executor: X,
    /// @brief Has the seeds and what is added to them: a [`Corpus`].
    pub corpus: C,
    /// @brief Saves the findings: a [`FindingSink`].
    pub findings: F,
    /// @brief Says what is new: a [`Feedback`] for as many positions as the
    /// executor reports. A blind campaign never asks it.
    pub feedback: B,
    /// @brief Chooses what is mutated: a [`Scheduler`].
    pub scheduler: S,
    /// @brief Changes it: a [`Mutator`].
    pub mutator: M,
    /// @brief Is told what happens: an [`EventSink`].
    pub events: V,
    /// @brief Tells the time: a [`Clock`].
    pub clock: K,
    /// @brief Says when to stop: a [`StopSignal`].
    pub stop: T,
}

/// @brief The error of a campaign with these ports: an [`Executor`], a
/// [`Corpus`] and a [`FindingSink`].
pub type PortsError<X, C, F> =
    CampaignError<<X as Executor>::Error, <C as Corpus>::Error, <F as FindingSink>::Error>;

/// @brief Fuzzes a target.
///
/// First every seed is run, in the order of the entries. One that crashes or
/// times out is a finding, derived from its entry by no operations, and is not
/// mutated. Then, until the budget is spent or a stop is requested, the
/// scheduler chooses an entry, the mutator changes a copy of it, and the target
/// is run on the result. A crash or a timeout is a finding.
///
/// **With coverage**, which is when [`Executor::map_len`] is not zero, an input
/// that completes and reaches something new becomes an entry, and can be chosen
/// from then on. How new it is, the [`Feedback`] says. A finding is saved only
/// if it reached something new too, among the findings that end in the same way.
///
/// Each entry is calibrated when it enters, the seeds too: it is run until it
/// was run [`CampaignConfig::calibration_runs`] times, and the positions that
/// are not the same in all the runs are not judged any more. These runs are
/// executions like the others: they count for the budget and the progress, and a
/// stop is honored between them. One that crashes or times out is a finding of
/// that entry and ends its calibration. The entry stays.
///
/// **Without coverage** the campaign is blind. An input that completes is
/// forgotten, and nothing is run twice on purpose.
///
/// Of the findings that are left, at most
/// [`CampaignConfig::max_findings_per_kind`] are saved for each [`FindingKind`], and never twice with the same input. The rest are counted.
/// This counts too much, as different inputs can reach one bug, and too little,
/// as two bugs that end with the same signal share a limit.
///
/// **What the executor doubts** is not lost. A crash that it could not reproduce
/// is a finding of its own kind, [`FindingKind::NotReproduced`], and the input is
/// treated as the new process says. An input that is only slow is counted, and it
/// is no finding and no entry. See [`Standing`].
///
/// **What repeats.** The random decisions come from [`Streams`]: the scheduler
/// has the stream `selection` and the mutator has `mutation`. The clock is read
/// for the times in the events, and it decides something only if the budget or
/// the progress is a duration, or the deadline comes from the seeds. So with [`CampaignConfig::is_deterministic`], a
/// target that depends only on its input, and no request to stop, two campaigns
/// with the same configuration and corpus save the same entries and findings in
/// the same order, and emit the same events apart from the times. A timeout is the
/// exception, and [`Reproducibility`] tells whether there was one.
///
/// @param ports What the campaign works through.
///
/// @param config What it has to do.
///
/// @return What it did. It is also the last event.
///
/// @retval `Err(CampaignError::NoSeeds)` The corpus is empty. Nothing was run and
/// no event was emitted.
///
/// @retval `Err(CampaignError::NoUsableSeed)` Every seed was run and is a
/// finding.
///
/// @retval `Err(CampaignError::Executor)` An execution did not take place.
///
/// @retval `Err(CampaignError::Corpus)` An entry could not be read.
///
/// @retval `Err(CampaignError::Entry)` An input could not be added to the
/// corpus.
///
/// @retval `Err(CampaignError::Findings)` A finding could not be saved.
///
/// @retval `Err(CampaignError::Trace)` The executor gave a trace of another
/// length than it had announced.
///
/// @retval `Err(CampaignError::Feedback)` The feedback was made for a map of
/// another length.
///
/// @retval `Err(CampaignError::Scheduler)` The scheduler answered with a parent
/// that does not exist.
///
/// @note The buffers for the input, the operations and the traces are used again
/// for each execution. Once they have grown, the campaign itself allocates only
/// to save an entry or a finding, for the first finding of each kind, and for a
/// progress event.
pub fn campaign<X, C, F, B, S, M, V, K, T>(
    ports: &mut Ports<X, C, F, B, S, M, V, K, T>,
    config: &CampaignConfig,
) -> Result<Summary, PortsError<X, C, F>>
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
    let entries = ports.corpus.entry_count();
    if entries == 0 {
        return Err(CampaignError::NoSeeds);
    }
    let map_len = ports.executor.map_len();
    ports.events.emit(&Event::Started {
        config: *config,
        entries,
        map_len,
    });
    let mut run = Run {
        ports,
        config,
        policy: FindingPolicy::new(config.max_findings_per_kind),
        executions: 0,
        slow: 0,
        slowest: None,
        reproducibility: Reproducibility::Kept,
        last_progress: Duration::ZERO,
        input: Vec::new(),
        map_len,
        raw: Trace::new(),
        last: no_trace(),
        first: no_trace(),
        changed: Positions::new(map_len),
    };
    let stop = run.fuzz(entries)?;
    let summary = Summary {
        executions: run.executions,
        findings: run.policy.counts(),
        slow: run.slow,
        stop,
        reproducibility: run.reproducibility,
        coverage: run.coverage(),
        elapsed: ports.clock.elapsed(),
    };
    ports.events.emit(&Event::Finished(summary.clone()));
    Ok(summary)
}

/// @brief The state of a campaign.
struct Run<'a, X, C, F, B, S, M, V, K, T> {
    /// @brief What it works through.
    ports: &'a mut Ports<X, C, F, B, S, M, V, K, T>,
    /// @brief What it has to do.
    config: &'a CampaignConfig,
    /// @brief Decides which findings are saved.
    policy: FindingPolicy,
    /// @brief Executions that took place.
    executions: u64,
    /// @brief Those that did not end at the deadline, and did later.
    slow: u64,
    /// @brief The longest run that completed. It is only looked at after the seeds.
    slowest: Option<Duration>,
    /// @brief Whether there was a timeout.
    reproducibility: Reproducibility,
    /// @brief When the last progress event was emitted. It stays at zero if the
    /// progress is counted in executions.
    last_progress: Duration,
    /// @brief The input that is run. The executor gets a reference that it
    /// cannot write through, and what is saved is this copy.
    input: Vec<u8>,
    /// @brief Positions that the executor announced. Zero in a blind campaign.
    map_len: usize,
    /// @brief The buffer that the executor fills. It is empty between two
    /// executions.
    raw: Trace<Raw>,
    /// @brief What the last execution reached.
    last: Trace<Classified>,
    /// @brief What the first run of the entry that is calibrated reached.
    first: Trace<Classified>,
    /// @brief The positions that changed since then.
    changed: Positions,
}

/// @brief What is left to do after an execution was looked at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Looked {
    /// @brief It completed, and what it reached can be judged.
    Completed,
    /// @brief It completed, but not at the deadline. Its input is forgotten.
    Slow,
    /// @brief It is a finding, which was dealt with.
    Finding(FindingKind),
}

/// @brief Gives a trace without positions.
///
/// @return The trace, which takes no memory.
fn no_trace() -> Trace<Classified> {
    Trace::new().classify(&splicefuzz_core::coverage::Buckets::Classic)
}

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
    /// @brief Runs the seeds and then their mutations.
    ///
    /// @param entries How many entries the corpus has.
    ///
    /// @return Why it ended.
    ///
    /// @retval `Err(_)` The errors of [`campaign`], except for
    /// [`CampaignError::NoSeeds`].
    fn fuzz(&mut self, entries: u32) -> Result<StopReason, PortsError<X, C, F>> {
        let mut parents = Vec::new();
        for entry in (0..entries).map(EntryId::new) {
            if let Some(reason) = self.stop_reason() {
                return Ok(reason);
            }
            self.load(entry)?;
            let execution = self.execute()?;
            self.ports.events.emit(&Event::SeedRun {
                entry,
                verdict: execution.verdict,
                slow: execution.standing == Standing::Slow,
            });
            // Not `Lineage::Seed`, which only an entry has: a finding is another
            // input, equal to the entry.
            let lineage = || Lineage::Derived {
                parent: entry,
                ops: Vec::new(),
            };
            if self.look(execution, Origin::Seed { entry }, lineage)? != Looked::Completed {
                self.report_progress();
                continue;
            }
            parents.push(entry);
            // A seed is an entry whether or not it reaches something new, so
            // the answer does not matter.
            self.judge(Ending::Completed)?;
            if let Some(reason) = self.settle(entry)? {
                return Ok(reason);
            }
        }
        let Some(mut count) = NonZeroUsize::new(parents.len()) else {
            return Err(CampaignError::NoUsableSeed { seeds: entries });
        };
        self.choose_deadline();

        let Streams {
            mut selection,
            mut mutation,
            ..
        } = Streams::from_seed(self.config.seed);
        let mut ops = Vec::new();
        loop {
            if let Some(reason) = self.stop_reason() {
                return Ok(reason);
            }
            let chosen = self.ports.scheduler.choose(count, &mut selection);
            let Some(&parent) = parents.get(chosen) else {
                return Err(CampaignError::Scheduler {
                    chosen,
                    parents: count.get(),
                });
            };
            self.load(parent)?;
            ops.clear();
            self.ports
                .mutator
                .mutate(&mut self.input, &mut mutation, &mut ops);
            let execution = self.execute()?;
            let origin = Origin::Derived {
                parent,
                operations: ops.len(),
            };
            let lineage = || Lineage::Derived {
                parent,
                ops: ops.clone(),
            };
            if self.look(execution, origin, lineage)? != Looked::Completed {
                self.report_progress();
                continue;
            }
            let novelty = self.judge(Ending::Completed)?;
            if !novelty.is_new() {
                // The input is forgotten, as every one that completes in a blind
                // campaign.
                self.report_progress();
                continue;
            }
            let entry = self.add(parent, &ops, novelty)?;
            parents.push(entry);
            count = count.saturating_add(1);
            if let Some(reason) = self.settle(entry)? {
                return Ok(reason);
            }
        }
    }

    /// @brief Gives the executor the deadline that follows from the seeds, if it
    /// is to come from them.
    fn choose_deadline(&mut self) {
        let (Deadline::Calibrated(rule), Some(slowest)) = (self.config.deadline, self.slowest)
        else {
            return;
        };
        let timeout = rule.deadline(slowest);
        self.ports.executor.set_timeout(timeout);
        self.ports
            .events
            .emit(&Event::DeadlineChosen { slowest, timeout });
    }

    /// @brief Adds the working buffer to the corpus.
    ///
    /// @param parent The entry that it was made from.
    ///
    /// @param ops What was done to it.
    ///
    /// @param novelty How new what it reached is.
    ///
    /// @return The new entry.
    ///
    /// @retval `Err(CampaignError::Entry { .. })` It cannot be added.
    fn add(
        &mut self,
        parent: EntryId,
        ops: &[MutationOp],
        novelty: Novelty,
    ) -> Result<EntryId, PortsError<X, C, F>> {
        let execution = self.executions;
        let lineage = Lineage::Derived {
            parent,
            ops: ops.to_vec(),
        };
        let entry = self
            .ports
            .corpus
            .add(&self.input, &lineage)
            .map_err(|source| CampaignError::Entry { execution, source })?;
        self.ports.events.emit(&Event::EntryAdded {
            entry,
            parent,
            operations: ops.len(),
            execution,
            novelty,
            positions: self.ports.feedback.counts().seen,
        });
        Ok(entry)
    }

    /// @brief Does what is left to do after the first run of an entry that
    /// completed: the calibration, if there is coverage, and the progress.
    ///
    /// @param entry The entry.
    ///
    /// @return Why the campaign ends, if it ends in the middle.
    ///
    /// @retval `Err(_)` The errors of the calibration.
    fn settle(&mut self, entry: EntryId) -> Result<Option<StopReason>, PortsError<X, C, F>> {
        if self.map_len == 0 {
            self.report_progress();
            return Ok(None);
        }
        self.calibrate(entry)
    }

    /// @brief Tells whether the campaign ends before the next execution.
    ///
    /// @return The reason, or `None` to go on.
    fn stop_reason(&self) -> Option<StopReason> {
        let spent = match self.config.budget {
            Budget::Executions(limit) => self.executions >= limit,
            Budget::Duration(limit) => self.ports.clock.elapsed() >= limit,
        };
        if spent {
            Some(StopReason::BudgetSpent)
        } else if self.ports.stop.is_requested() {
            Some(StopReason::StopRequested)
        } else {
            None
        }
    }

    /// @brief Copies an entry to the working buffer.
    ///
    /// @param entry The entry.
    ///
    /// @return Nothing.
    ///
    /// @retval `Err(CampaignError::Corpus)` It cannot be read.
    fn load(&mut self, entry: EntryId) -> Result<(), PortsError<X, C, F>> {
        self.input.clear();
        self.ports
            .corpus
            .read(entry, &mut self.input)
            .map_err(|source| CampaignError::Corpus { entry, source })
    }

    /// @brief Runs the target on the working buffer and counts the execution.
    ///
    /// @return What the executor says.
    ///
    /// @retval `Err(CampaignError::Executor)` It did not take place, and is not
    /// counted.
    ///
    /// @retval `Err(CampaignError::Trace)` Its trace has another length than the
    /// map.
    ///
    /// @post What it reached is in `last`.
    fn execute(&mut self) -> Result<Execution, PortsError<X, C, F>> {
        let execution = self.executions.saturating_add(1);
        // The executor of a wrong length must not find what the last one left.
        self.raw = mem::replace(&mut self.last, no_trace()).recycle();
        let ended = self
            .ports
            .executor
            .run(&self.input, &mut self.raw)
            .map_err(|source| CampaignError::Executor { execution, source })?;
        self.executions = execution;
        let found = self.raw.len();
        if found != self.map_len {
            let expected = self.map_len;
            return Err(CampaignError::Trace {
                execution,
                source: LengthMismatch { expected, found },
            });
        }
        self.last = mem::take(&mut self.raw).classify(&self.config.buckets);
        // How long it took decides nothing but the deadline, and only if the
        // configuration says so.
        if ended.standing != Standing::Slow && !ended.verdict.is_finding() {
            self.slowest = self.slowest.max(Some(ended.elapsed));
        }
        Ok(ended)
    }

    /// @brief Looks at how the last execution ended, and deals with what is a
    /// finding.
    ///
    /// @param execution What the executor said.
    ///
    /// @param origin Where the input comes from.
    ///
    /// @param lineage Gives the same with all its operations. It is called only
    /// if something is saved, because it allocates.
    ///
    /// @return What is left to do.
    ///
    /// @retval `Err(_)` The errors of [`Run::finding`].
    fn look(
        &mut self,
        execution: Execution,
        origin: Origin,
        lineage: impl Fn() -> Lineage,
    ) -> Result<Looked, PortsError<X, C, F>> {
        let Execution {
            verdict, standing, ..
        } = execution;
        let kind = FindingKind::of(verdict);
        let slow = standing == Standing::Slow;
        if slow {
            self.slow = self.slow.saturating_add(1);
        }
        if (slow || kind == Some(FindingKind::TimedOut))
            && self.reproducibility == Reproducibility::Kept
        {
            let execution = self.executions;
            self.reproducibility = Reproducibility::Lost { execution };
            self.ports
                .events
                .emit(&Event::ReproducibilityLost { execution });
        }
        if let Standing::NotReproduced { signal } = standing {
            self.finding(FindingKind::NotReproduced { signal }, origin, &lineage)?;
        }
        match kind {
            Some(kind) => {
                self.finding(kind, origin, &lineage)?;
                Ok(Looked::Finding(kind))
            }
            None if slow => Ok(Looked::Slow),
            None => Ok(Looked::Completed),
        }
    }

    /// @brief Asks how new the last execution is.
    ///
    /// @param ending How it ended.
    ///
    /// @return The answer. In a blind campaign nothing is ever new.
    ///
    /// @retval `Err(CampaignError::Feedback)` The feedback is about another map.
    fn judge(&mut self, ending: Ending) -> Result<Novelty, PortsError<X, C, F>> {
        if self.map_len == 0 {
            return Ok(Novelty::Nothing);
        }
        self.ports
            .feedback
            .judge(ending, &self.last)
            .map_err(self.feedback_error())
    }

    /// @brief Counts what was reached so far.
    ///
    /// @return The counts, or `None` in a blind campaign.
    fn coverage(&self) -> Option<Coverage> {
        if self.map_len == 0 {
            return None;
        }
        let PositionCounts { seen, unstable } = self.ports.feedback.counts();
        Some(Coverage {
            entries: self.ports.corpus.entry_count(),
            map_len: self.map_len,
            positions: seen,
            unstable,
        })
    }

    /// @brief Deals with an execution that is a finding: the last one.
    ///
    /// @param kind The kind of the finding.
    ///
    /// @param origin Where the input comes from.
    ///
    /// @param lineage Gives the same with all its operations.
    ///
    /// @return Nothing.
    ///
    /// @retval `Err(CampaignError::Findings)` It cannot be saved.
    ///
    /// @retval `Err(CampaignError::Feedback)` The feedback is about another map.
    fn finding(
        &mut self,
        kind: FindingKind,
        origin: Origin,
        lineage: &impl Fn() -> Lineage,
    ) -> Result<(), PortsError<X, C, F>> {
        let execution = self.executions;
        let ending = Ending::of(kind).filter(|_| self.map_len != 0);
        if let Some(ending) = ending
            && !self.judge(ending)?.is_new()
        {
            self.policy.drop_known(kind);
            return Ok(());
        }
        if !self.policy.admit(kind, &self.input) {
            return Ok(());
        }
        let Evidence {
            diagnostics,
            earlier,
        } = match kind {
            FindingKind::NotReproduced { .. } => self.ports.executor.evidence(),
            FindingKind::Crashed { .. } | FindingKind::TimedOut => Evidence {
                diagnostics: self.ports.executor.diagnostics(),
                earlier: &[],
            },
        };
        self.ports
            .findings
            .record(&Finding {
                kind,
                execution,
                input: &self.input,
                lineage: &lineage(),
                diagnostics,
                earlier,
            })
            .map_err(|source| CampaignError::Findings { execution, source })?;
        self.ports.events.emit(&Event::FindingRecorded {
            kind,
            execution,
            origin,
        });
        Ok(())
    }

    /// @brief Emits a progress event if it is time for one.
    fn report_progress(&mut self) {
        let elapsed = match self.config.progress {
            ProgressInterval::Executions(interval) => {
                if !self.executions.is_multiple_of(interval.get()) {
                    return;
                }
                self.ports.clock.elapsed()
            }
            ProgressInterval::Duration(interval) => {
                let elapsed = self.ports.clock.elapsed();
                if elapsed.saturating_sub(self.last_progress) < interval {
                    return;
                }
                self.last_progress = elapsed;
                elapsed
            }
        };
        self.ports.events.emit(&Event::Progress {
            executions: self.executions,
            findings: self.policy.counts(),
            slow: self.slow,
            coverage: self.coverage(),
            elapsed,
        });
    }
}
