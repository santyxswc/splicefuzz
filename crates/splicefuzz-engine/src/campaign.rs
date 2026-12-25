/*
 * @file campaign.rs
 * @brief The use case that fuzzes a target.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

//! @brief The use case that fuzzes a target.

mod config;
mod error;

use alloc::vec::Vec;
use core::num::NonZeroUsize;
use core::time::Duration;

use splicefuzz_core::Verdict;
use splicefuzz_core::lineage::{EntryId, Lineage};
use splicefuzz_core::rng::Streams;

use crate::policy::FindingPolicy;
use crate::{
    Clock, Corpus, Event, EventSink, Executor, Finding, FindingKind, FindingSink, Mutator, Origin,
    Scheduler, StopSignal,
};

pub use config::{Budget, CampaignConfig, ProgressInterval, Reproducibility, StopReason, Summary};
pub use error::CampaignError;

/// @brief Everything that a campaign works through.
///
/// The campaign borrows it, so what the ports gathered can be looked at
/// afterwards.
#[derive(Debug)]
pub struct Ports<X, C, F, S, M, V, K, T> {
    /// @brief Runs the target: an [`Executor`].
    pub executor: X,
    /// @brief Has the seeds: a [`Corpus`].
    pub corpus: C,
    /// @brief Saves the findings: a [`FindingSink`].
    pub findings: F,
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

/// @brief Fuzzes a target without looking at its coverage.
///
/// First every seed is run once, in the order of the entries. One that crashes
/// or times out is a finding, derived from its entry by no operations, and is not
/// mutated. Then, until the budget is spent
/// or a stop is requested, the scheduler chooses a seed, the mutator changes a
/// copy of it, and the target is run on the result. A crash or a timeout is a
/// finding. Everything else is forgotten.
///
/// Findings are saved up to [`CampaignConfig::max_findings_per_kind`] for each
/// [`FindingKind`], and never twice with the same input. The rest are counted.
/// This counts too much, as different inputs can reach one bug, and too little,
/// as two bugs that end with the same signal share a limit.
///
/// **What repeats.** The random decisions come from [`Streams`]: the scheduler
/// has the stream `selection` and the mutator has `mutation`. The clock is read
/// for the times in the events, and it decides something only if the budget or
/// the progress is a duration. So with [`CampaignConfig::is_deterministic`], a
/// target that depends only on its input, and no request to stop, two campaigns
/// with the same configuration and corpus save the same findings in the same
/// order, and emit the same events apart from the times. A timeout is the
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
/// @retval `Err(CampaignError::Findings)` A finding could not be saved.
///
/// @retval `Err(CampaignError::Scheduler)` The scheduler answered with a parent
/// that does not exist.
///
/// @note The buffers for the input and for the operations are used again for
/// each execution. Once they have grown, the campaign itself allocates only to
/// save a finding, for the first one of each kind, and for a progress event.
pub fn campaign<X, C, F, S, M, V, K, T>(
    ports: &mut Ports<X, C, F, S, M, V, K, T>,
    config: &CampaignConfig,
) -> Result<Summary, PortsError<X, C, F>>
where
    X: Executor,
    C: Corpus,
    F: FindingSink,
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
    ports.events.emit(&Event::Started {
        config: *config,
        entries,
    });
    let mut run = Run {
        ports,
        config,
        policy: FindingPolicy::new(config.max_findings_per_kind),
        executions: 0,
        reproducibility: Reproducibility::Kept,
        last_progress: Duration::ZERO,
        input: Vec::new(),
    };
    let stop = run.fuzz(entries)?;
    let summary = Summary {
        executions: run.executions,
        findings: run.policy.counts(),
        stop,
        reproducibility: run.reproducibility,
        elapsed: ports.clock.elapsed(),
    };
    ports.events.emit(&Event::Finished(summary.clone()));
    Ok(summary)
}

/// @brief The state of a campaign.
struct Run<'a, X, C, F, S, M, V, K, T> {
    /// @brief What it works through.
    ports: &'a mut Ports<X, C, F, S, M, V, K, T>,
    /// @brief What it has to do.
    config: &'a CampaignConfig,
    /// @brief Decides which findings are saved.
    policy: FindingPolicy,
    /// @brief Executions that took place.
    executions: u64,
    /// @brief Whether there was a timeout.
    reproducibility: Reproducibility,
    /// @brief When the last progress event was emitted. It stays at zero if the
    /// progress is counted in executions.
    last_progress: Duration,
    /// @brief The input that is run. The executor gets a reference that it
    /// cannot write through, and what is saved is this copy.
    input: Vec<u8>,
}

impl<X, C, F, S, M, V, K, T> Run<'_, X, C, F, S, M, V, K, T>
where
    X: Executor,
    C: Corpus,
    F: FindingSink,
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
            let verdict = self.execute()?;
            self.ports.events.emit(&Event::SeedRun { entry, verdict });
            match FindingKind::of(verdict) {
                Some(kind) => {
                    // Not `Lineage::Seed`, which only an entry has: the finding
                    // is another input, equal to the entry.
                    self.finding(kind, Origin::Seed { entry }, || Lineage::Derived {
                        parent: entry,
                        ops: Vec::new(),
                    })?;
                }
                None => parents.push(entry),
            }
            self.report_progress();
        }
        let Some(count) = NonZeroUsize::new(parents.len()) else {
            return Err(CampaignError::NoUsableSeed { seeds: entries });
        };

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
            if let Some(kind) = FindingKind::of(self.execute()?) {
                let origin = Origin::Derived {
                    parent,
                    operations: ops.len(),
                };
                self.finding(kind, origin, || Lineage::Derived {
                    parent,
                    ops: ops.clone(),
                })?;
            }
            // Otherwise the target completed, and the input is forgotten.
            // Whether it did something new, and so becomes an entry, is a
            // question for coverage. That is planned for v0.3.0 and is to be
            // judged here. A blind campaign has nothing to judge by.
            self.report_progress();
        }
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
    /// @return How it ended.
    ///
    /// @retval `Err(CampaignError::Executor)` It did not take place, and is not
    /// counted.
    fn execute(&mut self) -> Result<Verdict, PortsError<X, C, F>> {
        let execution = self.executions.saturating_add(1);
        // How long it took is not looked at: it would be a decision by time.
        let verdict = self
            .ports
            .executor
            .run(&self.input)
            .map_err(|source| CampaignError::Executor { execution, source })?
            .verdict;
        self.executions = execution;
        Ok(verdict)
    }

    /// @brief Deals with an execution that is a finding: the last one.
    ///
    /// @param kind How it ended.
    ///
    /// @param origin Where the input comes from.
    ///
    /// @param lineage Gives the same with all its operations. It is called only
    /// if the finding is saved, because it allocates.
    ///
    /// @return Nothing.
    ///
    /// @retval `Err(CampaignError::Findings)` It cannot be saved.
    fn finding(
        &mut self,
        kind: FindingKind,
        origin: Origin,
        lineage: impl FnOnce() -> Lineage,
    ) -> Result<(), PortsError<X, C, F>> {
        let execution = self.executions;
        if kind == FindingKind::TimedOut && self.reproducibility == Reproducibility::Kept {
            self.reproducibility = Reproducibility::Lost { execution };
            self.ports
                .events
                .emit(&Event::ReproducibilityLost { execution });
        }
        if !self.policy.admit(kind, &self.input) {
            return Ok(());
        }
        self.ports
            .findings
            .record(&Finding {
                kind,
                execution,
                input: &self.input,
                lineage: &lineage(),
                diagnostics: self.ports.executor.diagnostics(),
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
            elapsed,
        });
    }
}
