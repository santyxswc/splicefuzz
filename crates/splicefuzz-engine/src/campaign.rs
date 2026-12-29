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
mod entering;
mod error;
mod resuming;

use alloc::vec::Vec;
use core::mem;
use core::num::NonZeroUsize;
use core::time::Duration;

use splicefuzz_core::Verdict;
use splicefuzz_core::coverage::{Classified, LengthMismatch, Novelty, Positions, Raw, Trace};
use splicefuzz_core::lineage::{EntryId, Lineage};
use splicefuzz_core::mutation::MutationOp;
use splicefuzz_core::rng::{Rng, Streams};

use crate::policy::FindingPolicy;
use crate::{
    CheckpointSink, Clock, ComparisonLog, Corpus, Ending, Event, EventSink, Evidence, Execution,
    Executor, Feedback, Finding, FindingKind, FindingSink, Material, Origin, PositionCounts,
    Resumable, Scheduler, Stage, Standing, StopSignal, Turn, Unreadable,
};

pub use config::{
    BlockSizes, Budget, CampaignConfig, Cost, Coverage, Deadline, DeadlineRule, Mutations,
    ProgressInterval, QueueWork, Reproducibility, Schedule, StopReason, Summary, Trimmed,
};
pub use error::CampaignError;
pub use resuming::{Checkpoints, Parts, RestoreError, Restored, TakenBack};

use resuming::{Keeping, MaybeKeeping, Place};

/// @brief Everything that a campaign works through.
///
/// The campaign borrows it, so what the ports gathered can be looked at
/// afterwards.
#[derive(Debug)]
pub struct Ports<X, C, F, B, S, G, V, K, T> {
    /// @brief Runs the target: an [`Executor`].
    pub executor: X,
    /// @brief Has the seeds and what is added to them: a [`Corpus`].
    pub corpus: C,
    /// @brief Saves the findings: a [`FindingSink`].
    pub findings: F,
    /// @brief Says what is new: a [`Feedback`] for as many positions as the
    /// executor reports. A blind campaign never asks it.
    pub feedback: B,
    /// @brief Chooses what is mutated, and how often: a [`Scheduler`].
    pub scheduler: S,
    /// @brief Makes inputs from it: a [`Stage`], which can be several in a row.
    pub stages: G,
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
/// mutated. One that is slow or goes over a limit is not mutated either. Then, until the budget is spent or a stop is requested, the
/// scheduler chooses an entry, and the stages make inputs from it, on each of which
/// the target is run. A crash or a timeout is a finding.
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
/// Then it is trimmed, unless [`CampaignConfig::trim`] is `None`: blocks are
/// removed from it, from large to small, as long as it reaches exactly the same.
/// What the queue gets is the shorter input, with the removals at the end of its
/// lineage. The corpus is given an input only when that is done, so nothing that
/// was saved is written again. A seed is saved already, so a shorter one is a new
/// entry that comes from it, and is mutated in its place. These runs are executions
/// too. One that crashes or times out is a finding.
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
/// **What goes over a limit** of the fuzzer, such as the size of a file, is counted in
/// [`Summary::limited`]. It is no finding, because the target did not fail, and no
/// entry, because what is made from it would do the same.
///
/// **What repeats.** The random decisions come from [`Streams`]: the scheduler
/// has the stream `selection` and the stages have `mutation`. The clock is read
/// for the times in the events, and it decides something only if the budget or
/// the progress is a duration, the deadline comes from the seeds, or the cost of an
/// entry is a time. So with [`CampaignConfig::is_deterministic`], a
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
/// @retval `Err(CampaignError::NoUsableSeed)` Every seed was run, and none
/// completed in time.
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
/// @retval `Err(CampaignError::Feedback)` The feedback or the scheduler was made for
/// a map of another length.
///
/// @retval `Err(CampaignError::Scheduler)` The scheduler answered with a parent
/// that does not exist.
///
/// @note The buffers for the input, the operations and the traces are used again
/// for each execution. Once they have grown, the campaign itself allocates only
/// to save an entry or a finding, for the first finding of each kind, and for a
/// progress event.
pub fn campaign<X, C, F, B, S, G, V, K, T>(
    ports: &mut Ports<X, C, F, B, S, G, V, K, T>,
    config: &CampaignConfig,
) -> Result<Summary, PortsError<X, C, F>>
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
    begin(ports, config, |_| Ok(None))
}

/// @brief Fuzzes a target as [`campaign`], and writes down where it is now and then, so that
/// [`resume`] can go on from there.
///
/// The campaign is the same: what is executed and what is saved do not depend on whether,
/// or how often, it is written down.
///
/// @param ports What the campaign works through. Its sink takes the mementos.
///
/// @param config What it has to do.
///
/// @param checkpoints When it is written down, and what is said about it then.
///
/// @return What it did.
///
/// @retval `Err(CampaignError::Checkpoint { .. })` A memento could not be stored.
///
/// @retval `Err(_)` The errors of [`campaign`].
pub fn resumable<X, C, F, B, S, G, V, K, T>(
    ports: &mut Ports<X, C, F, B, S, G, V, K, T>,
    config: &CampaignConfig,
    checkpoints: &Checkpoints,
) -> Result<Summary, PortsError<X, C, F>>
where
    X: Executor,
    C: Corpus,
    F: CheckpointSink,
    B: Feedback + Resumable,
    S: Scheduler + Resumable,
    G: Stage + Resumable,
    V: EventSink,
    K: Clock,
    T: StopSignal,
{
    begin(ports, config, |corpus| Keeping::begin(checkpoints, corpus))
}

/// @brief Goes on with a campaign from a memento.
///
/// It does what the campaign would have done after the memento. With
/// [`CampaignConfig::is_deterministic`] and a target that depends only on its input, it
/// therefore saves the same entries and findings that the campaign saves if nothing cuts it,
/// under the same numbers.
///
/// The budget counts from the start of the campaign: so many executions, or so much time,
/// with those before the memento. The clock of the ports starts at zero again.
///
/// @param ports What the campaign works through: the ports that [`Restored::new`] was
/// given, and the others. In the sinks nothing is newer than the memento.
///
/// @param config The one that [`Restored::new`] was given.
///
/// @param checkpoints When it is written down from now on. It is at once, unless it never
/// is.
///
/// @param restored The campaign.
///
/// @param taken_back What was newer and is gone, for the event.
///
/// @return What the whole campaign did, also before the memento.
///
/// @retval `Err(_)` The errors of [`resumable`].
pub fn resume<X, C, F, B, S, G, V, K, T>(
    ports: &mut Ports<X, C, F, B, S, G, V, K, T>,
    config: &CampaignConfig,
    checkpoints: &Checkpoints,
    restored: Restored,
    taken_back: TakenBack,
) -> Result<Summary, PortsError<X, C, F>>
where
    X: Executor,
    C: Corpus,
    F: CheckpointSink,
    B: Feedback + Resumable,
    S: Scheduler + Resumable,
    G: Stage + Resumable,
    V: EventSink,
    K: Clock,
    T: StopSignal,
{
    ports.events.emit(&Event::Resumed {
        config: *config,
        times: restored.head.resumes.saturating_add(1),
        executions: restored.head.executions,
        entries: restored.head.entries,
        map_len: restored.head.map_len,
        taken_back,
    });
    let keeping = Keeping::go_on(checkpoints, &restored);
    let mut run = Run::new(ports, config, restored.head.map_len, keeping);
    let place = run.take(restored);
    // It counts as resumed from here on, also if it is cut before the next execution.
    run.checkpoint(&place)?;
    let stop = run.fuzz(place)?;
    Ok(run.end(stop))
}

/// @brief Starts a campaign.
///
/// @param ports What it works through.
///
/// @param config What it has to do.
///
/// @param keeping Prepares what it needs to be written down. It gets the queue.
///
/// @return What it did.
///
/// @retval `Err(_)` The errors of [`campaign`] and of the function.
fn begin<X, C, F, B, S, G, V, K, T>(
    ports: &mut Ports<X, C, F, B, S, G, V, K, T>,
    config: &CampaignConfig,
    keeping: impl FnOnce(&mut C) -> Result<MaybeKeeping<X, C, F, B, S, G, V, K, T>, PortsError<X, C, F>>,
) -> Result<Summary, PortsError<X, C, F>>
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
    let entries = ports.corpus.entry_count();
    if entries == 0 {
        return Err(CampaignError::NoSeeds);
    }
    let keeping = keeping(&mut ports.corpus)?;
    let map_len = ports.executor.map_len();
    ports.events.emit(&Event::Started {
        config: *config,
        entries,
        map_len,
    });
    ports.scheduler.begin(map_len);
    let mut run = Run::new(ports, config, map_len, keeping);
    run.seeds = entries;
    let stop = run.fuzz(Place::Seed { next: 0 })?;
    Ok(run.end(stop))
}

/// @brief The state of a campaign.
struct Run<'a, X, C, F, B, S, G, V, K, T>
where
    X: Executor,
    C: Corpus,
    F: FindingSink,
{
    /// @brief What it works through.
    ports: &'a mut Ports<X, C, F, B, S, G, V, K, T>,
    /// @brief What it has to do.
    config: &'a CampaignConfig,
    /// @brief What it needs to be written down, if it is.
    keeping: MaybeKeeping<X, C, F, B, S, G, V, K, T>,
    /// @brief How long it took before it was resumed.
    earlier: Duration,
    /// @brief Entries that it started with.
    seeds: u32,
    /// @brief The generator of the scheduler.
    selection: Rng,
    /// @brief The generator of the stages.
    mutation: Rng,
    /// @brief The turn that was begun last, with the depth of what is made in it. There is
    /// none while the seeds are run and between two turns.
    turn: Option<(Turn, u32)>,
    /// @brief The deadline that the seeds gave.
    deadline: Option<Duration>,
    /// @brief Decides which findings are saved.
    policy: FindingPolicy,
    /// @brief Executions that took place.
    executions: u64,
    /// @brief Those that did not end at the deadline, and did later.
    slow: u64,
    /// @brief Those in which the target went over a limit.
    limited: u64,
    /// @brief The longest run that completed. It is only looked at after the seeds.
    slowest: Option<Duration>,
    /// @brief Whether there was a timeout.
    reproducibility: Reproducibility,
    /// @brief When the last progress event was emitted. It stays at zero if the
    /// progress is counted in executions.
    last_progress: Duration,
    /// @brief The entries that can be mutated, in the order in which the scheduler
    /// knows them.
    parents: Vec<EntryId>,
    /// @brief What is remembered of each one, in the same order.
    lives: Vec<Life>,
    /// @brief The last cycle that the scheduler was seen in.
    cycle: u64,
    /// @brief How many entries could be mutated when that cycle began.
    cycle_parents: usize,
    /// @brief Whether the cycle before it added none.
    stale: bool,
    /// @brief What trimming did.
    trimmed: Trimmed,
    /// @brief The bytes of the entry that has its turn.
    base: Vec<u8>,
    /// @brief The input that is run. The executor gets a reference that it
    /// cannot write through, and what is saved is this copy.
    input: Vec<u8>,
    /// @brief The entry that the input comes from.
    parent: EntryId,
    /// @brief What was done to that entry to get the input.
    ops: Vec<MutationOp>,
    /// @brief The shortest form of the entry that is trimmed.
    kept: Vec<u8>,
    /// @brief How long the last execution took.
    took: Duration,
    /// @brief How long the quickest run of the entry that enters took.
    quickest: Duration,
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
    /// @brief All the positions that ever changed.
    unstable: Positions,
}

/// @brief What the campaign remembers of an entry that can be mutated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Life {
    /// @brief How many entries there are between it and a seed.
    depth: u32,
    /// @brief How many turns it had.
    turns: u64,
}

/// @brief What is left to do after an execution was looked at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Looked {
    /// @brief It completed, and what it reached can be judged.
    Completed,
    /// @brief It completed, but not at the deadline. Its input is forgotten.
    Slow,
    /// @brief It ended at a limit of the fuzzer, wherever it was then. Its input is
    /// forgotten: what comes from it would use as much.
    Limited,
    /// @brief It is a finding, which was dealt with.
    Finding(FindingKind),
}

/// @brief Gives a trace without positions.
///
/// @return The trace, which takes no memory.
fn no_trace() -> Trace<Classified> {
    Trace::new().classify(&splicefuzz_core::coverage::Buckets::Classic)
}

impl<'a, X, C, F, B, S, G, V, K, T> Run<'a, X, C, F, B, S, G, V, K, T>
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
    /// @brief Prepares a campaign that has done nothing.
    ///
    /// @param ports What it works through.
    ///
    /// @param config What it has to do.
    ///
    /// @param map_len Positions that the executor announced.
    ///
    /// @param keeping What it needs to be written down.
    ///
    /// @return The campaign. It has no seeds yet.
    fn new(
        ports: &'a mut Ports<X, C, F, B, S, G, V, K, T>,
        config: &'a CampaignConfig,
        map_len: usize,
        keeping: MaybeKeeping<X, C, F, B, S, G, V, K, T>,
    ) -> Self {
        let Streams {
            selection,
            mutation,
            ..
        } = Streams::from_seed(config.seed);
        Self {
            ports,
            config,
            keeping,
            earlier: Duration::ZERO,
            seeds: 0,
            selection,
            mutation,
            turn: None,
            deadline: None,
            policy: FindingPolicy::new(config.max_findings_per_kind),
            executions: 0,
            slow: 0,
            limited: 0,
            slowest: None,
            reproducibility: Reproducibility::Kept,
            last_progress: Duration::ZERO,
            parents: Vec::new(),
            lives: Vec::new(),
            cycle: 0,
            cycle_parents: 0,
            stale: false,
            trimmed: Trimmed::default(),
            base: Vec::new(),
            input: Vec::new(),
            parent: EntryId::new(0),
            ops: Vec::new(),
            kept: Vec::new(),
            took: Duration::ZERO,
            quickest: Duration::ZERO,
            map_len,
            raw: Trace::new(),
            last: no_trace(),
            first: no_trace(),
            changed: Positions::new(map_len),
            unstable: Positions::new(map_len),
        }
    }

    /// @brief Goes on from a place until the campaign ends.
    ///
    /// @param from The place. For a new campaign it is the first seed.
    ///
    /// @return Why it ended.
    ///
    /// @retval `Err(_)` The errors of [`campaign`], except for
    /// [`CampaignError::NoSeeds`].
    fn fuzz(&mut self, from: Place) -> Result<StopReason, PortsError<X, C, F>> {
        let (next_seed, stop) = match from {
            Place::Seed { next } => (Some(next), None),
            Place::Between => (None, None),
            Place::Turn => (None, self.go_on_with_turn()?),
            Place::Calibrating { newcomer, .. } | Place::Trimming { newcomer, .. } => {
                let stop = self.enter_from(newcomer, Some(from))?;
                match newcomer.seed {
                    Some(seed) => (Some(seed.number().saturating_add(1)), stop),
                    None if stop.is_some() => (None, stop),
                    None => (None, self.go_on_with_turn()?),
                }
            }
        };
        if let Some(reason) = stop {
            return Ok(reason);
        }
        if let Some(next) = next_seed
            && let Some(reason) = self.run_seeds(next)?
        {
            return Ok(reason);
        }
        loop {
            if let Some(reason) = self.pause(&Place::Between)? {
                return Ok(reason);
            }
            self.next_turn()?;
            if let Some(reason) = self.take_turn()? {
                return Ok(reason);
            }
        }
    }

    /// @brief Runs the seeds, and draws the conclusions from them.
    ///
    /// @param next The number of the first one that was not run yet.
    ///
    /// @return Why the campaign ends, if it ends before the last one was run.
    ///
    /// @retval `Err(CampaignError::NoUsableSeed { .. })` None of them can be mutated.
    ///
    /// @retval `Err(_)` The errors of an entry, an execution or a finding.
    fn run_seeds(&mut self, next: u32) -> Result<Option<StopReason>, PortsError<X, C, F>> {
        for next in next..self.seeds {
            let stop = self.pause(&Place::Seed { next })?;
            if stop.is_some() {
                return Ok(stop);
            }
            let entry = EntryId::new(next);
            self.load(entry)?;
            // Not `Lineage::Seed`, which only an entry has: a finding is another
            // input, equal to the entry.
            self.start_from(entry);
            let execution = self.execute()?;
            self.ports.events.emit(&Event::SeedRun {
                entry,
                verdict: execution.verdict,
                slow: execution.standing == Standing::Slow,
            });
            if self.look(execution, Origin::Seed { entry })? != Looked::Completed {
                self.report_progress();
                continue;
            }
            // A seed is an entry whether or not it reaches something new, so
            // the answer does not matter.
            self.judge(Ending::Completed)?;
            let stop = self.enter(self.newcomer(Some(entry), 0, Novelty::Nothing))?;
            if stop.is_some() {
                return Ok(stop);
            }
        }
        if self.parents.is_empty() {
            return Err(CampaignError::NoUsableSeed { seeds: self.seeds });
        }
        self.choose_deadline();
        // The seeds are the only part of a campaign that is never the same again if
        // their time decides something.
        self.make_due();
        Ok(None)
    }

    /// @brief Asks the scheduler which entry has its turn.
    ///
    /// @return Nothing.
    ///
    /// @retval `Err(CampaignError::Scheduler { .. })` There is no such entry.
    fn next_turn(&mut self) -> Result<(), PortsError<X, C, F>> {
        let parents = self.parents.len();
        // There is a parent, or the campaign had ended after the seeds.
        let count = NonZeroUsize::new(parents).unwrap_or(NonZeroUsize::MIN);
        let choice = self.ports.scheduler.choose(count, &mut self.selection);
        let chosen = choice.position;
        let (Some(entry), Some(life)) = (self.parents.get(chosen), self.lives.get_mut(chosen))
        else {
            return Err(CampaignError::Scheduler { chosen, parents });
        };
        let (entry, earlier) = (*entry, life.turns);
        life.turns = life.turns.saturating_add(1);
        let depth = life.depth.saturating_add(1);

        let state = self.ports.scheduler.state();
        if state.cycle != self.cycle {
            // Nothing comes before the first cycle.
            self.stale = self.cycle != 0 && self.cycle_parents == parents;
            self.cycle_parents = parents;
            self.cycle = state.cycle;
            if state.cycle.is_power_of_two() {
                self.ports.events.emit(&Event::CycleStarted {
                    cycle: state.cycle,
                    executions: self.executions,
                    entries: parents,
                    favored: state.favored,
                });
            }
        }
        let turn = Turn {
            entry,
            earlier,
            energy: choice.energy,
            stale: self.stale,
        };
        self.turn = Some((turn, depth));
        Ok(())
    }

    /// @brief Begins the turn that the scheduler gave, and runs what the stages make in it.
    ///
    /// @return Why the campaign ends, if it ends before the turn does.
    ///
    /// @retval `Err(_)` The errors of an entry, an execution or a finding.
    fn take_turn(&mut self) -> Result<Option<StopReason>, PortsError<X, C, F>> {
        let Some((turn, _)) = self.turn else {
            return Ok(None);
        };
        self.load(turn.entry)?;
        self.ports.stages.begin(&turn, &self.base);
        if self.ports.stages.wants_comparisons()
            && *self.ports.executor.comparisons() != ComparisonLog::Unsupported
        {
            self.compare(turn.entry)?;
            let stop = self.pause(&Place::Turn)?;
            if stop.is_some() {
                return Ok(stop);
            }
        }
        self.finish_turn()
    }

    /// @brief Goes on with a turn that began before the campaign was cut.
    ///
    /// @return As [`Run::finish_turn`].
    ///
    /// @retval `Err(_)` The errors of [`Run::take_turn`].
    fn go_on_with_turn(&mut self) -> Result<Option<StopReason>, PortsError<X, C, F>> {
        // The campaign may have been written down because it ended here.
        let stop = self.pause(&Place::Turn)?;
        if stop.is_some() {
            return Ok(stop);
        }
        if let Some((turn, _)) = self.turn {
            self.load(turn.entry)?;
        }
        self.finish_turn()
    }

    /// @brief Runs what the stages still make in the turn.
    ///
    /// @return Why the campaign ends, if it ends before the turn does.
    ///
    /// @retval `Err(_)` The errors of [`Run::take_turn`].
    fn finish_turn(&mut self) -> Result<Option<StopReason>, PortsError<X, C, F>> {
        let Some((turn, depth)) = self.turn else {
            return Ok(None);
        };
        loop {
            self.start_from(turn.entry);
            let rng = &mut self.mutation;
            let mut material = Material::new(&mut self.ports.corpus, &self.parents, rng);
            let made = self
                .ports
                .stages
                .next(&mut material, &mut self.input, &mut self.ops)
                .map_err(|Unreadable { entry, source }| CampaignError::Corpus { entry, source })?;
            if !made {
                self.turn = None;
                return Ok(None);
            }
            let execution = self.execute()?;
            let origin = self.derived();
            let mut stop = None;
            if self.look(execution, origin)? == Looked::Completed {
                let novelty = self.judge(Ending::Completed)?;
                self.observe()?;
                if novelty.is_new() {
                    stop = self.enter(self.newcomer(None, depth, novelty))?;
                } else {
                    // The input is forgotten, as every one that completes in a
                    // blind campaign.
                    self.report_progress();
                }
            } else {
                self.report_progress();
            }
            if stop.is_none() {
                stop = self.pause(&Place::Turn)?;
            }
            if stop.is_some() {
                return Ok(stop);
            }
        }
    }

    /// @brief Runs an entry once more, to know what the target compares with it, and
    /// tells the stages.
    ///
    /// It is a run of the entry itself, as those that look for what changes between
    /// runs. So nothing is learned from its trace, and if it is a finding this time,
    /// what is saved is the entry with no operation.
    ///
    /// @param entry The entry, which was loaded.
    ///
    /// @return Nothing.
    ///
    /// @retval `Err(_)` The errors of an execution or a finding.
    ///
    /// @post The executor is not asked for the comparisons any more.
    fn compare(&mut self, entry: EntryId) -> Result<(), PortsError<X, C, F>> {
        self.start_from(entry);
        self.ports.executor.log_comparisons(true);
        let execution = self.execute();
        self.ports.executor.log_comparisons(false);
        let origin = self.derived();
        if self.look(execution?, origin)? == Looked::Completed {
            let log = self.ports.executor.comparisons();
            self.ports.stages.compared(&self.base, log);
        }
        self.report_progress();
        Ok(())
    }

    /// @brief Tells the scheduler what the last execution reached.
    ///
    /// @return Nothing.
    ///
    /// @retval `Err(CampaignError::Feedback { .. })` It is about another map.
    fn observe(&mut self) -> Result<(), PortsError<X, C, F>> {
        if self.map_len == 0 {
            return Ok(());
        }
        self.ports
            .scheduler
            .observe(&self.last, &self.unstable)
            .map_err(self.feedback_error())
    }

    /// @brief Makes the working buffer a copy of the entry that was loaded.
    ///
    /// @param entry The entry.
    fn start_from(&mut self, entry: EntryId) {
        self.input.clone_from(&self.base);
        self.parent = entry;
        self.ops.clear();
    }

    /// @brief Says where the working buffer comes from.
    ///
    /// @return The parent and how many operations were performed on it.
    fn derived(&self) -> Origin {
        Origin::Derived {
            parent: self.parent,
            operations: self.ops.len(),
        }
    }

    /// @brief Says the same with all the operations. It allocates.
    ///
    /// @return The lineage of the working buffer.
    fn lineage(&self) -> Lineage {
        Lineage::Derived {
            parent: self.parent,
            ops: self.ops.clone(),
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
        self.deadline = Some(timeout);
        self.ports.executor.set_timeout(timeout);
        self.ports
            .events
            .emit(&Event::DeadlineChosen { slowest, timeout });
    }

    /// @brief Tells how long the campaign has been running, with the time before it was
    /// resumed.
    ///
    /// @return The time.
    fn elapsed(&self) -> Duration {
        self.earlier.saturating_add(self.ports.clock.elapsed())
    }

    /// @brief Looks at everything that can happen between two executions: the campaign
    /// ends, or it is written down, or both.
    ///
    /// @param place Where the campaign is. Nothing was done yet that is only done because
    /// it ends.
    ///
    /// @return Why it ends, or `None` to go on.
    ///
    /// @retval `Err(CampaignError::Checkpoint { .. })` It could not be written down.
    fn pause(&mut self, place: &Place) -> Result<Option<StopReason>, PortsError<X, C, F>> {
        let stop = self.stop_reason();
        if stop.is_some() || self.is_due() {
            self.checkpoint(place)?;
        }
        Ok(stop)
    }

    /// @brief Says what the campaign did, also as its last event.
    ///
    /// @param stop Why it ended.
    ///
    /// @return The summary.
    fn end(self, stop: StopReason) -> Summary {
        let summary = Summary {
            executions: self.executions,
            findings: self.policy.counts(),
            slow: self.slow,
            limited: self.limited,
            stop,
            reproducibility: self.reproducibility,
            coverage: self.coverage(),
            queue: self.queue_work(),
            elapsed: self.elapsed(),
        };
        self.ports.events.emit(&Event::Finished(summary.clone()));
        summary
    }

    /// @brief Tells whether the campaign ends before the next execution.
    ///
    /// @return The reason, or `None` to go on.
    fn stop_reason(&self) -> Option<StopReason> {
        let spent = match self.config.budget {
            Budget::Executions(limit) => self.executions >= limit,
            Budget::Duration(limit) => self.elapsed() >= limit,
        };
        if spent {
            Some(StopReason::BudgetSpent)
        } else if self.ports.stop.is_requested() {
            Some(StopReason::StopRequested)
        } else {
            None
        }
    }

    /// @brief Reads an entry. [`Run::start_from`] copies it to the working buffer.
    ///
    /// @param entry The entry.
    ///
    /// @return Nothing.
    ///
    /// @retval `Err(CampaignError::Corpus)` It cannot be read.
    fn load(&mut self, entry: EntryId) -> Result<(), PortsError<X, C, F>> {
        self.base.clear();
        self.ports
            .corpus
            .read(entry, &mut self.base)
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
        // How long it took decides nothing but the deadline and the cost of an
        // entry, and only if the configuration says so.
        self.took = ended.elapsed;
        let completed = matches!(ended.verdict, Verdict::Completed { .. });
        if ended.standing != Standing::Slow && completed {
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
    /// @return What is left to do.
    ///
    /// @retval `Err(_)` The errors of [`Run::finding`].
    fn look(
        &mut self,
        execution: Execution,
        origin: Origin,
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
            self.finding(FindingKind::NotReproduced { signal }, origin)?;
        }
        let limited = matches!(verdict, Verdict::LimitReached { .. });
        if limited {
            self.limited = self.limited.saturating_add(1);
        }
        match kind {
            Some(kind) => {
                self.finding(kind, origin)?;
                Ok(Looked::Finding(kind))
            }
            None if limited => Ok(Looked::Limited),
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

    /// @brief Says how the campaign has gone through its queue.
    ///
    /// @return The numbers so far.
    fn queue_work(&self) -> QueueWork {
        QueueWork {
            cycle: self.cycle,
            favored: self.ports.scheduler.state().favored,
            trimmed: self.trimmed,
        }
    }

    /// @brief Deals with an execution that is a finding: the last one.
    ///
    /// @param kind The kind of the finding.
    ///
    /// @param origin Where the input comes from.
    ///
    /// @return Nothing.
    ///
    /// @retval `Err(CampaignError::Findings)` It cannot be saved.
    ///
    /// @retval `Err(CampaignError::Feedback)` The feedback is about another map.
    fn finding(&mut self, kind: FindingKind, origin: Origin) -> Result<(), PortsError<X, C, F>> {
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
        let lineage = self.lineage();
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
                lineage: &lineage,
                diagnostics,
                earlier,
            })
            .map_err(|source| CampaignError::Findings { execution, source })?;
        self.note_finding(kind);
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
                self.elapsed()
            }
            ProgressInterval::Duration(interval) => {
                let elapsed = self.elapsed();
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
            limited: self.limited,
            coverage: self.coverage(),
            queue: self.queue_work(),
            elapsed,
        });
    }
}
