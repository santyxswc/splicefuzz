/*
 * @file resuming.rs
 * @brief Writes down where a campaign is, and goes on from there.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.8.0
 * @copyright Apache-2.0
 */

//! @brief Writes down where a campaign is, and goes on from there.
//!
//! **A campaign can be written down exactly where it can stop**: before an execution, and
//! before anything that only happens because it stops. So a campaign that stopped and goes
//! on is the same as one that never did.

use alloc::vec::Vec;
use core::fmt;
use core::num::{NonZeroU32, NonZeroU64};
use core::time::Duration;

use splicefuzz_core::Fnv;
use splicefuzz_core::coverage::{Classified, Novelty, Positions, Trace};
use splicefuzz_core::lineage::{EntryId, Limits, Lineage, decode, encode};
use splicefuzz_core::mutation::MutationOp;
use splicefuzz_core::rng::Rng;

use super::entering::Newcomer;
use super::{CampaignConfig, CampaignError, Life, PortsError, Reproducibility, Run, Trimmed};
use crate::blocks::Blocks;
use crate::memento::{Head, Reader, write_kind};
use crate::policy::FindingPolicy;
use crate::{
    Calibration, CalibrationOutcome, CheckpointSink, Clock, Corpus, Deadline, Doubts, EventSink,
    Executor, Expected, Feedback, FindingKind, Memento, MementoError, Ports, Resumable, Scheduler,
    Stage, StopSignal, Subject, Turn, Writer,
};

/// @brief When a campaign writes down where it is, and what it says about itself then.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Checkpoints {
    /// @brief Most executions between two of them. With `None` there is none. There is also
    /// one before the first execution, one after the seeds, one where the campaign stops,
    /// and one where it goes on again.
    pub every: Option<NonZeroU64>,
    /// @brief What the campaign is about.
    pub subject: Subject,
}

/// @brief How a [`Run`] is written down. A function, so that a campaign whose ports cannot
/// be written down does not need to know it.
type Keep<X, C, F, B, S, G, V, K, T> =
    fn(&mut Run<'_, X, C, F, B, S, G, V, K, T>, &Place) -> Result<(), PortsError<X, C, F>>;

/// @brief What a campaign that is written down remembers for it.
pub(super) struct Keeping<X, C, F, B, S, G, V, K, T>
where
    X: Executor,
    C: Corpus,
    F: crate::FindingSink,
{
    /// @brief Most executions between two mementos.
    every: NonZeroU64,
    /// @brief What the campaign is about.
    subject: Subject,
    /// @brief The execution before which the last one was made. With `None` the next one is
    /// due at once.
    last: Option<u64>,
    /// @brief How many times the campaign was resumed.
    resumes: u32,
    /// @brief The hash of all the entries of the queue.
    queue: Fnv,
    /// @brief What the hashes of the saved findings add up to, whatever their order is.
    findings: u64,
    /// @brief Writes it.
    keep: Keep<X, C, F, B, S, G, V, K, T>,
}

/// @brief What a campaign that may be written down remembers for it.
pub(super) type MaybeKeeping<X, C, F, B, S, G, V, K, T> =
    Option<Keeping<X, C, F, B, S, G, V, K, T>>;

/// @brief Where a campaign is, between two executions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Place {
    /// @brief A seed is run next, or all of them were.
    Seed {
        /// @brief The number of the next one.
        next: u32,
    },
    /// @brief The scheduler is asked next.
    Between,
    /// @brief The stages are asked next. The turn is the one of the [`Run`].
    Turn,
    /// @brief An input that enters is run again next.
    Calibrating {
        /// @brief The input.
        newcomer: Newcomer,
        /// @brief How many times it was run.
        runs: u32,
    },
    /// @brief A block is taken out of an input that enters.
    Trimming {
        /// @brief The input.
        newcomer: Newcomer,
        /// @brief What the calibration found.
        calibration: Calibration,
        /// @brief How far the trimming is.
        progress: TrimProgress,
    },
}

/// @brief How far a trimming is, before the next block is chosen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct TrimProgress {
    /// @brief The blocks that are left.
    pub(super) blocks: Blocks,
    /// @brief How many attempts there were.
    pub(super) executions: u32,
    /// @brief The length before the first one.
    pub(super) before: usize,
}

/// @brief What an input that enters has, besides its [`Place`].
#[derive(Debug, Clone, PartialEq, Eq)]
struct Entering {
    /// @brief The entry that it comes from.
    parent: EntryId,
    /// @brief What was done to it.
    ops: Vec<MutationOp>,
    /// @brief The bytes: the shortest form that was found.
    bytes: Vec<u8>,
    /// @brief What its first run reached.
    first: Trace<Classified>,
    /// @brief What changed since then.
    changed: Positions,
    /// @brief How long the quickest run took.
    quickest: Duration,
}

/// @brief How many files and bytes were newer than the memento, and are gone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TakenBack {
    /// @brief Entries of the queue.
    pub entries: u64,
    /// @brief Findings of any kind.
    pub findings: u64,
    /// @brief Bytes of the log.
    pub log_bytes: u64,
}

/// @brief The ports that a memento is put into.
#[derive(Debug)]
pub struct Parts<'a, C, B, S, G> {
    /// @brief The queue, with the entries that the memento speaks of and no others.
    pub corpus: &'a mut C,
    /// @brief The feedback, as it is made for a new campaign.
    pub feedback: &'a mut B,
    /// @brief The scheduler, the same.
    pub scheduler: &'a mut S,
    /// @brief The stages, the same.
    pub stages: &'a mut G,
}

/// @brief Why a memento was not put into the ports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestoreError<C> {
    /// @brief The memento is refused.
    Memento(MementoError),
    /// @brief An entry of the queue could not be read.
    Corpus {
        /// @brief The entry.
        entry: EntryId,
        /// @brief The error of the corpus.
        source: C,
    },
}

impl<C> From<MementoError> for RestoreError<C> {
    /// @brief Wraps the error.
    ///
    /// @param error The error.
    ///
    /// @return The same error.
    fn from(error: MementoError) -> Self {
        Self::Memento(error)
    }
}

impl<C> fmt::Display for RestoreError<C> {
    /// @brief Writes the reason as one line.
    ///
    /// @param f Destination.
    ///
    /// @return The result of writing.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Memento(error) => error.fmt(f),
            Self::Corpus { entry, .. } => {
                write!(f, "entry {} of the corpus cannot be read", entry.number())
            }
        }
    }
}

impl<C: core::error::Error + 'static> core::error::Error for RestoreError<C> {
    /// @brief Gives the error of the corpus.
    ///
    /// @return `None` if the memento itself is refused.
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Memento(_) => None,
            Self::Corpus { source, .. } => Some(source),
        }
    }
}

/// @brief A campaign that was read whole and can go on.
///
/// That there is one means that everything in the memento was checked. So whoever has it
/// can take back what is newer, and [`resume`](super::resume()) can start.
#[derive(Debug)]
pub struct Restored {
    /// @brief The head.
    pub(super) head: Head,
    /// @brief Executions that were slow.
    slow: u64,
    /// @brief Those that went over a limit.
    limited: u64,
    /// @brief The longest run that completed.
    slowest: Option<Duration>,
    /// @brief Whether there was a timeout.
    reproducibility: Reproducibility,
    /// @brief When the last progress was reported.
    last_progress: Duration,
    /// @brief The deadline that the seeds gave.
    deadline: Option<Duration>,
    /// @brief What the executor counted.
    doubts: Doubts,
    /// @brief What trimming did.
    trimmed: Trimmed,
    /// @brief The cycle.
    cycle: u64,
    /// @brief Entries when it began.
    cycle_parents: usize,
    /// @brief Whether the one before added none.
    stale: bool,
    /// @brief The entries that can be mutated.
    parents: Vec<EntryId>,
    /// @brief What is remembered of them.
    lives: Vec<Life>,
    /// @brief The positions that ever changed.
    unstable: Positions,
    /// @brief The hash of the queue.
    queue: Fnv,
    /// @brief The sum of the hashes of the findings.
    findings: u64,
    /// @brief The findings, as they were counted.
    policy: FindingPolicy,
    /// @brief The generator of the scheduler.
    selection: Rng,
    /// @brief The one of the stages.
    mutation: Rng,
    /// @brief The turn, if there is one.
    turn: Option<(Turn, u32)>,
    /// @brief What enters, if something does.
    entering: Option<Entering>,
    /// @brief Where the campaign is.
    pub(super) place: Place,
}

impl Restored {
    /// @brief Reads all of a memento, and puts it into the ports.
    ///
    /// @param memento The memento.
    ///
    /// @param config The configuration. Except for the budget, it is the one that the
    /// campaign had.
    ///
    /// @param map_len What [`Executor::map_len`] gives.
    ///
    /// @param parts The ports. After an error they are not used any more.
    ///
    /// @param findings The inputs of all the findings that were saved up to the memento, in
    /// any order.
    ///
    /// @return The campaign.
    ///
    /// @retval `Err(RestoreError::Memento(_))` Something in it cannot be so, or it is not
    /// about this target, this queue or these findings. Nothing outside of the ports was
    /// changed.
    ///
    /// @retval `Err(RestoreError::Corpus { .. })` An entry cannot be read.
    pub fn new<C, B, S, G>(
        memento: &Memento,
        config: &CampaignConfig,
        map_len: usize,
        parts: Parts<'_, C, B, S, G>,
        findings: Vec<(FindingKind, Vec<u8>)>,
    ) -> Result<Self, RestoreError<C::Error>>
    where
        C: Corpus,
        B: Resumable,
        S: Resumable,
        G: Resumable,
    {
        let Parts {
            corpus,
            feedback: own_feedback,
            scheduler: own_scheduler,
            stages: own_stages,
        } = parts;
        let found = memento.head.map_len;
        if found != map_len {
            let expected = map_len;
            return Err(MementoError::OtherMap { expected, found }.into());
        }
        let queue = hash_of(corpus, memento.head.entries)?;
        let sum = findings.iter().fold(0_u64, |sum, (kind, input)| {
            sum.wrapping_add(hash_of_finding(*kind, input))
        });
        let limit = config.max_findings_per_kind;
        let policy = FindingPolicy::restored(limit, &memento.head.findings, findings)
            .ok_or(MementoError::OtherFindings)?;

        let [mut own, mut feedback, mut scheduler, mut stages] = memento.readers();
        let restored = Self::read(&mut own, memento.head.clone(), policy, config)?;
        own.end()?;
        if restored.queue != queue {
            return Err(MementoError::OtherQueue.into());
        }
        if restored.findings != sum {
            return Err(MementoError::OtherFindings.into());
        }
        let expected = Expected {
            map_len,
            parents: restored.parents.len(),
        };
        own_feedback.restore(&mut feedback, &expected)?;
        feedback.end()?;
        own_scheduler.restore(&mut scheduler, &expected)?;
        scheduler.end()?;
        own_stages.restore(&mut stages, &expected)?;
        stages.end()?;
        Ok(restored)
    }

    /// @brief Reads the part of the campaign itself.
    ///
    /// @param from The part.
    ///
    /// @param head The head.
    ///
    /// @param policy The findings.
    ///
    /// @param config The configuration.
    ///
    /// @return The campaign.
    ///
    /// @retval `Err(MementoError::Invalid { .. })` Something in it cannot be so.
    fn read(
        from: &mut Reader<'_>,
        head: Head,
        policy: FindingPolicy,
        config: &CampaignConfig,
    ) -> Result<Self, MementoError> {
        let (slow, limited) = (from.number()?, from.number()?);
        let slowest = from.option()?.map(Duration::from_nanos);
        let reproducibility =
            from.option()?
                .map_or(Reproducibility::Kept, |execution| Reproducibility::Lost {
                    execution,
                });
        let last_progress = from.time()?;
        let deadline = from.option()?.map(Duration::from_nanos);
        // A deadline is written down only if the seeds gave it, and then the rule of the
        // configuration has its limits. A fixed one is of the executor, and a checkpoint
        // names no limit.
        from.require(match config.deadline {
            Deadline::Fixed => deadline.is_none(),
            Deadline::Calibrated(rule) => deadline.is_none_or(|deadline| {
                rule.minimum.min(rule.maximum) <= deadline && deadline <= rule.maximum
            }),
        })?;
        let doubts = Doubts {
            confirmations: from.number()?,
            suspicious: from.number()?,
            incomplete_sweeps: from.number()?,
        };
        let trimmed = Trimmed {
            executions: from.number()?,
            entries: from.number()?,
            bytes: from.number()?,
        };
        let (cycle, cycle_parents, stale) = (from.number()?, from.small()?, from.flag()?);
        let (mut parents, mut lives) = (Vec::new(), Vec::new());
        for _ in 0..from.count()? {
            let entry = read_entry(from, head.entries)?;
            parents.push(entry);
            lives.push(Life {
                depth: from.small()?,
                turns: from.number()?,
            });
        }
        let unstable = Positions::from_marks(from.map(head.map_len)?);
        let queue = Fnv::resumed_at(from.number()?);
        let findings = from.number()?;
        let (selection, mutation) = (read_rng(from)?, read_rng(from)?);
        let turn = if from.flag()? {
            let turn = Turn {
                entry: read_entry(from, head.entries)?,
                earlier: from.number()?,
                energy: NonZeroU32::new(from.small()?).ok_or_else(|| from.invalid())?,
                stale: from.flag()?,
            };
            from.require(parents.contains(&turn.entry))?;
            Some((turn, from.small()?))
        } else {
            None
        };
        let (place, entering) = read_place(from, &head, config, turn.is_some())?;
        // Only the seeds come before the first entry that can be mutated.
        let is_early = match place {
            Place::Seed { .. } => true,
            Place::Between | Place::Turn => false,
            Place::Calibrating { newcomer, .. } | Place::Trimming { newcomer, .. } => {
                newcomer.seed.is_some()
            }
        };
        from.require(is_early || !parents.is_empty())?;
        Ok(Self {
            head,
            slow,
            limited,
            slowest,
            reproducibility,
            last_progress,
            deadline,
            doubts,
            trimmed,
            cycle,
            cycle_parents,
            stale,
            parents,
            lives,
            unstable,
            queue,
            findings,
            policy,
            selection,
            mutation,
            turn,
            entering,
            place,
        })
    }

    /// @brief Gives the number of the last execution.
    ///
    /// @return How many there were.
    #[must_use]
    pub const fn executions(&self) -> u64 {
        self.head.executions
    }
}

/// @brief Reads where a campaign is, and what enters there.
///
/// @param from Where it is.
///
/// @param head The head.
///
/// @param config The configuration.
///
/// @param has_turn Whether an entry has its turn.
///
/// @return The place, and what enters if something does.
///
/// @retval `Err(MementoError::Invalid { .. })` There is no such place.
fn read_place(
    from: &mut Reader<'_>,
    head: &Head,
    config: &CampaignConfig,
    has_turn: bool,
) -> Result<(Place, Option<Entering>), MementoError> {
    let tag: u8 = from.small()?;
    match tag {
        0 => {
            let next = from.small()?;
            from.require(next <= head.seeds && !has_turn)?;
            return Ok((Place::Seed { next }, None));
        }
        1 => {
            from.require(!has_turn)?;
            return Ok((Place::Between, None));
        }
        2 => {
            from.require(has_turn)?;
            return Ok((Place::Turn, None));
        }
        _ => {}
    }
    // Nothing enters a blind campaign.
    from.require(head.map_len > 0)?;
    let seed = if from.flag()? {
        Some(read_entry(from, head.seeds)?)
    } else {
        None
    };
    from.require(seed.is_some() != has_turn)?;
    let newcomer = Newcomer {
        seed,
        depth: from.small()?,
        execution: from.number()?,
        novelty: match from.number()? {
            0 => Novelty::Nothing,
            1 => Novelty::NewBucket,
            2 => Novelty::NewPosition,
            _ => return Err(from.invalid()),
        },
        positions: from.at_most(head.map_len)?,
    };
    let parent = read_entry(from, head.entries)?;
    let whole = Limits {
        max_record_len: usize::MAX,
        max_line_len: usize::MAX,
        max_operations: usize::MAX,
    };
    let Ok(Lineage::Derived { ops, .. }) = decode(from.bytes()?, &whole) else {
        return Err(from.invalid());
    };
    let bytes = from.bytes()?.to_vec();
    let first = Trace::from_bits(from.map(head.map_len)?).ok_or_else(|| from.invalid())?;
    let changed = Positions::from_marks(from.map(head.map_len)?);
    let quickest = from.time()?;
    let place = match tag {
        3 => Place::Calibrating {
            newcomer,
            runs: from.small()?,
        },
        4 => {
            from.require(config.trim.is_some())?;
            let entry = seed.unwrap_or(EntryId::new(head.entries));
            let (calibration, progress) = read_trimming(from, head.map_len, entry, bytes.len())?;
            Place::Trimming {
                newcomer,
                calibration,
                progress,
            }
        }
        _ => return Err(from.invalid()),
    };
    let entering = Entering {
        parent,
        ops,
        bytes,
        first,
        changed,
        quickest,
    };
    Ok((place, Some(entering)))
}

/// @brief Reads how far a trimming is.
///
/// @param from Where it is.
///
/// @param map_len Positions of the map.
///
/// @param entry The entry that is trimmed, by the number that it has or gets.
///
/// @param len Its length now.
///
/// @return What its calibration found, and how far the trimming is.
///
/// @retval `Err(MementoError::Invalid { .. })` It cannot be there.
fn read_trimming(
    from: &mut Reader<'_>,
    map_len: usize,
    entry: EntryId,
    len: usize,
) -> Result<(Calibration, TrimProgress), MementoError> {
    let (execution, runs) = (from.number()?, from.small()?);
    let (reached, unstable) = (from.at_most(map_len)?, from.at_most(map_len)?);
    let calibration = Calibration {
        entry,
        execution,
        runs,
        reached,
        unstable,
        // Nothing that ended in another way is trimmed.
        outcome: if unstable > 0 {
            CalibrationOutcome::Unstable
        } else {
            CalibrationOutcome::Stable
        },
        positions: from.at_most(map_len)?,
    };
    let (executions, before) = (from.small()?, from.small()?);
    from.require(len <= before)?;
    let (size, end) = (from.small()?, from.small()?);
    let blocks = Blocks::resumed_at(len, size, end).ok_or_else(|| from.invalid())?;
    let progress = TrimProgress {
        blocks,
        executions,
        before,
    };
    Ok((calibration, progress))
}

/// @brief Reads the number of an entry.
///
/// @param from Where it is.
///
/// @param entries How many there are.
///
/// @return The entry.
///
/// @retval `Err(MementoError::Invalid { .. })` There is no such entry.
fn read_entry(from: &mut Reader<'_>, entries: u32) -> Result<EntryId, MementoError> {
    let number = from.small()?;
    from.require(number < entries)?;
    Ok(EntryId::new(number))
}

/// @brief Reads a generator.
///
/// @param from Where it is.
///
/// @return The generator.
///
/// @retval `Err(MementoError::Invalid { .. })` No generator gets there.
fn read_rng(from: &mut Reader<'_>) -> Result<Rng, MementoError> {
    let state = [
        from.number()?,
        from.number()?,
        from.number()?,
        from.number()?,
    ];
    Rng::from_state(state).map_err(|_| from.invalid())
}

/// @brief Hashes the queue.
///
/// @param corpus The queue.
///
/// @param entries How many entries it has to have.
///
/// @return The hash.
///
/// @retval `Err(RestoreError::Memento(_))` It has another number.
///
/// @retval `Err(RestoreError::Corpus { .. })` One of them cannot be read.
fn hash_of<C: Corpus>(corpus: &mut C, entries: u32) -> Result<Fnv, RestoreError<C::Error>> {
    if corpus.entry_count() != entries {
        return Err(MementoError::OtherQueue.into());
    }
    let mut hash = Fnv::new();
    let mut bytes = Vec::new();
    for entry in (0..entries).map(EntryId::new) {
        bytes.clear();
        corpus
            .read(entry, &mut bytes)
            .map_err(|source| RestoreError::Corpus { entry, source })?;
        hash.write_piece(&bytes);
    }
    Ok(hash)
}

/// @brief Hashes a finding.
///
/// @param kind Its kind.
///
/// @param input Its input.
///
/// @return The hash.
fn hash_of_finding(kind: FindingKind, input: &[u8]) -> u64 {
    let mut name = Writer::default();
    write_kind(&mut name, kind);
    let mut hash = Fnv::new();
    hash.write_piece(&name.into_bytes());
    hash.write_piece(input);
    hash.number()
}

impl<X, C, F, B, S, G, V, K, T> Keeping<X, C, F, B, S, G, V, K, T>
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
    /// @brief Prepares a new campaign to be written down.
    ///
    /// @param checkpoints When, and what it is about.
    ///
    /// @param corpus The queue, with only the seeds.
    ///
    /// @return What it needs, or `None` if it is never written down.
    ///
    /// @retval `Err(CampaignError::Corpus { .. })` A seed cannot be read.
    pub(super) fn begin(
        checkpoints: &Checkpoints,
        corpus: &mut C,
    ) -> Result<Option<Self>, PortsError<X, C, F>> {
        let Some(every) = checkpoints.every else {
            return Ok(None);
        };
        let entries = corpus.entry_count();
        let queue = hash_of(corpus, entries).map_err(|error| match error {
            RestoreError::Corpus { entry, source } => CampaignError::Corpus { entry, source },
            RestoreError::Memento(_) => CampaignError::NoSeeds,
        })?;
        Ok(Some(Self {
            every,
            subject: checkpoints.subject,
            last: None,
            resumes: 0,
            queue,
            findings: 0,
            keep: |run, place| run.keep(place),
        }))
    }

    /// @brief Does the same with a campaign that goes on.
    ///
    /// @param checkpoints When, and what it is about.
    ///
    /// @param restored The campaign.
    ///
    /// @return What it needs, or `None` if it is not written down any more.
    pub(super) fn go_on(checkpoints: &Checkpoints, restored: &Restored) -> Option<Self> {
        checkpoints.every.map(|every| Self {
            every,
            subject: checkpoints.subject,
            last: None,
            resumes: restored.head.resumes.saturating_add(1),
            queue: restored.queue,
            findings: restored.findings,
            keep: |run, place| run.keep(place),
        })
    }
}

impl<X, C, F, B, S, G, V, K, T> Run<'_, X, C, F, B, S, G, V, K, T>
where
    X: Executor,
    C: Corpus,
    F: crate::FindingSink,
    V: EventSink,
{
    /// @brief Writes the campaign down, if it is written down at all.
    ///
    /// @param place Where it is.
    ///
    /// @return Nothing.
    ///
    /// @retval `Err(CampaignError::Checkpoint { .. })` It cannot be stored.
    pub(super) fn checkpoint(&mut self, place: &Place) -> Result<(), PortsError<X, C, F>> {
        let Some(keep) = self.keeping.as_ref().map(|keeping| keeping.keep) else {
            return Ok(());
        };
        keep(self, place)?;
        if let Some(keeping) = &mut self.keeping {
            keeping.last = Some(self.executions);
        }
        Ok(())
    }

    /// @brief Tells whether the campaign has to be written down before the next execution.
    ///
    /// @return Whether it is time.
    pub(super) fn is_due(&self) -> bool {
        self.keeping.as_ref().is_some_and(|keeping| {
            let since = |last| self.executions.saturating_sub(last);
            keeping
                .last
                .is_none_or(|last| since(last) >= keeping.every.get())
        })
    }

    /// @brief Lets the campaign be written down before the next execution.
    pub(super) fn make_due(&mut self) {
        if let Some(keeping) = &mut self.keeping {
            keeping.last = None;
        }
    }

    /// @brief Takes note of an entry that was added to the queue: the working buffer.
    pub(super) fn note_entry(&mut self) {
        if let Some(keeping) = &mut self.keeping {
            keeping.queue.write_piece(&self.input);
        }
    }

    /// @brief Takes note of a finding that was saved: the working buffer.
    ///
    /// @param kind Its kind.
    pub(super) fn note_finding(&mut self, kind: FindingKind) {
        if let Some(keeping) = &mut self.keeping {
            let hash = hash_of_finding(kind, &self.input);
            keeping.findings = keeping.findings.wrapping_add(hash);
        }
    }

    /// @brief Puts a campaign that was read into this one, which has done nothing.
    ///
    /// @param restored The campaign. Its place is not looked at.
    ///
    /// @return Its place.
    pub(super) fn take(&mut self, restored: Restored) -> Place {
        let Restored {
            head,
            slow,
            limited,
            slowest,
            reproducibility,
            last_progress,
            deadline,
            doubts,
            trimmed,
            cycle,
            cycle_parents,
            stale,
            parents,
            lives,
            unstable,
            queue: _,
            findings: _,
            policy,
            selection,
            mutation,
            turn,
            entering,
            place,
        } = restored;
        self.executions = head.executions;
        self.earlier = head.elapsed;
        self.seeds = head.seeds;
        self.slow = slow;
        self.limited = limited;
        self.slowest = slowest;
        self.reproducibility = reproducibility;
        self.last_progress = last_progress;
        self.deadline = deadline;
        self.trimmed = trimmed;
        self.cycle = cycle;
        self.cycle_parents = cycle_parents;
        self.stale = stale;
        self.parents = parents;
        self.lives = lives;
        self.unstable = unstable;
        self.policy = policy;
        self.selection = selection;
        self.mutation = mutation;
        self.turn = turn;
        if let Some(entering) = entering {
            self.parent = entering.parent;
            self.ops = entering.ops;
            self.kept.clone_from(&entering.bytes);
            self.input = entering.bytes;
            self.first = entering.first;
            self.changed = entering.changed;
            self.quickest = entering.quickest;
        }
        self.ports.executor.resume_from(doubts);
        if let Some(deadline) = deadline {
            self.ports.executor.set_timeout(deadline);
        }
        place
    }
}

impl<X, C, F, B, S, G, V, K, T> Run<'_, X, C, F, B, S, G, V, K, T>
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
    /// @brief Makes a memento and stores it.
    ///
    /// @param place Where the campaign is.
    ///
    /// @return Nothing.
    ///
    /// @retval `Err(CampaignError::Checkpoint { .. })` It cannot be stored.
    fn keep(&mut self, place: &Place) -> Result<(), PortsError<X, C, F>> {
        // The log first: what the memento says of it has to be there.
        let log_len = self.ports.events.position().unwrap_or(0);
        let Some(keeping) = &self.keeping else {
            return Ok(());
        };
        let head = Head {
            subject: keeping.subject,
            resumes: keeping.resumes,
            budget: self.config.budget,
            executions: self.executions,
            elapsed: self.elapsed(),
            map_len: self.map_len,
            seeds: self.seeds,
            entries: self.ports.corpus.entry_count(),
            findings: self.policy.counts(),
            log_len,
        };
        let mut campaign = Writer::default();
        self.write(&mut campaign, keeping.queue, keeping.findings);
        self.write_place(&mut campaign, place);
        let part = |port: &dyn Fn(&mut Writer)| {
            let mut writer = Writer::default();
            port(&mut writer);
            writer.into_bytes()
        };
        let Ports {
            feedback,
            scheduler,
            stages,
            ..
        } = &*self.ports;
        let memento = Memento {
            head,
            campaign: campaign.into_bytes(),
            feedback: part(&|to| feedback.save(to)),
            scheduler: part(&|to| scheduler.save(to)),
            stages: part(&|to| stages.save(to)),
        };
        let execution = self.executions;
        self.ports
            .findings
            .checkpoint(&memento.encode())
            .map_err(|source| CampaignError::Checkpoint { execution, source })
    }

    /// @brief Writes everything but the place.
    ///
    /// @param to Where it goes.
    ///
    /// @param queue The hash of the queue.
    ///
    /// @param findings The sum of the hashes of the findings.
    fn write(&self, to: &mut Writer, queue: Fnv, findings: u64) {
        let nanos = |time: Duration| u64::try_from(time.as_nanos()).unwrap_or(u64::MAX);
        to.number(self.slow);
        to.number(self.limited);
        to.option(self.slowest.map(nanos));
        to.option(match self.reproducibility {
            Reproducibility::Kept => None,
            Reproducibility::Lost { execution } => Some(execution),
        });
        to.time(self.last_progress);
        to.option(self.deadline.map(nanos));
        let doubts = self.ports.executor.doubts();
        to.number(doubts.confirmations);
        to.number(doubts.suspicious);
        to.number(doubts.incomplete_sweeps);
        to.number(self.trimmed.executions);
        to.number(self.trimmed.entries);
        to.number(self.trimmed.bytes);
        to.number(self.cycle);
        to.size(self.cycle_parents);
        to.flag(self.stale);
        to.size(self.parents.len());
        for (entry, life) in self.parents.iter().zip(&self.lives) {
            to.number(entry.number().into());
            to.number(life.depth.into());
            to.number(life.turns);
        }
        to.map(self.unstable.marks());
        to.number(queue.number());
        to.number(findings);
        for rng in [&self.selection, &self.mutation] {
            for word in rng.state() {
                to.number(word);
            }
        }
        to.flag(self.turn.is_some());
        if let Some((turn, depth)) = &self.turn {
            to.number(turn.entry.number().into());
            to.number(turn.earlier);
            to.number(turn.energy.get().into());
            to.flag(turn.stale);
            to.number((*depth).into());
        }
    }

    /// @brief Writes the place, and the input that enters there.
    ///
    /// @param to Where it goes.
    ///
    /// @param place The place.
    fn write_place(&self, to: &mut Writer, place: &Place) {
        match place {
            Place::Seed { next } => {
                to.number(0);
                to.number((*next).into());
            }
            Place::Between => to.number(1),
            Place::Turn => to.number(2),
            Place::Calibrating { newcomer, runs } => {
                to.number(3);
                self.write_entering(to, newcomer, &self.input);
                to.number((*runs).into());
            }
            Place::Trimming {
                newcomer,
                calibration,
                progress,
            } => {
                to.number(4);
                self.write_entering(to, newcomer, &self.kept);
                to.number(calibration.execution);
                to.number(calibration.runs.into());
                to.size(calibration.reached);
                to.size(calibration.unstable);
                to.size(calibration.positions);
                to.number(progress.executions.into());
                to.size(progress.before);
                let (size, end) = progress.blocks.place();
                to.number(size.into());
                to.number(end.into());
            }
        }
    }

    /// @brief Writes an input that enters.
    ///
    /// @param to Where it goes.
    ///
    /// @param newcomer What is known about it.
    ///
    /// @param bytes Its bytes.
    fn write_entering(&self, to: &mut Writer, newcomer: &Newcomer, bytes: &[u8]) {
        to.flag(newcomer.seed.is_some());
        if let Some(seed) = newcomer.seed {
            to.number(seed.number().into());
        }
        to.number(newcomer.depth.into());
        to.number(newcomer.execution);
        to.number(match newcomer.novelty {
            Novelty::Nothing => 0,
            Novelty::NewBucket => 1,
            Novelty::NewPosition => 2,
        });
        to.size(newcomer.positions);
        to.number(self.parent.number().into());
        to.bytes(encode(&self.lineage()).as_bytes());
        to.bytes(bytes);
        to.map(self.first.bits());
        to.map(self.changed.marks());
        to.time(self.quickest);
    }
}
