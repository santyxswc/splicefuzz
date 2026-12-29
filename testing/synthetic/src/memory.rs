/*
 * @file memory.rs
 * @brief The other ports of a campaign, in memory.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

//! @brief The other ports of a campaign, in memory.

use std::cell::Cell;
use std::rc::Rc;
use std::time::Duration;

use splicefuzz_core::lineage::{EntryId, Lineage};
use splicefuzz_engine::{
    CheckpointSink, Clock, Corpus, Event, EventSink, Finding, FindingKind, FindingSink, StopSignal,
    Summary,
};

use crate::{Calls, Injected};
use splicefuzz_contract::ports::{Inspect, Seen};

/// @brief A corpus in memory that remembers what was read and what was added.
#[derive(Debug, Clone, Default)]
pub struct MemoryCorpus {
    /// @brief The entries, in the order of their identifiers.
    entries: Vec<Vec<u8>>,
    /// @brief Every read that succeeded, in order.
    pub reads: Vec<EntryId>,
    /// @brief Where each entry that was added comes from, in order.
    pub added: Vec<Lineage>,
    /// @brief The reads so far.
    calls: Calls,
    /// @brief The additions so far.
    additions: Calls,
}

impl MemoryCorpus {
    /// @brief Creates a corpus.
    ///
    /// @param entries The bytes of each entry.
    ///
    /// @return The corpus.
    pub fn new(entries: impl IntoIterator<Item = impl Into<Vec<u8>>>) -> Self {
        Self {
            entries: entries.into_iter().map(Into::into).collect(),
            ..Self::default()
        }
    }

    /// @brief Makes one read fail.
    ///
    /// @param call Its number, from 1.
    ///
    /// @return The corpus.
    #[must_use]
    pub fn fails_at(mut self, call: u64) -> Self {
        self.calls.failing = Some(call);
        self
    }

    /// @brief Makes one addition fail.
    ///
    /// @param call Its number, from 1.
    ///
    /// @return The corpus.
    #[must_use]
    pub fn fails_to_add_at(mut self, call: u64) -> Self {
        self.additions.failing = Some(call);
        self
    }

    /// @brief Gives the bytes of an entry.
    ///
    /// @param entry The entry.
    ///
    /// @return Its bytes.
    ///
    /// # Panics
    ///
    /// There is no such entry.
    #[must_use]
    pub fn bytes(&self, entry: EntryId) -> &[u8] {
        let index = usize::try_from(entry.number()).expect("an index of 32 bits fits");
        &self.entries[index]
    }
}

impl Corpus for MemoryCorpus {
    type Error = Injected;

    /// @brief Counts the entries.
    ///
    /// @return How many there are.
    fn entry_count(&self) -> u32 {
        u32::try_from(self.entries.len()).expect("a test has less than 2^32 entries")
    }

    /// @brief Copies an entry and remembers that it was read.
    ///
    /// @param entry The entry.
    ///
    /// @param\[out\] input Receives its bytes.
    ///
    /// @return Nothing.
    ///
    /// @retval `Err(Injected)` It is the read that has to fail. Half of the entry
    /// was copied, as when a file cannot be read to its end.
    fn read(&mut self, entry: EntryId, input: &mut Vec<u8>) -> Result<(), Injected> {
        assert_eq!(*input, [], "the port promises an empty buffer");
        let bytes = self.bytes(entry);
        let half = bytes.len() / 2;
        input.extend_from_slice(&bytes[..half]);
        self.calls.next()?;
        input.extend_from_slice(&self.bytes(entry)[half..]);
        self.reads.push(entry);
        Ok(())
    }

    /// @brief Copies an input after the last entry.
    ///
    /// @param input The input.
    ///
    /// @param lineage Where it comes from.
    ///
    /// @return Its identifier.
    ///
    /// @retval `Err(Injected)` It is the addition that has to fail. Nothing was
    /// kept.
    fn add(&mut self, input: &[u8], lineage: &Lineage) -> Result<EntryId, Injected> {
        self.additions.next()?;
        let entry = EntryId::new(self.entry_count());
        self.entries.push(input.to_vec());
        self.added.push(lineage.clone());
        Ok(entry)
    }
}

/// @brief A [`Finding`] that owns what it has.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SavedFinding {
    /// @brief How the execution ended.
    pub kind: FindingKind,
    /// @brief The number of the execution.
    pub execution: u64,
    /// @brief The input.
    pub input: Vec<u8>,
    /// @brief Where it comes from.
    pub lineage: Lineage,
    /// @brief What the target wrote.
    pub diagnostics: Vec<u8>,
    /// @brief What the process that crashed had run before.
    pub earlier: Vec<Vec<u8>>,
}

/// @brief Keeps the findings in memory.
#[derive(Debug, Clone, Default)]
pub struct MemoryFindings {
    /// @brief The findings, in the order in which they were recorded.
    pub saved: Vec<SavedFinding>,
    /// @brief Every memento that was stored, in order.
    pub mementos: Vec<Vec<u8>>,
    /// @brief The calls so far.
    calls: Calls,
    /// @brief The mementos so far.
    stores: Calls,
}

impl MemoryFindings {
    /// @brief Makes one call fail.
    ///
    /// @param call Its number, from 1.
    ///
    /// @return The sink.
    #[must_use]
    pub fn fails_at(mut self, call: u64) -> Self {
        self.calls.failing = Some(call);
        self
    }

    /// @brief Makes the storing of one memento fail.
    ///
    /// @param call Its number, from 1.
    ///
    /// @return The sink.
    #[must_use]
    pub fn fails_to_store_at(mut self, call: u64) -> Self {
        self.stores.failing = Some(call);
        self
    }
}

impl CheckpointSink for MemoryFindings {
    /// @brief Keeps the memento, and those before it too.
    ///
    /// @param memento Its bytes.
    ///
    /// @return Nothing.
    ///
    /// @retval `Err(Injected)` It is the one that has to fail. Nothing was kept.
    fn checkpoint(&mut self, memento: &[u8]) -> Result<(), Injected> {
        self.stores.next()?;
        self.mementos.push(memento.to_vec());
        Ok(())
    }
}

impl FindingSink for MemoryFindings {
    type Error = Injected;

    /// @brief Copies the finding.
    ///
    /// @param finding The finding.
    ///
    /// @return Nothing.
    ///
    /// @retval `Err(Injected)` It is the call that has to fail. Nothing was kept.
    fn record(&mut self, finding: &Finding<'_>) -> Result<(), Injected> {
        self.calls.next()?;
        self.saved.push(SavedFinding {
            kind: finding.kind,
            execution: finding.execution,
            input: finding.input.to_vec(),
            lineage: finding.lineage.clone(),
            diagnostics: finding.diagnostics.to_vec(),
            earlier: finding.earlier.to_vec(),
        });
        Ok(())
    }
}

impl Inspect for MemoryFindings {
    /// @brief Copies what was saved, without the numbers of the executions.
    ///
    /// @return The crashes, the timeouts, and the crashes that were not
    /// reproduced.
    fn seen(&self) -> Vec<Seen> {
        let mut seen: Vec<Seen> = self
            .saved
            .iter()
            .map(|found| Seen {
                kind: found.kind,
                input: found.input.clone(),
                lineage: found.lineage.clone(),
                diagnostics: found.diagnostics.clone(),
                earlier: found.earlier.clone(),
            })
            .collect();
        seen.sort_by_key(Seen::group);
        seen
    }

    /// @brief Makes the next call fail.
    ///
    /// @param _kind Not used: whatever it is for, it fails.
    fn break_next(&mut self, _kind: FindingKind) {
        self.calls.failing = Some(self.calls.count + 1);
    }
}

/// @brief Keeps every event.
#[derive(Debug, Clone, Default)]
pub struct Recorder {
    /// @brief The events, in order.
    pub events: Vec<Event>,
}

impl EventSink for Recorder {
    /// @brief Copies the event.
    ///
    /// @param event The event.
    fn emit(&mut self, event: &Event) {
        self.events.push(event.clone());
    }

    /// @brief Says how many events there are, as if each one were a byte.
    ///
    /// @return The number.
    fn position(&mut self) -> Option<u64> {
        u64::try_from(self.events.len()).ok()
    }
}

/// @brief Sets every time to zero, to compare the events of two campaigns.
///
/// @param events The events.
///
/// @return The same events without what the clock said.
#[must_use]
pub fn without_times(events: &[Event]) -> Vec<Event> {
    events
        .iter()
        .cloned()
        .map(|event| match event {
            Event::Progress {
                executions,
                findings,
                slow,
                limited,
                coverage,
                queue,
                elapsed: _,
            } => Event::Progress {
                executions,
                findings,
                slow,
                limited,
                coverage,
                queue,
                elapsed: Duration::ZERO,
            },
            Event::Finished(summary) => Event::Finished(Summary {
                elapsed: Duration::ZERO,
                ..summary
            }),
            Event::DeadlineChosen { .. } => Event::DeadlineChosen {
                slowest: Duration::ZERO,
                timeout: Duration::ZERO,
            },
            Event::Started { .. }
            | Event::Resumed { .. }
            | Event::SeedRun { .. }
            | Event::ReproducibilityLost { .. }
            | Event::EntryAdded { .. }
            | Event::Calibrated(_)
            | Event::EntryTrimmed(_)
            | Event::CycleStarted { .. }
            | Event::FindingRecorded { .. } => event,
        })
        .collect()
}

/// @brief A clock that moves only when it is told to. Its copies are the same
/// clock.
#[derive(Debug, Clone, Default)]
pub struct ManualClock {
    /// @brief What it shows.
    now: Rc<Cell<Duration>>,
}

impl ManualClock {
    /// @brief Moves the clock forward.
    ///
    /// @param by How much.
    pub fn advance(&self, by: Duration) {
        self.now.set(self.now.get() + by);
    }
}

impl Clock for ManualClock {
    /// @brief Reads the clock.
    ///
    /// @return How much it was advanced in all.
    fn elapsed(&self) -> Duration {
        self.now.get()
    }
}

/// @brief A request to stop that a test makes. Its copies are the same flag.
#[derive(Debug, Clone, Default)]
pub struct StopFlag {
    /// @brief Whether it was made.
    requested: Rc<Cell<bool>>,
}

impl StopFlag {
    /// @brief Requests the stop.
    pub fn request(&self) {
        self.requested.set(true);
    }
}

impl StopSignal for StopFlag {
    /// @brief Tells whether [`StopFlag::request`] was called.
    ///
    /// @return Whether it was.
    fn is_requested(&self) -> bool {
        self.requested.get()
    }
}
