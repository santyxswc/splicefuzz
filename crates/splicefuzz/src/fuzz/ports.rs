/*
 * @file ports.rs
 * @brief The small ports that a campaign needs next to the ones of other crates.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

//! @brief The small ports that a campaign needs next to the ones of other crates.

use std::fs::File;
use std::num::NonZeroU32;
use std::time::{Duration, Instant};

use splicefuzz_engine::{Clock, Event, EventSink, StopSignal};
use splicefuzz_monitor::JsonLines;
use splicefuzz_os::signal::StopRequest;
use splicefuzz_store::Skipped;

use super::ExecutorKind;
use crate::Error;
use crate::sandbox::SandboxReport;

/// @brief Ends a campaign when this process gets a SIGINT or a SIGTERM.
///
/// The execution that is running ends first, at the latest at its deadline. A
/// second signal of the same kind ends the process at once.
#[derive(Debug, Clone, Copy)]
pub struct StopOnSignal(StopRequest);

impl StopOnSignal {
    /// @brief Replaces what the two signals do in this process.
    ///
    /// @return The port for [`fuzz`](crate::fuzz()).
    ///
    /// @retval `Err(Error::Signals(_))` The system refused.
    ///
    /// @warning It is for a program. A library that calls it takes the signals
    /// from whoever uses it.
    pub fn install() -> Result<Self, Error> {
        StopRequest::install().map(Self).map_err(Error::Signals)
    }
}

impl StopSignal for StopOnSignal {
    /// @brief Tells whether one of the signals arrived.
    ///
    /// @return Whether it did.
    fn is_requested(&self) -> bool {
        self.0.is_requested()
    }
}

/// @brief The time since it was started.
#[derive(Debug)]
pub struct Stopwatch(Instant);

impl Stopwatch {
    /// @brief Starts to count.
    ///
    /// @return The clock.
    pub fn start() -> Self {
        Self(Instant::now())
    }
}

impl Clock for Stopwatch {
    /// @brief Reads the clock.
    ///
    /// @return The time since [`Stopwatch::start`].
    fn elapsed(&self) -> Duration {
        self.0.elapsed()
    }
}

/// @brief Is told what happens in a campaign.
pub trait Watcher: EventSink {
    /// @brief Is told how the inputs are run, before the first event.
    ///
    /// @param _executor The executor that was chosen.
    fn chosen(&mut self, _executor: ExecutorKind) {}

    /// @brief Receives where the target runs, before the first input.
    ///
    /// @param _sandbox What is in place, and what is not.
    fn confined(&mut self, _sandbox: &SandboxReport) {}

    /// @brief Is told about a problem that should be solved before the campaign goes
    /// on for long. It comes before the first event, and is not in the report.
    ///
    /// @param _problem One sentence, in printable ASCII.
    fn warned(&mut self, _problem: &str) {}
}

impl Watcher for () {}

/// @brief The log of a campaign: the events of the engine, and the files that
/// are not used as seeds.
#[derive(Debug)]
pub struct Log {
    /// @brief Writes the lines.
    pub lines: JsonLines<File>,
    /// @brief The files. They were found before the campaign, and are written
    /// after its first event, which has the seed.
    pub skipped: Vec<Skipped>,
    /// @brief How the inputs are run.
    pub executor: ExecutorKind,
    /// @brief Most inputs of one process, if it runs many.
    pub iterations: Option<NonZeroU32>,
}

impl EventSink for Log {
    /// @brief Writes an event.
    ///
    /// @param event The event.
    fn emit(&mut self, event: &Event) {
        self.lines.emit(event);
        if matches!(event, Event::Started { .. } | Event::Resumed { .. }) {
            self.lines
                .executor_chosen(self.executor.name(), self.iterations);
            for Skipped { name, reason } in &self.skipped {
                self.lines.seed_skipped(name.as_bytes(), reason);
            }
        }
    }

    /// @brief Waits until the lines are on the disk, and counts their bytes.
    ///
    /// @return How many there are. A disk that refuses is not an error here: the log is
    /// then shorter than the checkpoint says after a power failure, and the campaign does
    /// not go on.
    fn position(&mut self) -> Option<u64> {
        let _ = self.lines.writer().sync_data();
        self.lines.position()
    }
}
