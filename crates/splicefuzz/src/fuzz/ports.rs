/*
 * @file ports.rs
 * @brief The small ports that a campaign needs next to the ones of other crates.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

//! @brief The small ports that a campaign needs next to the ones of other crates.

use std::io::Write;
use std::time::{Duration, Instant};

use splicefuzz_core::coverage::{Raw, Trace};
use splicefuzz_engine::{Clock, Event, EventSink, Execution, Executor, StopSignal};
use splicefuzz_exec::{ExecError, ForkExec, TargetGuards};
use splicefuzz_monitor::JsonLines;
use splicefuzz_os::signal::StopRequest;
use splicefuzz_store::Skipped;

use crate::Error;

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

/// @brief An executor that remembers whether it left processes behind.
///
/// The engine knows nothing about processes, and [`ForkExec`] only tells about
/// its last execution.
#[derive(Debug)]
pub struct Swept {
    /// @brief The executor.
    executor: ForkExec,
    /// @brief Executions after which some process could not be ended.
    pub incomplete: u64,
    /// @brief Whether nothing was left after the last one. The sweep of an
    /// execution also takes what the ones before it left.
    pub last_complete: bool,
}

impl Swept {
    /// @brief Wraps an executor that has run nothing.
    ///
    /// @param executor The executor.
    ///
    /// @return The same, with the counts.
    pub fn new(executor: ForkExec) -> Self {
        Self {
            executor,
            incomplete: 0,
            last_complete: true,
        }
    }

    /// @brief Asks the executor about the guards of the target.
    ///
    /// @return What is known, or `None` if the campaign is blind.
    pub fn guards(&self) -> Option<TargetGuards> {
        self.executor.guards()
    }

    /// @brief Counts what one execution left.
    ///
    /// @param complete Whether nothing was.
    fn count(&mut self, complete: bool) {
        self.last_complete = complete;
        if !complete {
            self.incomplete = self.incomplete.saturating_add(1);
        }
    }
}

impl Executor for Swept {
    type Error = ExecError;

    /// @brief Asks the executor.
    ///
    /// @return How many positions it reports.
    fn map_len(&self) -> usize {
        self.executor.map_len()
    }

    /// @brief Runs the target, and looks at what it left.
    ///
    /// @param input The input.
    ///
    /// @param\[out\] trace Receives what the executor gives.
    ///
    /// @return What the executor gives.
    fn run(&mut self, input: &[u8], trace: &mut Trace<Raw>) -> Result<Execution, ExecError> {
        let execution = self.executor.run(input, trace)?;
        let complete = self
            .executor
            .last_sweep()
            .is_some_and(|sweep| sweep.complete);
        self.count(complete);
        Ok(execution)
    }

    /// @brief Gives what the target wrote to its standard error.
    ///
    /// @return The bytes.
    fn diagnostics(&self) -> &[u8] {
        self.executor.diagnostics()
    }
}

/// @brief The log of a campaign: the events of the engine, and the files that
/// are not used as seeds.
#[derive(Debug)]
pub struct Log<W> {
    /// @brief Writes the lines.
    pub lines: JsonLines<W>,
    /// @brief The files. They were found before the campaign, and are written
    /// after its first event, which has the seed.
    pub skipped: Vec<Skipped>,
}

impl<W: Write> EventSink for Log<W> {
    /// @brief Writes an event.
    ///
    /// @param event The event.
    fn emit(&mut self, event: &Event) {
        self.lines.emit(event);
        if matches!(event, Event::Started { .. }) {
            for Skipped { name, reason } in &self.skipped {
                self.lines.seed_skipped(name.as_bytes(), reason);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use splicefuzz_exec::{Settings, TargetCommand};

    use super::*;

    #[test]
    fn a_sweep_that_did_not_finish_is_counted_until_the_end() {
        let command = TargetCommand {
            program: "/nonexistent".into(),
            args: Vec::new(),
        };
        let executor = ForkExec::new(command, Settings::default()).unwrap();
        let mut swept = Swept::new(executor);
        assert!(swept.last_complete);
        for (complete, incomplete) in [(true, 0), (false, 1), (false, 2), (true, 2)] {
            swept.count(complete);
            assert_eq!(
                (swept.last_complete, swept.incomplete),
                (complete, incomplete)
            );
        }
    }
}
