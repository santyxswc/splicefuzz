/*
 * @file watched.rs
 * @brief An executor that remembers whether its target left processes behind.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.7.0
 * @copyright Apache-2.0
 */

//! @brief An executor that remembers whether its target left processes behind.

use splicefuzz_core::coverage::{Raw, Trace};
use splicefuzz_engine::{Execution, Executor};
use splicefuzz_exec::{ForkExec, ResourceLimits};

use crate::ExecError;

/// @brief The executor, and what it left behind in any of the runs.
pub(crate) struct Watched {
    /// @brief Runs the target.
    pub(crate) executor: ForkExec,
    /// @brief Whether some process could not be ended.
    pub(crate) left_behind: bool,
    /// @brief How much the target may use.
    pub(crate) limits: ResourceLimits,
    /// @brief The limit on memory, if a sanitizer said in the first run that it could
    /// not start under it.
    pub(crate) no_room: Option<u64>,
    /// @brief Whether there was a run.
    ran: bool,
}

impl Watched {
    /// @brief Starts to watch an executor.
    ///
    /// @param executor The executor.
    ///
    /// @param limits The limits that it was given.
    ///
    /// @return It, with nothing left behind.
    pub(crate) const fn new(executor: ForkExec, limits: ResourceLimits) -> Self {
        Self {
            executor,
            left_behind: false,
            limits,
            no_room: None,
            ran: false,
        }
    }
}

impl Executor for Watched {
    type Error = ExecError;

    /// @brief Counts the positions.
    ///
    /// @return How many there are.
    fn map_len(&self) -> usize {
        self.executor.map_len()
    }

    /// @brief Runs the target, and looks at what is left of it.
    ///
    /// @param input The input.
    ///
    /// @param\[out\] trace Receives what it reached.
    ///
    /// @return How it ended.
    fn run(&mut self, input: &[u8], trace: &mut Trace<Raw>) -> Result<Execution, ExecError> {
        let result = self.executor.run(input, trace);
        let sweep = self.executor.last_sweep();
        self.left_behind |= sweep.is_some_and(|sweep| !sweep.complete);
        if !self.ran {
            self.ran = true;
            self.no_room = self.limits.hides_sanitizer(self.executor.diagnostics());
        }
        result
    }

    /// @brief Gives what the target wrote.
    ///
    /// @return The bytes.
    fn diagnostics(&self) -> &[u8] {
        self.executor.diagnostics()
    }
}
