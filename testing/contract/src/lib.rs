/*
 * @file lib.rs
 * @brief Tests that every implementation of a port has to pass.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

//! @brief Tests that every implementation of a port has to pass.
//!
//! Executors can replace each other only if a crash, a timeout and "the input"
//! mean the same in all of them. The type system does not say that, so it is
//! said here, as cases that take any executor:
//!
//! * [`table()`] is the behaviour of one target as data: for each input, the
//!   verdict and the diagnostics. `testing/programs/contract.c` implements it.
//! * A [`Subject`] obtains the executors to test.
//! * [`check`] runs every case and gives a [`Report`]. A case that needs a real
//!   process is skipped for a subject without processes, and the report says so.
//!
//! The points of the contract are the variants of [`Point`].
//!
//! [`ports`] does the same for the other two ports that have more than one
//! implementation: the corpus and the sink of findings.

mod battery;
pub mod ports;
mod processes;
mod report;
mod table;

use std::time::Duration;

use splicefuzz_engine::Executor;

pub use battery::{TOLERANCE, check, comparisons};
pub use processes::marked;
pub use report::{Breach, Broken, Case, Outcome, Point, Report};
pub use table::{Row, UNKNOWN, table};

/// @brief What an executor is asked to run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Program {
    /// @brief The target of the contract.
    Contract,
    /// @brief A program that does not exist.
    Missing,
}

/// @brief The limits of an executor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// @brief The longest input that it is tested with: the most it accepts, or
    /// the most that a campaign gives it if it has no limit of its own.
    pub input: usize,
    /// @brief Most bytes of diagnostics that it keeps.
    ///
    /// @invariant It is less than `input` by more than two blocks of 4096 bytes,
    /// so that an input can ask for more than fits.
    pub diagnostics: usize,
    /// @brief Most bytes of a file that the target writes, or `None` if the executor
    /// does not limit it. Then the cases about it are not in the table.
    ///
    /// @invariant It is more than `diagnostics` and less than 4 MiB.
    pub file_size: Option<u64>,
}

/// @brief The processes of an executor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Processes {
    /// @brief It runs none, for this reason. The cases about them are skipped.
    None(&'static str),
    /// @brief Every process of the target has this text as one of its arguments,
    /// and no other process of the system has it.
    Marked(String),
}

/// @brief Obtains the executors to test.
pub trait Subject {
    /// @brief The executor.
    type Executor: Executor;

    /// @brief Creates an executor.
    ///
    /// @param program What it runs.
    ///
    /// @param deadline How long an execution may take.
    ///
    /// @return The executor.
    ///
    /// @retval `Err(_)` The target could not be started, if the executor starts
    /// it this early.
    fn executor(
        &self,
        program: Program,
        deadline: Duration,
    ) -> Result<Self::Executor, <Self::Executor as Executor>::Error>;

    /// @brief Tells the limits of every executor that it creates.
    ///
    /// @return The limits.
    fn limits(&self) -> Limits;

    /// @brief Tells how to find the processes of the target.
    ///
    /// @return The way, or why there are none.
    fn processes(&self) -> Processes;

    /// @brief Tells which processes of an executor stay alive on purpose between
    /// two inputs, such as a forkserver.
    ///
    /// @param _executor The executor.
    ///
    /// @return Their PIDs. None, for an executor that starts a process for each
    /// input.
    fn residents(&self, _executor: &Self::Executor) -> Vec<u32> {
        Vec::new()
    }

    /// @brief Reads the clock with which the executor is measured from outside.
    ///
    /// @return The time since a fixed moment.
    fn now(&self) -> Duration;
}
