/*
 * @file repro.rs
 * @brief The use case that runs a target once and says what is known about it.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

//! @brief The use case that runs a target once and says what is known about it.

use alloc::vec::Vec;
use core::time::Duration;

use splicefuzz_core::Verdict;
use splicefuzz_core::coverage::{Raw, Trace};
use splicefuzz_triage::{Cause, Diagnosis, Limits, ReportOutcome, diagnose};

use crate::{Execution, Executor};

/// @brief What one execution of the target gave.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reproduction {
    /// @brief How it ended, as the operating system said.
    pub verdict: Verdict,
    /// @brief How long it took.
    pub elapsed: Duration,
    /// @brief The report of the sanitizer, if it wrote one.
    pub report: ReportOutcome,
    /// @brief What it wrote to its standard error, up to the limit of the
    /// executor.
    ///
    /// @warning The target chose these bytes. Escape them before they are shown.
    pub diagnostics: Vec<u8>,
}

impl Reproduction {
    /// @brief Tells whether the verdict and the report contradict each other.
    ///
    /// With the options that the fuzzer sets, a process that a sanitizer stops
    /// ends by a signal of its own. If the target completed or went over a limit, and
    /// there is a report, even a malformed one, the options did not take effect, or
    /// the target wrote the text itself.
    ///
    /// @return Whether the verdict cannot be taken to mean that there is no bug.
    #[must_use]
    pub fn is_contradictory(&self) -> bool {
        !self.verdict.is_finding() && self.report != ReportOutcome::None
    }

    /// @brief Says what ended the run.
    ///
    /// @return The cause, or `None` if the target completed or went over a limit.
    ///
    /// @see [`Cause::of`]
    #[must_use]
    pub fn cause(&self) -> Option<Cause<'_>> {
        Cause::of(self.verdict, &self.report)
    }
}

/// @brief Runs the target once and looks for the report of a sanitizer.
///
/// The report is looked for whatever the verdict is. See
/// [`Reproduction::is_contradictory`] and [`Reproduction::cause`]. What the execution reached is not looked at.
///
/// @param executor Runs the target.
///
/// @param input The input.
///
/// @param limits How much of a report is read and kept.
///
/// @return What is known about the execution.
///
/// @retval `Err(_)` The execution did not take place. It is the error of the
/// executor, unchanged.
pub fn repro<E: Executor>(
    executor: &mut E,
    input: &[u8],
    limits: &Limits,
) -> Result<Reproduction, E::Error> {
    let (elapsed, Diagnosis { verdict, report }) =
        observe(executor, input, limits, &mut Trace::new())?;
    Ok(Reproduction {
        verdict,
        elapsed,
        report,
        diagnostics: executor.diagnostics().to_vec(),
    })
}

/// @brief Runs the target once and says what happened, without a copy of what it wrote.
///
/// @param executor Runs the target.
///
/// @param input The input.
///
/// @param limits How much of a report is read and kept.
///
/// @param\[out\] trace Receives what the execution reached.
///
/// @return How long it took, and what happened.
///
/// @retval `Err(_)` The execution did not take place.
pub(crate) fn observe<E: Executor>(
    executor: &mut E,
    input: &[u8],
    limits: &Limits,
    trace: &mut Trace<Raw>,
) -> Result<(Duration, Diagnosis), E::Error> {
    let Execution {
        verdict, elapsed, ..
    } = executor.run(input, trace)?;
    Ok((elapsed, diagnose(verdict, executor.diagnostics(), limits)))
}
