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
use splicefuzz_core::coverage::Trace;
use splicefuzz_triage::{AsanReport, Limits, ParseError, parse_asan};

use crate::{Execution, Executor};

/// @brief What the diagnostics of the target have of an AddressSanitizer
/// report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReportOutcome {
    /// @brief No report. Those of other sanitizers do not count.
    None,
    /// @brief A report. It is what the target wrote, and not what happened.
    Asan(AsanReport),
    /// @brief The beginning of a report that cannot be read.
    Malformed(ParseError),
}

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
    /// With the options that the fuzzer sets, a process that AddressSanitizer
    /// stops ends by a signal. If the target completed and there is a report,
    /// even a malformed one, the options did not take effect, or the target
    /// wrote the text itself.
    ///
    /// @return Whether the verdict cannot be taken to mean that there is no bug.
    #[must_use]
    pub fn is_contradictory(&self) -> bool {
        matches!(self.verdict, Verdict::Completed { .. }) && self.report != ReportOutcome::None
    }
}

/// @brief Runs the target once and looks for an AddressSanitizer report.
///
/// The report is looked for whatever the verdict is. See
/// [`Reproduction::is_contradictory`]. What the execution reached is not looked at.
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
    let Execution {
        verdict, elapsed, ..
    } = executor.run(input, &mut Trace::new())?;
    let diagnostics = executor.diagnostics().to_vec();
    let report = match parse_asan(&diagnostics, limits) {
        Ok(report) => ReportOutcome::Asan(report),
        Err(ParseError::NoReport) => ReportOutcome::None,
        Err(error) => ReportOutcome::Malformed(error),
    };
    Ok(Reproduction {
        verdict,
        elapsed,
        report,
        diagnostics,
    })
}
