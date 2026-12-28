/*
 * @file triage.rs
 * @brief The use case that runs saved findings again and puts them in groups.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.7.0
 * @copyright Apache-2.0
 */

//! @brief The use case that runs saved findings again and puts them in groups.

use core::time::Duration;

use splicefuzz_core::Verdict;
use splicefuzz_triage::{Added, Diagnosis, Limits, SignaturePolicy, TriageLimits, TriageReport};

use crate::{Executor, Reproduction, repro};

/// @brief What an input is known for: what it did when it was saved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Known {
    /// @brief A signal ended the target. Which one does not matter: the same bug can end
    /// another build of the target with another signal.
    Crash,
    /// @brief The target did not end in time.
    Hang,
}

impl Known {
    /// @brief Tells whether a run did it again.
    ///
    /// @param verdict How the run ended.
    ///
    /// @return Whether it did.
    const fn is_again(self, verdict: Verdict) -> bool {
        matches!(
            (self, verdict),
            (Self::Crash, Verdict::Crashed { .. }) | (Self::Hang, Verdict::TimedOut)
        )
    }
}

/// @brief A saved finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Case<'a> {
    /// @brief Its name for the report. It can hold anything.
    pub name: &'a [u8],
    /// @brief The input.
    pub input: &'a [u8],
    /// @brief What it is known for.
    pub known: Known,
    /// @brief How long the run may take.
    pub deadline: Duration,
}

/// @brief What came out of a case.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Triaged {
    /// @brief The run.
    pub run: Reproduction,
    /// @brief Where the report has it.
    pub added: Added,
}

/// @brief Runs saved findings again, and keeps the report about them.
///
/// Each case is a step of its own. Between two of them, whoever goes through the cases
/// can ask its executor about the last run, and store it, so nothing has to be kept in
/// memory but the report.
///
/// @example
///
/// ```
/// # use core::convert::Infallible;
/// # use splicefuzz_core::coverage::{Raw, Trace};
/// # use splicefuzz_core::{Signal, Verdict};
/// # use splicefuzz_engine::{Execution, Executor};
/// use core::time::Duration;
/// use splicefuzz_engine::{Case, Known, Triage};
/// use splicefuzz_triage::{Added, SignaturePolicy, TriageLimits};
///
/// # struct Crashes;
/// # impl Executor for Crashes {
/// #     type Error = Infallible;
/// #     fn map_len(&self) -> usize { 0 }
/// #     fn run(&mut self, _: &[u8], _: &mut Trace<Raw>) -> Result<Execution, Infallible> {
/// #         let verdict = Verdict::Crashed { signal: Signal::new(11).unwrap() };
/// #         Ok(Execution::firm(verdict, Duration::ZERO))
/// #     }
/// #     fn diagnostics(&self) -> &[u8] { b"" }
/// # }
/// # let mut executor = Crashes;
/// let mut triage = Triage::new(b"parser", SignaturePolicy::default(), TriageLimits::default());
/// let case = Case {
///     name: b"crashes/id:000000,sig:11",
///     input: b"!",
///     known: Known::Crash,
///     deadline: Duration::from_secs(5),
/// };
/// let first = triage.run(&mut executor, &case)?;
/// assert!(first.is_some_and(|it| it.added == Added::NewGroup));
/// assert_eq!(triage.report().groups().len(), 1);
/// # Ok::<(), Infallible>(())
/// ```
#[derive(Debug, Clone)]
pub struct Triage {
    /// @brief What is known.
    report: TriageReport,
}

impl Triage {
    /// @brief Starts a triage.
    ///
    /// @param target The name of the target, for the report.
    ///
    /// @param policy How the signatures are made.
    ///
    /// @param limits How much the report holds.
    ///
    /// @return A triage without cases.
    #[must_use]
    pub fn new(target: &[u8], policy: SignaturePolicy, limits: TriageLimits) -> Self {
        Self {
            report: TriageReport::new(target, policy, limits),
        }
    }

    /// @brief Runs a case once, and adds what happened to the report.
    ///
    /// An input that does something else than what it is known for is not a finding of
    /// the report, also if it is a crash: it is listed with how it ended.
    ///
    /// @param executor Runs the target. It should start a new process for each input.
    ///
    /// @param case The case.
    ///
    /// @return The run, and where the report has it. `None` if the report is full: the
    /// case is counted and not run.
    ///
    /// @retval `Err(_)` The execution did not take place. It is the error of the
    /// executor, unchanged, and the report is as it was.
    pub fn run<E: Executor>(
        &mut self,
        executor: &mut E,
        case: &Case<'_>,
    ) -> Result<Option<Triaged>, E::Error> {
        if self.report.is_full() {
            self.report.omit(1);
            return Ok(None);
        }
        executor.set_timeout(case.deadline);
        let run = repro(executor, case.input, &Limits::default())?;
        let diagnosis = Diagnosis {
            verdict: run.verdict,
            report: run.report.clone(),
        };
        let added = if case.known.is_again(run.verdict) {
            self.report.add(case.name, &diagnosis)
        } else {
            self.report.add_not_reproduced(case.name, &diagnosis)
        };
        // There was room for it, so it was added.
        Ok(added.ok().map(|added| Triaged { run, added }))
    }

    /// @brief Adds an input that is not run.
    ///
    /// @param name Its name.
    ///
    /// @param reason Why.
    pub fn leave_out(&mut self, name: &[u8], reason: &str) {
        if self.report.add_not_run(name, reason).is_err() {
            self.report.omit(1);
        }
    }

    /// @brief Counts inputs that nobody looks at.
    ///
    /// @param count How many.
    pub fn omit(&mut self, count: u64) {
        self.report.omit(count);
    }

    /// @brief Gives the report about the cases up to now.
    ///
    /// @return The report.
    #[must_use]
    pub const fn report(&self) -> &TriageReport {
        &self.report
    }

    /// @brief Ends the triage.
    ///
    /// @return The report.
    #[must_use]
    pub fn into_report(self) -> TriageReport {
        self.report
    }
}
