/*
 * @file diagnosis.rs
 * @brief What happened in a run, from its verdict and what it wrote.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.7.0
 * @copyright Apache-2.0
 */

//! @brief What happened in a run, from its verdict and what it wrote.
//!
//! It is a chain. Each link looks for the report of one sanitizer and passes on if
//! there is none. The last link is the verdict, which always answers.

use splicefuzz_core::{Signal, Verdict};

use crate::{AsanReport, Limits, ParseError, Stack, UbsanReport, asan, ubsan};

/// @brief The signal with which a sanitizer ends a program: SIGABRT on Linux.
///
/// It does so with `abort_on_error=1`, which the executors of splicefuzz require.
pub const SANITIZER_SIGNAL: u8 = 6;

/// @brief What a text has of a report of a sanitizer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReportOutcome {
    /// @brief No report of a sanitizer that this crate reads.
    None,
    /// @brief A report of AddressSanitizer. It is what the target wrote, and not what
    /// happened.
    Asan(AsanReport),
    /// @brief A report of UndefinedBehaviorSanitizer. The same holds for it.
    Ubsan(UbsanReport),
    /// @brief The beginning of a report that cannot be read.
    Malformed(ParseError),
}

impl ReportOutcome {
    /// @brief Finds the stack of the error.
    ///
    /// @return The stack, or `None` if there is no report or it has none.
    #[must_use]
    pub fn error_stack(&self) -> Option<&Stack> {
        match self {
            Self::Asan(report) => report.error_stack(),
            Self::Ubsan(report) => report.error_stack(),
            Self::None | Self::Malformed(_) => None,
        }
    }

    /// @brief Gives the number of the process that the report names.
    ///
    /// @return The number. The report of a failed check of
    /// UndefinedBehaviorSanitizer has none.
    #[must_use]
    pub fn pid(&self) -> Option<u32> {
        match self {
            Self::Asan(report) => Some(report.pid),
            Self::Ubsan(report) => report.pid,
            Self::None | Self::Malformed(_) => None,
        }
    }

    /// @brief Tells how many reports of its sanitizer the text has.
    ///
    /// @return The number, or 0 without a report that can be read.
    #[must_use]
    pub fn reports_seen(&self) -> u32 {
        match self {
            Self::Asan(report) => report.reports_seen,
            Self::Ubsan(report) => report.reports_seen,
            Self::None | Self::Malformed(_) => 0,
        }
    }
}

/// @brief A link of the chain: finds the last report of one sanitizer.
///
/// It gives the line where the report starts, or 0 if there is none, and what it is.
type Link = fn(&[u8], &Limits) -> (usize, ReportOutcome);

/// @brief The sanitizers whose reports are read. Another one is another link.
const LINKS: [Link; 2] = [
    |text, limits| {
        let (line, report) = asan::parse_last(text, limits);
        (line, outcome(report.map(ReportOutcome::Asan)))
    },
    |text, limits| {
        let (line, report) = ubsan::parse_last(text, limits);
        (line, outcome(report.map(ReportOutcome::Ubsan)))
    },
];

/// @brief Turns the result of a parser into what is said about the text.
///
/// @param report The result.
///
/// @return The report, that there is none, or why it cannot be read.
fn outcome(report: Result<ReportOutcome, ParseError>) -> ReportOutcome {
    match report {
        Ok(report) => report,
        Err(ParseError::NoReport) => ReportOutcome::None,
        Err(error) => ReportOutcome::Malformed(error),
    }
}

/// @brief What a run left, read once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Diagnosis {
    /// @brief How the run ended, as the operating system said.
    pub verdict: Verdict,
    /// @brief The last report in what it wrote.
    pub report: ReportOutcome,
}

impl Diagnosis {
    /// @brief Says what ended the run.
    ///
    /// @return The cause, or `None` if the target completed.
    ///
    /// @see [`Cause::of`]
    #[must_use]
    pub fn cause(&self) -> Option<Cause<'_>> {
        Cause::of(self.verdict, &self.report)
    }
}

/// @brief What ended a run that is a finding. The list is closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cause<'a> {
    /// @brief An error that AddressSanitizer reported.
    Asan(&'a AsanReport),
    /// @brief An error that UndefinedBehaviorSanitizer reported.
    Ubsan(&'a UbsanReport),
    /// @brief A signal, without a report that explains it.
    Signal(Signal),
    /// @brief The deadline.
    Timeout,
}

impl<'a> Cause<'a> {
    /// @brief Decides between the verdict and the report.
    ///
    /// The verdict comes from the operating system and the report from the target, so a
    /// report is only believed if it fits: a sanitizer ends the program with
    /// [`SANITIZER_SIGNAL`]. A target that wrote a report and then ended by another
    /// signal, or reached the deadline, was not ended by a sanitizer.
    ///
    /// @param verdict How the run ended.
    ///
    /// @param report The last report in what it wrote.
    ///
    /// @return The cause. `None` if the target completed or reached a limit: there is
    /// nothing to explain, also if there is a report, which then contradicts the
    /// verdict.
    #[must_use]
    pub fn of(verdict: Verdict, report: &'a ReportOutcome) -> Option<Self> {
        let signal = match verdict {
            // The limit is of the fuzzer, so there is no error to explain either.
            Verdict::Completed { .. } | Verdict::LimitReached { .. } => return None,
            Verdict::TimedOut => return Some(Self::Timeout),
            Verdict::Crashed { signal } => signal,
        };
        Some(match report {
            ReportOutcome::Asan(report) if signal.number() == SANITIZER_SIGNAL => {
                Self::Asan(report)
            }
            ReportOutcome::Ubsan(report) if signal.number() == SANITIZER_SIGNAL => {
                Self::Ubsan(report)
            }
            _ => Self::Signal(signal),
        })
    }

    /// @brief Finds the stack of the error.
    ///
    /// @return The stack, or `None` if the cause has none.
    #[must_use]
    pub fn error_stack(self) -> Option<&'a Stack> {
        match self {
            Self::Asan(report) => report.error_stack(),
            Self::Ubsan(report) => report.error_stack(),
            Self::Signal(_) | Self::Timeout => None,
        }
    }

    /// @brief Names the kind of error with a word that is never of the target.
    ///
    /// @return The name of the kind, `unknown-error` for one that this version does not
    /// know, `signal` or `timeout`.
    #[must_use]
    pub fn kind_name(self) -> &'static str {
        match self {
            Self::Asan(report) => report.kind.name(),
            Self::Ubsan(report) => report.kind.name(),
            Self::Signal(_) => Some("signal"),
            Self::Timeout => Some("timeout"),
        }
        .unwrap_or("unknown-error")
    }
}

/// @brief Reads what a run left and says what happened.
///
/// The links look for the last report of each sanitizer, and the one that starts last
/// in the text is taken, because a sanitizer writes when the process is about to die,
/// after what the program printed. If that one is not valid, no earlier one is tried.
/// [`Diagnosis::cause`] then compares it with the verdict.
///
/// **What a target cannot do.** A text that looks like a report does not win over a
/// real one that comes after it, nor over a signal that no sanitizer raises, nor over
/// the deadline.
///
/// **What it can do**, because nothing in the text tells these cases apart:
///
/// * Write a report and call `abort`. It is taken for the reason.
/// * Write a report after the real one, for example from a callback of the sanitizer.
///   The last one is taken.
/// * Have a line feed and a header in the name of a function. The rest of the real
///   report is then read as part of the false one.
/// * Leave the report of a child process and then call `abort`. A caller that knows the
///   process compares it with [`ReportOutcome::pid`].
///
/// In all of them except the first and the last there is more than one report of a
/// sanitizer, which [`ReportOutcome::reports_seen`] shows if it is the same one.
///
/// @param verdict How the run ended.
///
/// @param text What it wrote to its standard error. It is not trusted.
///
/// @param limits How much of a report is read and kept.
///
/// @return The verdict and the report.
///
/// @example
///
/// ```
/// use splicefuzz_core::{Signal, Verdict};
/// use splicefuzz_triage::{Cause, Limits, diagnose};
///
/// let text = b"/src/a.c:2:34: runtime error: division by zero\n";
/// let ended_by = |number| Verdict::Crashed { signal: Signal::new(number).unwrap() };
///
/// let diagnosis = diagnose(ended_by(6), text, &Limits::default());
/// assert!(matches!(diagnosis.cause(), Some(Cause::Ubsan(_))));
///
/// // No sanitizer ends a program with SIGSEGV.
/// let diagnosis = diagnose(ended_by(11), text, &Limits::default());
/// assert!(matches!(diagnosis.cause(), Some(Cause::Signal(_))));
/// ```
#[must_use]
pub fn diagnose(verdict: Verdict, text: &[u8], limits: &Limits) -> Diagnosis {
    let (_, report) = LINKS
        .into_iter()
        .map(|link| link(text, limits))
        .max_by_key(|(line, _)| *line)
        .unwrap_or((0, ReportOutcome::None));
    Diagnosis { verdict, report }
}
