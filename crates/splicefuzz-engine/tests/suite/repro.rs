/*
 * @file repro.rs
 * @brief Tests of `repro`: every verdict with every kind of report.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

//! @brief Tests of `repro`: every verdict with every kind of report.

use std::fmt;
use std::time::Duration;

use splicefuzz_core::coverage::{Raw, Trace};
use splicefuzz_core::{Resource, Signal, Verdict};
use splicefuzz_engine::{Execution, Executor, ReportOutcome, repro};
use splicefuzz_triage::{ErrorKind, HeaderPart, LimitKind, Limits, ParseError, UbsanKind};

const ELAPSED: Duration = Duration::from_millis(12);

const REPORT: &[u8] = b"noise\n==7==ERROR: AddressSanitizer: SEGV on unknown address \
    0x000000000000 (pc 0x55d0 bp 0x7ff0 sp 0x7fe0 T0)\n    #0 0x55d0 in main /src/a.c:4:8\n";

const MALFORMED: &[u8] = b"==7==ERROR: AddressSanitizer: SEGV on unknown address nowhere\n";

/// @brief The target could not be run.
#[derive(Debug, PartialEq, Eq)]
struct Broken;

impl fmt::Display for Broken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("broken")
    }
}

impl std::error::Error for Broken {}

/// @brief A target without a process: it gives what it was told to.
struct Fake {
    /// @brief The verdict, or `None` if it cannot be run.
    verdict: Option<Verdict>,
    /// @brief What it writes.
    diagnostics: &'static [u8],
    /// @brief The inputs that it received.
    inputs: Vec<Vec<u8>>,
}

impl Fake {
    /// @brief Prepares a target.
    ///
    /// @param verdict How it ends, or `None` if it cannot be run.
    ///
    /// @param diagnostics What it writes.
    ///
    /// @return The target.
    fn new(verdict: Option<Verdict>, diagnostics: &'static [u8]) -> Self {
        Self {
            verdict,
            diagnostics,
            inputs: Vec::new(),
        }
    }
}

impl Executor for Fake {
    type Error = Broken;

    fn map_len(&self) -> usize {
        0
    }

    fn run(&mut self, input: &[u8], _trace: &mut Trace<Raw>) -> Result<Execution, Broken> {
        self.inputs.push(input.to_vec());
        let verdict = self.verdict.ok_or(Broken)?;
        Ok(Execution::firm(verdict, ELAPSED))
    }

    fn diagnostics(&self) -> &[u8] {
        self.diagnostics
    }
}

/// @brief What a kind of report is expected to be.
type Expected = fn(&ReportOutcome) -> bool;

#[test]
fn only_a_target_that_did_not_fail_and_has_a_report_is_contradictory() {
    let signal = Signal::new(6).unwrap();
    let verdicts = [
        (Verdict::Completed { exit_code: 0 }, true),
        (Verdict::Completed { exit_code: 1 }, true),
        (
            Verdict::LimitReached {
                resource: Resource::FileSize,
            },
            true,
        ),
        (Verdict::Crashed { signal }, false),
        (Verdict::TimedOut, false),
    ];
    let reports: [(&[u8], bool, Expected); 5] = [
        (b"", false, |report| *report == ReportOutcome::None),
        // Not a sentence of the sanitizer, nor is there a summary.
        (b"a.c:3:5: runtime error: overflow\n", false, |report| {
            *report == ReportOutcome::None
        }),
        (
            b"a.c:3:5: runtime error: division by zero\n",
            true,
            |report| matches!(report, ReportOutcome::Ubsan(report) if report.kind == UbsanKind::DivisionByZero),
        ),
        (
            REPORT,
            true,
            |report| matches!(report, ReportOutcome::Asan(report) if report.kind == ErrorKind::Segv && report.pid == 7),
        ),
        (MALFORMED, true, |report| {
            let part = HeaderPart::Address;
            *report == ReportOutcome::Malformed(ParseError::MalformedHeader { part })
        }),
    ];
    for (verdict, no_failure) in verdicts {
        for (diagnostics, present, expected) in reports {
            let mut target = Fake::new(Some(verdict), diagnostics);
            let result = repro(&mut target, b"input", &Limits::default()).unwrap();
            assert_eq!(target.inputs, [b"input"]);
            assert_eq!(result.verdict, verdict);
            assert_eq!(result.elapsed, ELAPSED);
            assert_eq!(result.diagnostics, diagnostics);
            assert!(expected(&result.report), "{:?}", result.report);
            assert_eq!(result.cause().is_none(), no_failure);
            assert_eq!(
                result.is_contradictory(),
                no_failure && present,
                "{verdict:?}, {:?}",
                result.report
            );
        }
    }
}

#[test]
fn the_limits_reach_the_parser() {
    let mut target = Fake::new(Some(Verdict::TimedOut), REPORT);
    let limits = Limits {
        max_line_len: 20,
        ..Limits::default()
    };
    let result = repro(&mut target, b"", &limits).unwrap();
    let expected = ParseError::LimitExceeded {
        limit: LimitKind::LineLength,
        maximum: 20,
    };
    assert_eq!(result.report, ReportOutcome::Malformed(expected));
}

#[test]
fn a_target_that_cannot_be_run_has_no_result() {
    let mut target = Fake::new(None, REPORT);
    let result = repro(&mut target, b"", &Limits::default());
    assert_eq!(result, Err(Broken));
    assert_eq!(target.inputs.len(), 1);
}
