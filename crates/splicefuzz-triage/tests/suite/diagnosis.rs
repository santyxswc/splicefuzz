/*
 * @file diagnosis.rs
 * @brief What happened in a run, with reports that are true, false and broken.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.7.0
 * @copyright Apache-2.0
 */

//! @brief What happened in a run, with reports that are true, false and broken.

use splicefuzz_core::{Resource, Signal, Verdict};
use splicefuzz_triage::{Cause, Diagnosis, Limits, ReportOutcome, SANITIZER_SIGNAL, diagnose};

use crate::{fixtures, ubsan};

/// @brief A report of AddressSanitizer.
pub const ASAN: &str = "==7==ERROR: AddressSanitizer: heap-use-after-free on address \
    0x000000001000 at pc 0x1 bp 0x2 sp 0x3\nWRITE of size 1 at 0x000000001000 thread T0\n    \
    #0 0x1 in put /src/a.c:4:8\n";

/// @brief A report of UndefinedBehaviorSanitizer.
pub const UBSAN: &str = "/src/a.c:2:3: runtime error: division by zero\n    \
    #0 0x1 in ratio /src/a.c:2:3\n";

/// @brief Makes the verdict of a signal.
///
/// @param signal The number.
///
/// @return The verdict.
pub fn crashed(signal: u8) -> Verdict {
    Verdict::Crashed {
        signal: Signal::new(signal).unwrap(),
    }
}

/// @brief Says what happened in a run that a sanitizer ended.
///
/// @param text What it wrote.
///
/// @return The diagnosis.
pub fn aborted(text: impl AsRef<[u8]>) -> Diagnosis {
    diagnose(crashed(SANITIZER_SIGNAL), text.as_ref(), &Limits::default())
}

/// @brief Names the cause in a word.
///
/// @param diagnosis The diagnosis.
///
/// @return `asan`, `ubsan`, `signal`, `timeout` or `none`.
fn cause(diagnosis: &Diagnosis) -> &'static str {
    match diagnosis.cause() {
        Some(Cause::Asan(_)) => "asan",
        Some(Cause::Ubsan(_)) => "ubsan",
        Some(Cause::Signal(_)) => "signal",
        Some(Cause::Timeout) => "timeout",
        None => "none",
    }
}

#[test]
fn every_run_has_an_answer() {
    let limits = Limits::default();
    let completed = Verdict::Completed { exit_code: 1 };
    let over = Verdict::LimitReached {
        resource: Resource::FileSize,
    };
    for (verdict, text, expected) in [
        (crashed(6), ASAN, "asan"),
        (crashed(6), UBSAN, "ubsan"),
        (crashed(6), "", "signal"),
        (crashed(11), "", "signal"),
        (crashed(64), "x", "signal"),
        (Verdict::TimedOut, "", "timeout"),
        (completed, "", "none"),
        // The verdict comes from the operating system, and is right.
        (crashed(11), ASAN, "signal"),
        (crashed(8), UBSAN, "signal"),
        (Verdict::TimedOut, ASAN, "timeout"),
        (completed, UBSAN, "none"),
        (over, "", "none"),
        (over, ASAN, "none"),
    ] {
        let diagnosis = diagnose(verdict, text.as_bytes(), &limits);
        assert_eq!(cause(&diagnosis), expected, "{verdict:?} {text}");
        assert_eq!(diagnosis.verdict, verdict);
        // The report is there to be shown, also if it explains nothing.
        let has_report = diagnosis.report != ReportOutcome::None;
        assert_eq!(has_report, text.len() > 1);
    }
}

#[test]
fn the_report_that_starts_last_is_taken() {
    assert_eq!(cause(&aborted(format!("{ASAN}{UBSAN}"))), "ubsan");
    assert_eq!(cause(&aborted(format!("{UBSAN}{ASAN}"))), "asan");
    let diagnosis = aborted(format!("{UBSAN}{ASAN}{UBSAN}{ASAN}"));
    assert_eq!(diagnosis.report.reports_seen(), 2);
    assert_eq!(diagnosis.report.pid(), Some(7));
    assert_eq!(diagnosis.report.error_stack().unwrap().frames.len(), 1);
    assert_eq!(aborted(UBSAN).report.pid(), None);
    assert_eq!(aborted(UBSAN).report.reports_seen(), 1);
}

#[test]
fn an_earlier_report_never_replaces_a_broken_one() {
    for broken in [
        "==7==ERROR: AddressSanitizer: SEGV on unknown address zz\n",
        "a.c:4294967296:1: runtime error: division by zero\n",
        "==4294967296==ERROR: UndefinedBehaviorSanitizer: SEGV\n",
    ] {
        let diagnosis = aborted(format!("{ASAN}{UBSAN}{broken}"));
        assert!(matches!(diagnosis.report, ReportOutcome::Malformed(_)));
        assert_eq!(cause(&diagnosis), "signal");
        assert_eq!(diagnosis.report.error_stack(), None);
        assert_eq!(diagnosis.report.pid(), None);
        assert_eq!(diagnosis.report.reports_seen(), 0);
    }
}

#[test]
fn a_line_that_has_both_marks_is_of_one_sanitizer() {
    let text = "==7==ERROR: AddressSanitizer: a.c:1: runtime error: division by zero\n";
    assert_eq!(cause(&aborted(text)), "asan");
}

#[test]
fn the_reports_of_the_fixtures_are_of_their_sanitizer() {
    for name in fixtures::names() {
        let expected = match name.as_str() {
            "no-report.ubsan" | "no-report.ubsan-stack" => "ubsan",
            _ if name.starts_with("no-report") => "signal",
            _ => "asan",
        };
        assert_eq!(cause(&aborted(fixtures::read(&name))), expected, "{name}");
    }
    for name in ubsan::names() {
        let expected = if name.starts_with("no-report") {
            "signal"
        } else {
            "ubsan"
        };
        assert_eq!(cause(&aborted(ubsan::read(&name))), expected, "{name}");
    }
}

#[test]
fn what_a_target_can_forge() {
    // It ends itself as a sanitizer would. This is documented, and not a defect.
    let forged = aborted(UBSAN);
    assert_eq!(cause(&forged), "ubsan");
    // A second report in the name of a function takes the place of the real one.
    let name = "f\n==1==ERROR: AddressSanitizer: SEGV\n    #0 0x5 in decoy";
    let text = ASAN.replace("put", name);
    let diagnosis = aborted(text);
    assert_eq!(diagnosis.report.pid(), Some(1));
    // But not without a trace.
    assert_eq!(diagnosis.report.reports_seen(), 2);
}

#[test]
fn a_kind_is_named_without_words_of_the_target() {
    let kind = |diagnosis: &Diagnosis| diagnosis.cause().unwrap().kind_name();
    assert_eq!(kind(&aborted(ASAN)), "heap-use-after-free");
    assert_eq!(kind(&aborted(UBSAN)), "divide-by-zero");
    assert_eq!(kind(&aborted("")), "signal");
    let unknown = "==7==ERROR: AddressSanitizer: evil-kind\n";
    assert_eq!(kind(&aborted(unknown)), "unknown-error");
    let timeout = diagnose(Verdict::TimedOut, b"", &Limits::default());
    assert_eq!(kind(&timeout), "timeout");
}
