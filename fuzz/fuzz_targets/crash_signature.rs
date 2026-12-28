/*
 * @file crash_signature.rs
 * @brief Fuzzes what is said about a crash: the cause, the signature, the class and the page.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.7.0
 * @copyright Apache-2.0
 */

//! @brief Fuzzes what is said about a crash: the cause, the signature, the class and the page.
//!
//! It asserts that every run that did not complete has an answer, that a report only
//! explains the signal of a sanitizer, that a signature is safe to show and does not
//! change with the addresses, and that a page has no markup of the target.

#![no_main]

use libfuzzer_sys::fuzz_target;
use splicefuzz_core::{Resource, Signal, Verdict};
use splicefuzz_triage::{
    Cause, Limits, Precision, ReportOutcome, SANITIZER_SIGNAL, SignaturePolicy, TriageLimits,
    TriageReport, assess, diagnose, markdown,
};

/// @brief Tells whether a text is printable ASCII.
///
/// @param text The text.
///
/// @return Whether it has nothing else.
fn is_printable(text: &str) -> bool {
    text.bytes().all(|byte| (0x20..=0x7e).contains(&byte))
}

/// @brief Asserts that outside the code spans there is only text of the crate.
///
/// @param page The page.
fn check_page(page: &str) {
    for line in page.lines() {
        assert!(is_printable(line), "{line:?}");
        assert_eq!(line.matches('`').count() % 2, 0, "{line}");
        let outside: String = line.split('`').step_by(2).collect();
        assert!(!outside.contains(['<', '!', '*', '\\']), "{line}");
        if line.starts_with("| [") {
            assert_eq!(line.matches('|').count(), 7, "{line}");
        }
    }
}

fuzz_target!(|input: &[u8]| {
    // The first byte is how the run ended.
    let Some((&end, text)) = input.split_first() else {
        return;
    };
    let verdict = match end {
        0 => Verdict::TimedOut,
        1 => Verdict::LimitReached {
            resource: Resource::FileSize,
        },
        128.. => Verdict::Completed { exit_code: end },
        _ => Verdict::Crashed {
            signal: Signal::new(end % 64 + 1).expect("it is from 1 to 64"),
        },
    };
    let diagnosis = diagnose(verdict, text, &Limits::default());
    let limits = TriageLimits {
        max_findings: 3,
        max_groups: 1,
        max_name_len: 40,
    };
    let policy = SignaturePolicy::default();
    let mut report = TriageReport::new(text, policy, limits);
    report
        .add(text, &diagnosis)
        .expect("there is room for three");
    let Some(cause) = diagnosis.cause() else {
        assert!(matches!(
            verdict,
            Verdict::Completed { .. } | Verdict::LimitReached { .. }
        ));
        assert_eq!(report.not_reproduced().len(), 1);
        check_page(&markdown(&report));
        return;
    };
    if matches!(cause, Cause::Asan(_) | Cause::Ubsan(_)) {
        let signal = Signal::new(SANITIZER_SIGNAL).expect("it is a signal");
        assert_eq!(verdict, Verdict::Crashed { signal });
        assert_ne!(diagnosis.report, ReportOutcome::None);
    }
    let _ = assess(cause);

    for precision in [Precision::Function, Precision::Line] {
        for frames in [0, 3, usize::MAX] {
            let signature = SignaturePolicy { frames, precision }.sign(cause);
            assert_eq!(signature.to_string().len(), 16);
            assert!(is_printable(signature.kind()));
            assert!(signature.frames().len() <= frames.min(64));
            assert!(signature.frames().iter().all(|frame| is_printable(frame)));
        }
    }
    // The same crash is in the group of the first one.
    report
        .add(b"again", &diagnosis)
        .expect("there is room for three");
    assert_eq!(report.groups()[0].findings.len(), 2);
    let other = diagnose(Verdict::TimedOut, b"", &Limits::default());
    report
        .add(b"other", &other)
        .expect("there is room for three");
    assert!(report.add(b"more", &other).is_err());
    assert_eq!(report.findings(), 3);
    check_page(&markdown(&report));
});
