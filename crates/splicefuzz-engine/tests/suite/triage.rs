/*
 * @file triage.rs
 * @brief Tests of the triage with a target that does what its input says.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.7.0
 * @copyright Apache-2.0
 */

//! @brief Tests of the triage with a target that does what its input says.

use std::time::Duration;

use splicefuzz_core::{Resource, Signal, Verdict};
use splicefuzz_engine::{Case, Known, Triage};
use splicefuzz_triage::{Added, SignaturePolicy, TriageLimits};

use crate::scripted::Scripted;

/// @brief Starts a triage.
///
/// @param max_findings Most inputs.
///
/// @return The triage. It has room for two groups.
fn empty(max_findings: usize) -> Triage {
    let limits = TriageLimits {
        max_findings,
        max_groups: 2,
        ..TriageLimits::default()
    };
    Triage::new(b"target", SignaturePolicy::default(), limits)
}

/// @brief Describes a case.
///
/// @param input The input, which is its name too.
///
/// @param known What it is known for.
///
/// @return The case.
fn case(input: &[u8], known: Known) -> Case<'_> {
    let seconds = if known == Known::Hang { 9 } else { 1 };
    Case {
        name: input,
        input,
        known,
        deadline: Duration::from_secs(seconds),
    }
}

#[test]
fn a_run_counts_only_if_it_does_again_what_the_input_is_known_for() {
    let mut target = Scripted::default();
    let mut triage = empty(100);
    for (input, known, expected) in [
        (&b"!f"[..], Known::Crash, Added::NewGroup),
        (b"!f too", Known::Crash, Added::Grouped),
        // Another signal than the one of a sanitizer is a crash too.
        (b"$", Known::Crash, Added::NewGroup),
        (b"!g", Known::Crash, Added::Ungrouped),
        (b"?", Known::Crash, Added::NotReproduced),
        (b"!f", Known::Hang, Added::NotReproduced),
        (b"fine", Known::Crash, Added::NotReproduced),
        (b"fine", Known::Hang, Added::NotReproduced),
        (b"~", Known::Crash, Added::NotReproduced),
        (b"^", Known::Crash, Added::NotReproduced),
        (b"^", Known::Hang, Added::NotReproduced),
    ] {
        let done = triage.run(&mut target, &case(input, known)).unwrap();
        assert_eq!(done.unwrap().added, expected, "{input:?}");
    }
    let report = triage.report();
    assert_eq!(report.findings(), 4);
    let ends: Vec<(Verdict, bool)> = report
        .not_reproduced()
        .iter()
        .map(|run| (run.verdict, run.contradictory))
        .collect();
    let signal = Signal::new(6).unwrap();
    let completed = Verdict::Completed { exit_code: 0 };
    let over = Verdict::LimitReached {
        resource: Resource::FileSize,
    };
    assert_eq!(
        ends,
        [
            (Verdict::TimedOut, false),
            (Verdict::Crashed { signal }, false),
            (completed, false),
            (completed, false),
            (completed, true),
            (over, false),
            (over, false),
        ]
    );
    assert_eq!(report.newest().unwrap().signature.kind(), "signal 11");
}

#[test]
fn each_case_has_its_deadline() {
    let mut target = Scripted::default();
    let mut triage = empty(100);
    for (input, known) in [
        (b"$", Known::Crash),
        (b"?", Known::Hang),
        (b"$", Known::Crash),
    ] {
        triage.run(&mut target, &case(input, known)).unwrap();
    }
    let seconds: Vec<u64> = target.deadlines.iter().map(Duration::as_secs).collect();
    assert_eq!(seconds, [1, 9, 1]);
}

#[test]
fn nothing_is_run_for_a_report_that_is_full() {
    let mut target = Scripted::default();
    let mut triage = empty(2);
    triage.leave_out(b"link", "it is a link");
    assert!(
        triage
            .run(&mut target, &case(b"$", Known::Crash))
            .unwrap()
            .is_some()
    );
    assert!(
        triage
            .run(&mut target, &case(b"$", Known::Crash))
            .unwrap()
            .is_none()
    );
    triage.leave_out(b"link", "it is a link");
    triage.omit(5);
    assert_eq!(target.runs, 1);
    let report = triage.into_report();
    assert_eq!((report.findings(), report.not_run().len()), (1, 1));
    assert_eq!(report.omitted(), 7);
}

#[test]
fn an_error_leaves_the_report_as_it_was() {
    let mut target = Scripted::default();
    let mut triage = empty(2);
    triage
        .run(&mut target, &case(b"#", Known::Crash))
        .unwrap_err();
    assert_eq!(triage.report(), empty(2).report());
}
