/*
 * @file tests.rs
 * @brief Tests of the text of a campaign.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

//! @brief Tests of the text of a campaign.

use splicefuzz::{Signal, Summary, TargetGuards};

use super::*;

/// @brief Some findings of three kinds.
fn findings() -> Findings {
    let counts = |recorded, duplicates, over_limit| FindingCounts {
        recorded,
        duplicates,
        over_limit,
        known_trace: 0,
    };
    let crash = |number| FindingKind::Crashed {
        signal: Signal::new(number).unwrap(),
    };
    BTreeMap::from([
        (crash(11), counts(8, 2, 30)),
        (crash(40), counts(1, 0, 0)),
        (FindingKind::TimedOut, counts(1, 0, 1)),
    ])
}

/// @brief A campaign with findings.
fn report() -> FuzzReport {
    FuzzReport {
        seed: 7,
        deterministic: true,
        summary: Summary {
            executions: 2000,
            findings: findings(),
            stop: StopReason::BudgetSpent,
            reproducibility: Reproducibility::Kept,
            coverage: None,
            elapsed: Duration::from_millis(2543),
        },
        guards: None,
        target: "/t\x1b".into(),
        output: "out\r".into(),
        seeds_used: 3,
        skipped: Vec::new(),
        incomplete_sweeps: 0,
        cleanup_complete: true,
        log_error: None,
    }
}

#[test]
fn a_campaign_takes_a_few_lines_and_starts_with_its_seed() {
    assert_eq!(
        fuzz(&report(), Style::PLAIN),
        "seed       7\n\
         ended      the budget is spent\n\
         ran        2000 executions in 2.5 s (786 per second)\n\
         findings   10 findings saved, 33 more not saved\n\
         \x20 SIGSEGV (signal 11): 8 saved, 2 repeated, 30 over the limit\n\
         \x20 signal 40: 1 saved, 0 repeated, 0 over the limit\n\
         \x20 timeout: 1 saved, 0 repeated, 1 over the limit\n\
         repeat     --seed 7 --budget 2000x\n\
         seeds      3 used, 0 skipped\n\
         target     /t\\x1b\n\
         output     out\\x0d\n"
    );
}

#[test]
fn a_campaign_that_may_not_repeat_says_from_where_on() {
    let mut report = report();
    report.summary.reproducibility = Reproducibility::Lost { execution: 9 };
    report.summary.stop = StopReason::StopRequested;
    let text = fuzz(&report, Style::PLAIN);
    assert!(
        text.contains("\nended      a signal asked for it\n"),
        "{text}"
    );
    assert!(
        text.contains("\nrepeat     not exactly: execution 9 timed out, and what follows"),
        "{text}"
    );
}

#[test]
fn a_campaign_that_ran_nothing_has_nothing_to_repeat() {
    let mut report = report();
    report.summary.executions = 0;
    let text = fuzz(&report, Style::PLAIN);
    assert!(text.contains("\nrepeat     nothing was run\n"), "{text}");
}

#[test]
fn colour_marks_the_findings() {
    let mut report = report();
    let text = fuzz(&report, Style::COLOURED);
    assert!(text.contains("findings   \x1b[31m10 findings saved, 33 more not saved\x1b[0m\n"));
    report.summary.findings.clear();
    let text = fuzz(&report, Style::COLOURED);
    assert!(text.contains("findings   \x1b[32mno findings\x1b[0m\n"));
}

#[test]
fn the_progress_is_one_line() {
    assert_eq!(
        started(7, 1, 0),
        "started    --seed 7, 1 seed in the queue\n"
    );
    assert_eq!(
        progress(1000, &findings(), None, Duration::from_millis(500)),
        "progress   1000 executions in 0.5 s (2000 per second), \
         10 findings saved, 33 more not saved\n"
    );
    assert_eq!(
        progress(1, &Findings::new(), None, Duration::ZERO),
        "progress   1 execution in 0.0 s, no findings\n"
    );
}

#[test]
fn a_campaign_with_coverage_says_what_it_reached() {
    let mut coverage = Coverage {
        entries: 12,
        map_len: 4096,
        positions: 1000,
        unstable: 15,
    };
    let mut report = report();
    report.summary.coverage = Some(coverage);
    report.guards = Some(TargetGuards {
        guards: 4095,
        late_guards: 0,
        late_module: false,
        unplaced: false,
    });
    let timeouts = report.summary.findings.get_mut(&FindingKind::TimedOut);
    timeouts.unwrap().known_trace = 6;
    let text = fuzz(&report, Style::PLAIN);
    assert!(
        text.contains(
            "\n  timeout: 1 saved, 0 repeated, 1 over the limit, 6 with nothing new\n\
             guards     4095 in the target\n\
             coverage   12 entries, 1000 of 4096 positions seen, 98.5% stable\n\
             repeat     "
        ),
        "{text}"
    );

    coverage.entries = 1;
    coverage.unstable = 0;
    assert_eq!(
        progress(1, &Findings::new(), Some(&coverage), Duration::ZERO),
        "progress   1 execution in 0.0 s, no findings, \
         1 entry, 1000 of 4096 positions seen, 100.0% stable\n"
    );
    assert_eq!(
        started(7, 2, 4096),
        "started    --seed 7, 2 seeds in the queue, 4096 positions in the map\n"
    );
}
