/*
 * @file doubts.rs
 * @brief What a campaign does with a verdict that the executor doubts.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.4.0
 * @copyright Apache-2.0
 */

//! @brief What a campaign does with a verdict that the executor doubts.

use std::num::NonZeroUsize;
use std::time::Duration;

use splicefuzz_core::lineage::{EntryId, Lineage};
use splicefuzz_core::{Signal, Verdict};
use splicefuzz_engine::{
    CalibrationOutcome, CampaignConfig, CampaignError, Deadline, DeadlineRule, Event,
    FindingCounts, FindingKind, Reproducibility, campaign,
};
use splicefuzz_synthetic::{ManualClock, SavedFinding, SyntheticTarget, without_times};

use crate::support::{SEEDS, campaign_ports, crash, executions};

/// @brief The end of an input that is slow.
const COMPLETED: Verdict = Verdict::Completed { exit_code: 0 };

/// @brief Names a crash that was not reproduced.
///
/// @param number Number of the signal.
///
/// @return The kind.
fn doubted(number: u8) -> FindingKind {
    let signal = Signal::new(number).unwrap();
    FindingKind::NotReproduced { signal }
}

/// @brief Tells whether an input is not one of the seeds.
///
/// @param input The input.
///
/// @return Whether it was mutated.
fn mutated(input: &[u8]) -> bool {
    !SEEDS.iter().any(|seed| seed.as_bytes() == input)
}

#[test]
fn a_crash_that_is_not_reproduced_is_kept_apart_with_what_came_before() {
    let target = SyntheticTarget::new().doubts(11, mutated);
    let mut ports = campaign_ports(target);
    let config = CampaignConfig {
        max_findings_per_kind: NonZeroUsize::new(4).unwrap(),
        ..executions(1, 100)
    };
    let summary = campaign(&mut ports, &config).unwrap();
    let counts = summary.findings[&doubted(11)];
    assert_eq!(summary.findings.len(), 1, "it is no crash");
    assert_eq!(counts.recorded, 4);
    assert_eq!(counts.recorded + counts.dropped(), 97);
    assert_eq!(counts.known_trace, 0);
    // The process that repeated it completed, so it is no reason to doubt that
    // the campaign can be repeated.
    assert_eq!(summary.reproducibility, Reproducibility::Kept);

    let first = &ports.findings.saved[0];
    assert_eq!((first.kind, first.execution), (doubted(11), 4));
    assert_eq!(first.diagnostics, b"call 4: died by 11");
    assert_eq!(first.earlier, SEEDS.map(|seed| seed.as_bytes().to_vec()));
    assert!(matches!(first.lineage, Lineage::Derived { .. }));
    assert!(ports.events.events.iter().any(|event| matches!(
        event,
        Event::FindingRecorded { kind, execution: 4, .. } if *kind == doubted(11)
    )));
}

#[test]
fn a_seed_that_is_doubted_is_mutated_like_the_others() {
    let target = SyntheticTarget::new().doubts(6, |input| input == b"GET /");
    let mut ports = campaign_ports(target);
    campaign(&mut ports, &executions(1, 50)).unwrap();
    let first = &ports.findings.saved[0];
    assert_eq!(first.execution, 1);
    assert_eq!(
        first.lineage,
        Lineage::Derived {
            parent: EntryId::new(0),
            ops: Vec::new()
        }
    );
    // It was read once to be run, and again to be mutated.
    let reads = ports.corpus.reads.iter();
    assert!(reads.filter(|entry| entry.number() == 0).count() > 1);
}

#[test]
fn a_doubted_input_is_judged_by_what_the_new_process_reached() {
    let target = || {
        SyntheticTarget::new()
            .crashes(6, |input| input.len() > 40)
            .loops(b'/')
    };
    let mut plain = campaign_ports(target());
    let expected = campaign(&mut plain, &executions(3, 2000)).unwrap();
    let mut ports = campaign_ports(target().doubts(11, mutated));
    let summary = campaign(&mut ports, &executions(3, 2000)).unwrap();
    assert!(expected.coverage.unwrap().entries > 3);
    assert_eq!(summary.coverage, expected.coverage);
    assert_eq!(ports.corpus.added, plain.corpus.added);
    let crashes = |saved: &[SavedFinding]| -> Vec<_> {
        let saved = saved.iter().filter(|found| found.kind == crash(6));
        saved.cloned().collect()
    };
    let found = crashes(&ports.findings.saved);
    assert_ne!(found.len(), 0);
    assert_eq!(found, crashes(&plain.findings.saved));
}

#[test]
fn an_execution_can_be_a_finding_and_a_doubt() {
    let signal = Signal::new(11).unwrap();
    let target = SyntheticTarget::new().doubted(mutated, Verdict::TimedOut, signal);
    let mut ports = campaign_ports(target);
    let summary = campaign(&mut ports, &executions(1, 4)).unwrap();
    let kinds: Vec<_> = ports
        .findings
        .saved
        .iter()
        .map(|found| (found.kind, found.execution, found.earlier.len()))
        .collect();
    assert_eq!(kinds, [(doubted(11), 4, 3), (FindingKind::TimedOut, 4, 0)]);
    let one = FindingCounts {
        recorded: 1,
        ..FindingCounts::default()
    };
    assert!(summary.findings.values().all(|counts| *counts == one));
    assert_eq!(
        summary.reproducibility,
        Reproducibility::Lost { execution: 4 }
    );
}

#[test]
fn a_slow_input_is_counted_and_forgotten() {
    // It would be a new entry, because it reaches the second position.
    let target = SyntheticTarget::new()
        .loops(b'!')
        .delays(|input| input.contains(&b'!'), COMPLETED);
    let mut ports = campaign_ports(target);
    let summary = campaign(&mut ports, &executions(1, 3000)).unwrap();
    assert!(summary.slow > 0);
    assert!(summary.findings.is_empty());
    assert_eq!(summary.coverage.unwrap().entries, 3);
    assert_eq!(ports.findings.saved.len(), 0);
    let lost: Vec<_> = ports
        .events
        .events
        .iter()
        .filter_map(|event| match event {
            Event::ReproducibilityLost { execution } => Some(*execution),
            _ => None,
        })
        .collect();
    assert_eq!(lost.len(), 1);
    assert_eq!(
        summary.reproducibility,
        Reproducibility::Lost { execution: lost[0] }
    );
    let progress = ports
        .events
        .events
        .iter()
        .rev()
        .find_map(|event| match event {
            Event::Progress { slow, .. } => Some(*slow),
            _ => None,
        });
    assert_eq!(progress, Some(summary.slow));
}

#[test]
fn a_crash_after_the_deadline_is_a_crash() {
    let signal = Signal::new(6).unwrap();
    let target = SyntheticTarget::new().delays(mutated, Verdict::Crashed { signal });
    let mut ports = campaign_ports(target);
    let summary = campaign(&mut ports, &executions(1, 10)).unwrap();
    let counts = summary.findings[&crash(6)];
    assert!(counts.recorded > 1);
    assert_eq!(summary.slow, counts.recorded + counts.dropped());
}

#[test]
fn a_slow_seed_is_not_mutated() {
    let target = SyntheticTarget::new().delays(|input| input == b"GET /", COMPLETED);
    let mut ports = campaign_ports(target);
    campaign(&mut ports, &executions(1, 100)).unwrap();
    let reads = ports.corpus.reads.iter();
    assert_eq!(reads.filter(|entry| entry.number() == 0).count(), 1);
    let slow: Vec<bool> = ports
        .events
        .events
        .iter()
        .filter_map(|event| match event {
            Event::SeedRun { slow, .. } => Some(*slow),
            _ => None,
        })
        .collect();
    assert_eq!(slow, [true, false, false]);

    let mut all = campaign_ports(SyntheticTarget::new().delays(|_| true, COMPLETED));
    let error = campaign(&mut all, &executions(1, 100)).unwrap_err();
    assert_eq!(error, CampaignError::NoUsableSeed { seeds: 3 });
}

#[test]
fn a_run_that_is_slow_ends_the_calibration() {
    use splicefuzz_core::coverage::{Raw, Trace};
    use splicefuzz_engine::{Execution, Executor, Standing};

    /// @brief The second run of everything is slow.
    struct SecondIsSlow(SyntheticTarget);

    impl Executor for SecondIsSlow {
        type Error = splicefuzz_synthetic::Injected;

        fn map_len(&self) -> usize {
            self.0.map_len()
        }

        fn run(&mut self, input: &[u8], trace: &mut Trace<Raw>) -> Result<Execution, Self::Error> {
            let mut execution = self.0.run(input, trace)?;
            if self.0.calls() == 2 {
                execution.standing = Standing::Slow;
            }
            Ok(execution)
        }

        fn diagnostics(&self) -> &[u8] {
            self.0.diagnostics()
        }
    }

    let target = SecondIsSlow(SyntheticTarget::new().loops(b'!'));
    let mut ports = splicefuzz_synthetic::ports(target, SEEDS, crate::support::havoc());
    let summary = campaign(&mut ports, &executions(1, 20)).unwrap();
    assert_eq!(summary.slow, 1);
    let calibrated: Vec<_> = ports
        .events
        .events
        .iter()
        .filter_map(|event| match event {
            Event::Calibrated(found) => Some((found.runs, found.outcome)),
            _ => None,
        })
        .collect();
    assert_eq!(calibrated[0], (2, CalibrationOutcome::Slow));
    assert_eq!(calibrated[1], (5, CalibrationOutcome::Stable));
}

#[test]
fn the_deadline_comes_from_the_slowest_seed_that_completed() {
    let clock = ManualClock::default();
    let target = SyntheticTarget::new()
        .times_out(|input| input == b"GET /")
        .takes(&clock, Duration::from_millis(23))
        .waits(&clock, Duration::from_secs(1));
    let config = CampaignConfig {
        deadline: Deadline::Calibrated(DeadlineRule::default()),
        ..executions(1, 50)
    };
    assert!(!config.is_deterministic());
    let mut ports = campaign_ports(target);
    campaign(&mut ports, &config).unwrap();
    let timeout = Duration::from_millis(230);
    assert_eq!(ports.executor.timeouts(), [timeout], "once");
    let events = &ports.events.events;
    let chosen = Event::DeadlineChosen {
        slowest: Duration::from_millis(23),
        timeout,
    };
    let at = events.iter().position(|event| *event == chosen).unwrap();
    let seeds = |event: &Event| matches!(event, Event::SeedRun { .. });
    assert_eq!(events[..at].iter().filter(|event| seeds(event)).count(), 3);
    assert!(!events[at..].iter().any(seeds));
    assert!(!without_times(events).contains(&chosen));
}

#[test]
fn a_deadline_that_is_fixed_is_left_alone() {
    let mut ports = campaign_ports(SyntheticTarget::new());
    campaign(&mut ports, &executions(1, 50)).unwrap();
    assert_eq!(ports.executor.timeouts(), []);
    // A campaign that ends during the seeds has nothing to give it to.
    let config = CampaignConfig {
        deadline: Deadline::Calibrated(DeadlineRule::default()),
        ..executions(1, 2)
    };
    let mut ports = campaign_ports(SyntheticTarget::new());
    campaign(&mut ports, &config).unwrap();
    assert_eq!(ports.executor.timeouts(), []);
}

#[test]
fn a_deadline_has_limits_and_steps() {
    let rule = DeadlineRule::default();
    for (slowest, expected) in [
        (Duration::ZERO, 100),
        (Duration::from_millis(10), 100),
        (Duration::from_nanos(10_000_001), 110),
        (Duration::from_millis(100), 1000),
        (Duration::MAX, 1000),
    ] {
        assert_eq!(rule.deadline(slowest), Duration::from_millis(expected));
    }
    let odd = DeadlineRule {
        minimum: Duration::from_secs(9),
        ..rule
    };
    assert_eq!(odd.deadline(Duration::ZERO), rule.maximum);
}
