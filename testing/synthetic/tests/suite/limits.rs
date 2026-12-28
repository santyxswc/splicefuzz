/*
 * @file limits.rs
 * @brief What a campaign does with an input that goes over a limit.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.8.0
 * @copyright Apache-2.0
 */

//! @brief What a campaign does with an input that goes over a limit.

use std::time::Duration;

use splicefuzz_core::coverage::{Raw, Trace};
use splicefuzz_core::{Resource, Verdict};
use splicefuzz_engine::{
    CalibrationOutcome, CampaignConfig, CampaignError, Deadline, DeadlineRule, Event, Execution,
    Executor, Reproducibility, campaign,
};
use splicefuzz_synthetic::{Injected, SyntheticTarget, ports};

use crate::support::{After, SEEDS, campaign_ports, crash, executions, havoc};

/// @brief The end of an input that writes too much.
const OVER: Verdict = Verdict::LimitReached {
    resource: Resource::FileSize,
};

#[test]
fn an_input_over_a_limit_is_counted_and_forgotten() {
    // It would be a new entry, because it reaches the second position.
    let target = SyntheticTarget::new()
        .loops(b'!')
        .goes_over(|input| input.contains(&b'!'));
    let mut ports = campaign_ports(target);
    let summary = campaign(&mut ports, &executions(1, 3000)).unwrap();
    assert_eq!(summary.executions, 3000, "the campaign goes on");
    assert!(summary.limited > 0);
    assert_eq!(summary.slow, 0);
    assert!(summary.findings.is_empty());
    assert_eq!(ports.findings.saved.len(), 0);
    assert_eq!(summary.coverage.unwrap().entries, 3);
    // No clock had a part in it.
    assert_eq!(summary.reproducibility, Reproducibility::Kept);
    let progress = ports
        .events
        .events
        .iter()
        .rev()
        .find_map(|event| match event {
            Event::Progress { limited, .. } => Some(*limited),
            _ => None,
        });
    assert_eq!(progress, Some(summary.limited));
}

#[test]
fn a_limit_changes_no_other_finding() {
    let target = || SyntheticTarget::new().crashes(6, |input| input.len() > 20);
    let mut plain = campaign_ports(target());
    campaign(&mut plain, &executions(3, 1000)).unwrap();
    // No seed has this length.
    let mut ports = campaign_ports(target().goes_over(|input| input.len() == 12));
    let summary = campaign(&mut ports, &executions(3, 1000)).unwrap();
    assert!(summary.limited > 0);
    assert!(summary.findings[&crash(6)].recorded > 0);
    assert_eq!(ports.findings.saved, plain.findings.saved);
}

#[test]
fn a_seed_over_a_limit_is_not_mutated() {
    let mut ports = campaign_ports(SyntheticTarget::new().goes_over(|input| input == b"GET /"));
    campaign(&mut ports, &executions(1, 100)).unwrap();
    let reads = ports.corpus.reads.iter();
    assert_eq!(reads.filter(|entry| entry.number() == 0).count(), 1);
    let first = ports.events.events.iter().find_map(|event| match event {
        Event::SeedRun { verdict, .. } => Some(*verdict),
        _ => None,
    });
    assert_eq!(first, Some(OVER));

    let mut all = campaign_ports(SyntheticTarget::new().goes_over(|_| true));
    let error = campaign(&mut all, &executions(1, 100)).unwrap_err();
    assert_eq!(error, CampaignError::NoUsableSeed { seeds: 3 });
    assert!(error.to_string().contains("went over a limit"));
}

#[test]
fn a_run_over_a_limit_ends_the_calibration() {
    let mut calls = 0;
    let executor = After {
        executor: SyntheticTarget::new().loops(b'!'),
        hook: move |_: &[u8], verdict: &mut Verdict, _: &mut Trace<Raw>| {
            calls += 1;
            if calls == 2 {
                *verdict = OVER;
            }
        },
    };
    let mut ports = ports(executor, SEEDS, havoc());
    let summary = campaign(&mut ports, &executions(1, 20)).unwrap();
    assert_eq!(summary.limited, 1);
    let calibrated: Vec<_> = ports
        .events
        .events
        .iter()
        .filter_map(|event| match event {
            Event::Calibrated(found) => Some((found.runs, found.outcome)),
            _ => None,
        })
        .collect();
    assert_eq!(calibrated[0], (2, CalibrationOutcome::Limited));
    assert_eq!(calibrated[1], (5, CalibrationOutcome::Stable));
}

#[test]
fn an_entry_is_not_trimmed_to_an_input_over_a_limit() {
    // Everything shorter than the seed goes over the limit, and reaches the same.
    let target = SyntheticTarget::new()
        .loops(b'!')
        .goes_over(|input| input.len() < 24);
    let config = CampaignConfig {
        trim: 512.try_into().ok(),
        ..executions(1, 60)
    };
    let mut ports = ports(target, ["F23456789012345678901234"], havoc());
    let summary = campaign(&mut ports, &config).unwrap();
    assert!(summary.limited > 0);
    let trimmed: Vec<_> = ports
        .events
        .events
        .iter()
        .filter_map(|event| match event {
            Event::EntryTrimmed(trimming) => Some((trimming.before, trimming.after)),
            _ => None,
        })
        .collect();
    assert_ne!(trimmed, []);
    assert!(trimmed.iter().all(|(before, after)| before == after));
}

#[test]
fn a_seed_over_a_limit_does_not_choose_the_deadline() {
    /// @brief An input over the limit takes much longer than the others.
    struct SlowWriter(SyntheticTarget);

    impl Executor for SlowWriter {
        type Error = Injected;

        fn map_len(&self) -> usize {
            self.0.map_len()
        }

        fn run(&mut self, input: &[u8], trace: &mut Trace<Raw>) -> Result<Execution, Injected> {
            let mut execution = self.0.run(input, trace)?;
            let over = execution.verdict == OVER;
            execution.elapsed = Duration::from_millis(if over { 900 } else { 40 });
            Ok(execution)
        }

        fn diagnostics(&self) -> &[u8] {
            self.0.diagnostics()
        }
    }

    let target = SlowWriter(SyntheticTarget::new().goes_over(|input| input == b"GET /"));
    let mut ports = ports(target, SEEDS, havoc());
    let config = CampaignConfig {
        deadline: Deadline::Calibrated(DeadlineRule::default()),
        ..executions(1, 10)
    };
    campaign(&mut ports, &config).unwrap();
    let chosen = ports.events.events.iter().find_map(|event| match event {
        Event::DeadlineChosen { slowest, .. } => Some(*slowest),
        _ => None,
    });
    assert_eq!(chosen, Some(Duration::from_millis(40)));
}
