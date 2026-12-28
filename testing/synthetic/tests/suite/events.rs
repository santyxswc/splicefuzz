/*
 * @file events.rs
 * @brief What a campaign tells, and when.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

//! @brief What a campaign tells, and when.

use std::time::Duration;

use splicefuzz_core::Verdict;
use splicefuzz_core::lineage::{EntryId, Lineage};
use splicefuzz_engine::{
    Event, FindingKind, Origin, Ports, ProgressInterval, QueueWork, Reproducibility, campaign,
};
use splicefuzz_synthetic::{ManualClock, SyntheticTarget, ports};

use crate::support::{SEEDS, campaign_ports, executions, havoc, target};

/// @brief Takes the executions of the progress events.
///
/// @param events The events of a campaign.
///
/// @return How many executions each one had seen.
fn progress(events: &[Event]) -> Vec<u64> {
    events
        .iter()
        .filter_map(|event| match event {
            Event::Progress { executions, .. } => Some(*executions),
            _ => None,
        })
        .collect()
}

/// @brief Takes the events that say that the campaign cannot be repeated.
///
/// @param events The events of a campaign.
///
/// @return The execution of each one.
fn lost(events: &[Event]) -> Vec<u64> {
    events
        .iter()
        .filter_map(|event| match event {
            Event::ReproducibilityLost { execution } => Some(*execution),
            _ => None,
        })
        .collect()
}

#[test]
fn the_beginning_is_in_order() {
    let config = executions(0, 3);
    let target = SyntheticTarget::new().times_out(|input| input == b"hang");
    let mut ports = ports(target, ["hang", "a", "b"], havoc());
    let summary = campaign(&mut ports, &config).unwrap();
    let completed = Verdict::Completed { exit_code: 0 };
    let [hang, a, b] = [0, 1, 2].map(EntryId::new);
    assert_eq!(
        ports.events.events,
        [
            Event::Started {
                config,
                entries: 3,
                map_len: 0,
            },
            Event::SeedRun {
                entry: hang,
                verdict: Verdict::TimedOut,
                slow: false,
            },
            Event::ReproducibilityLost { execution: 1 },
            Event::FindingRecorded {
                kind: FindingKind::TimedOut,
                execution: 1,
                origin: Origin::Seed { entry: hang },
            },
            Event::SeedRun {
                entry: a,
                verdict: completed,
                slow: false,
            },
            Event::SeedRun {
                entry: b,
                verdict: completed,
                slow: false,
            },
            Event::Finished(summary),
        ]
    );
}

#[test]
fn every_saved_finding_is_announced() {
    let mut ports = campaign_ports(target());
    let summary = campaign(&mut ports, &executions(2, 5000)).unwrap();
    let announced: Vec<_> = ports
        .events
        .events
        .iter()
        .filter_map(|event| match event {
            Event::FindingRecorded {
                kind,
                execution,
                origin: Origin::Derived { parent, operations },
            } => Some((*kind, *execution, *parent, *operations)),
            _ => None,
        })
        .collect();
    let saved: Vec<_> = ports
        .findings
        .saved
        .iter()
        .map(|found| {
            let Lineage::Derived { parent, ops } = &found.lineage else {
                panic!("no seed is a finding");
            };
            (found.kind, found.execution, *parent, ops.len())
        })
        .collect();
    assert_eq!(announced, saved);
    let recorded: u64 = summary
        .findings
        .values()
        .map(|counts| counts.recorded)
        .sum();
    assert_eq!(recorded, u64::try_from(saved.len()).unwrap());
}

#[test]
fn progress_comes_every_so_many_executions() {
    let mut config = executions(2, 1000);
    config.progress = ProgressInterval::Executions(250.try_into().unwrap());
    let mut ports = campaign_ports(target());
    let summary = campaign(&mut ports, &config).unwrap();
    let events = &ports.events.events;
    assert_eq!(progress(events), [250, 500, 750, 1000]);
    // The last one saw everything that the summary has.
    assert_eq!(
        events[events.len() - 2],
        Event::Progress {
            slow: 0,
            limited: 0,
            executions: summary.executions,
            findings: summary.findings.clone(),
            coverage: None,
            queue: QueueWork::default(),
            elapsed: summary.elapsed,
        }
    );
    assert!(!summary.findings.is_empty());

    config.budget = splicefuzz_engine::Budget::Executions(249);
    let mut ports = campaign_ports(target());
    campaign(&mut ports, &config).unwrap();
    assert_eq!(progress(&ports.events.events), []);
}

#[test]
fn progress_comes_every_so_much_time() {
    let clock = ManualClock::default();
    let target = target().takes(&clock, Duration::from_millis(400));
    let mut ports = Ports {
        clock,
        ..campaign_ports(target)
    };
    let mut config = executions(2, 10);
    config.progress = ProgressInterval::Duration(Duration::from_secs(1));
    campaign(&mut ports, &config).unwrap();
    // Three executions take 1.2 seconds, and the next second counts from there.
    assert_eq!(progress(&ports.events.events), [3, 6, 9]);
}

#[test]
fn the_first_timeout_is_told_once() {
    let target = SyntheticTarget::new().times_out(|input| input.len() > 20);
    let mut ports = campaign_ports(target);
    let summary = campaign(&mut ports, &executions(6, 3000)).unwrap();
    let timeouts = summary.findings[&FindingKind::TimedOut];
    assert!(timeouts.dropped() > 0, "there were many: {timeouts:?}");

    let first = ports.findings.saved[0].execution;
    assert!(first > u64::try_from(SEEDS.len()).unwrap());
    assert_eq!(lost(&ports.events.events), [first]);
    assert_eq!(
        summary.reproducibility,
        Reproducibility::Lost { execution: first }
    );
}

#[test]
fn a_crash_does_not_make_it_less_reproducible() {
    let mut ports = campaign_ports(target());
    let summary = campaign(&mut ports, &executions(6, 3000)).unwrap();
    assert!(!summary.findings.is_empty());
    assert_eq!(lost(&ports.events.events), []);
    assert_eq!(summary.reproducibility, Reproducibility::Kept);
}

#[test]
fn a_pair_of_sinks_gets_every_event() {
    let usual = campaign_ports(target());
    let mut ports = Ports {
        executor: usual.executor,
        corpus: usual.corpus,
        findings: usual.findings,
        feedback: usual.feedback,
        scheduler: usual.scheduler,
        stages: usual.stages,
        events: (usual.events.clone(), ((), usual.events)),
        clock: usual.clock,
        stop: usual.stop,
    };
    campaign(&mut ports, &executions(0, 2000)).unwrap();
    let (first, ((), second)) = ports.events;
    assert!(first.events.len() > 5);
    assert_eq!(first.events, second.events);
}
