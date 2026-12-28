/*
 * @file endings.rs
 * @brief When a campaign ends, and with which error.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

//! @brief When a campaign ends, and with which error.

use std::error::Error as _;
use std::num::{NonZeroU32, NonZeroUsize};
use std::time::Duration;

use splicefuzz_core::lineage::EntryId;
use splicefuzz_core::rng::Rng;
use splicefuzz_engine::{
    Budget, CampaignConfig, CampaignError, Choice, Event, Ports, Scheduler, StopReason, campaign,
};
use splicefuzz_synthetic::{
    Injected, ManualClock, MemoryCorpus, MemoryFindings, StopFlag, SyntheticTarget, ports,
};

use crate::support::{Before, SEEDS, campaign_ports, crash, executions, havoc, target};

/// @brief Tells whether a campaign announced its end.
///
/// @param events Its events.
///
/// @return Whether there is such an event.
fn finished(events: &[Event]) -> bool {
    events
        .iter()
        .any(|event| matches!(event, Event::Finished(_)))
}

#[test]
fn a_budget_in_executions_is_exact() {
    for budget in [0, 1, 2, 3, 4, 1000] {
        let mut ports = campaign_ports(target());
        let summary = campaign(&mut ports, &executions(0, budget)).unwrap();
        assert_eq!(summary.executions, budget);
        assert_eq!(ports.executor.calls(), budget);
        assert_eq!(summary.stop, StopReason::BudgetSpent);
    }
}

#[test]
fn a_budget_in_time_ends_when_the_clock_reaches_it() {
    let clock = ManualClock::default();
    let target = target().takes(&clock, Duration::from_millis(300));
    let mut ports = Ports {
        clock,
        ..campaign_ports(target)
    };
    let config = CampaignConfig::new(0, Budget::Duration(Duration::from_secs(3)));
    let summary = campaign(&mut ports, &config).unwrap();
    assert_eq!(summary.executions, 10);
    assert_eq!(summary.stop, StopReason::BudgetSpent);
    assert_eq!(summary.elapsed, Duration::from_secs(3));
}

#[test]
fn a_stop_ends_it_before_the_next_execution() {
    // During a seed, and during a mutated input.
    for stop_at in [2, 50] {
        let stop = StopFlag::default();
        let request = stop.clone();
        let mut calls = 0;
        let executor = Before {
            executor: target(),
            hook: move |_: &[u8]| {
                calls += 1;
                if calls == stop_at {
                    request.request();
                }
            },
        };
        let mut ports = Ports {
            stop,
            ..ports(executor, SEEDS, havoc())
        };
        let summary = campaign(&mut ports, &executions(0, 1000)).unwrap();
        assert_eq!(summary.executions, stop_at);
        assert_eq!(ports.executor.executor.calls(), stop_at);
        assert_eq!(summary.stop, StopReason::StopRequested);
        assert_eq!(ports.events.events.last(), Some(&Event::Finished(summary)));
    }
}

#[test]
fn a_stop_after_the_last_execution_changes_nothing() {
    let mut ports = campaign_ports(target());
    ports.stop.request();
    let summary = campaign(&mut ports, &executions(0, 0)).unwrap();
    assert_eq!(summary.stop, StopReason::BudgetSpent);
}

#[test]
fn there_has_to_be_a_seed() {
    let mut ports = ports(target(), [""; 0], havoc());
    let error = campaign(&mut ports, &executions(0, 10)).unwrap_err();
    assert_eq!(error, CampaignError::NoSeeds);
    assert_eq!(error.to_string(), "the corpus has no seeds");
    assert!(error.source().is_none());
    assert_eq!(ports.events.events, []);
}

#[test]
fn there_has_to_be_a_seed_that_completes() {
    let target = SyntheticTarget::new().crashes(11, |_| true);
    let mut ports = campaign_ports(target);
    let error = campaign(&mut ports, &executions(0, 10)).unwrap_err();
    assert_eq!(error, CampaignError::NoUsableSeed { seeds: 3 });
    assert_eq!(
        error.to_string(),
        "no seed is left to mutate: all 3 crashed, timed out or went over a limit"
    );
    assert_eq!(ports.executor.calls(), 3);
    assert_eq!(ports.findings.saved.len(), 3);
    assert!(!finished(&ports.events.events));
}

#[test]
fn a_target_that_cannot_be_run_is_not_a_finding() {
    for call in [2, 9] {
        let target = SyntheticTarget::new()
            .crashes(6, |input| {
                !SEEDS.iter().any(|seed| seed.as_bytes() == input)
            })
            .fails_at(call);
        let mut ports = campaign_ports(target);
        let error = campaign(&mut ports, &executions(0, 100)).unwrap_err();
        let source = Injected { call };
        assert_eq!(
            error,
            CampaignError::Executor {
                execution: call,
                source,
            }
        );
        assert_eq!(
            error.to_string(),
            format!("execution {call} could not take place")
        );
        assert_eq!(error.source().unwrap().to_string(), source.to_string());
        assert_eq!(ports.executor.calls(), call, "it was not tried again");
        assert!(
            ports
                .findings
                .saved
                .iter()
                .all(|found| found.execution < call)
        );
        assert!(!finished(&ports.events.events));
    }
}

#[test]
fn a_seed_that_cannot_be_read_ends_it() {
    for call in [2, 9] {
        let mut ports = campaign_ports(target());
        ports.corpus = MemoryCorpus::new(SEEDS).fails_at(call);
        let error = campaign(&mut ports, &executions(0, 100)).unwrap_err();
        let source = Injected { call };
        let CampaignError::Corpus { entry, .. } = error else {
            panic!("{error:?}");
        };
        assert_eq!(error, CampaignError::Corpus { entry, source });
        if call == 2 {
            assert_eq!(entry, EntryId::new(1));
            assert_eq!(error.to_string(), "entry 1 of the corpus cannot be read");
        }
        assert_eq!(error.source().unwrap().to_string(), source.to_string());
        assert_eq!(ports.executor.calls(), call - 1);
        assert!(!finished(&ports.events.events));
    }
}

#[test]
fn a_finding_that_cannot_be_saved_ends_it() {
    let target = SyntheticTarget::new().crashes(6, |input| input != b"seed");
    let mut ports = ports(target, ["bad", "seed"], havoc());
    ports.findings = MemoryFindings::default().fails_at(2);
    let error = campaign(&mut ports, &executions(0, 100)).unwrap_err();
    let execution = ports.executor.calls();
    let source = Injected { call: 2 };
    assert_eq!(error, CampaignError::Findings { execution, source });
    assert_eq!(
        error.to_string(),
        format!("the finding of execution {execution} cannot be saved")
    );
    assert_eq!(error.source().unwrap().to_string(), source.to_string());

    assert_eq!(ports.findings.saved.len(), 1, "the first one stays");
    let announced: Vec<_> = ports
        .events
        .events
        .iter()
        .filter_map(|event| match event {
            Event::FindingRecorded {
                kind, execution, ..
            } => Some((*kind, *execution)),
            _ => None,
        })
        .collect();
    assert_eq!(announced, [(crash(6), 1)]);
    assert!(!finished(&ports.events.events));
}

/// @brief A scheduler with a bug: it counts from 1.
struct OffByOne;

impl Scheduler for OffByOne {
    /// @brief Chooses the parent after the last.
    ///
    /// @param parents How many there are.
    ///
    /// @param _rng Not used.
    ///
    /// @return A position that does not exist.
    fn choose(&mut self, parents: NonZeroUsize, _rng: &mut Rng) -> Choice {
        Choice {
            position: parents.get(),
            energy: NonZeroU32::MIN,
        }
    }
}

#[test]
fn a_scheduler_with_a_bug_is_an_error_and_not_a_panic() {
    let usual = campaign_ports(target());
    let mut ports = Ports {
        executor: usual.executor,
        corpus: usual.corpus,
        findings: usual.findings,
        feedback: usual.feedback,
        scheduler: OffByOne,
        stages: usual.stages,
        events: (),
        clock: usual.clock,
        stop: usual.stop,
    };
    let error = campaign(&mut ports, &executions(0, 100)).unwrap_err();
    assert_eq!(
        error,
        CampaignError::Scheduler {
            chosen: 3,
            parents: 3,
        }
    );
    assert_eq!(
        error.to_string(),
        "the scheduler chose position 3 among 3 parents"
    );
    assert!(error.source().is_none());
}
