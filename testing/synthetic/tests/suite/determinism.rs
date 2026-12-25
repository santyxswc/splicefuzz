/*
 * @file determinism.rs
 * @brief What repeats when a campaign is run again, and what it depends on.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

//! @brief What repeats when a campaign is run again, and what it depends on.

use std::cell::RefCell;
use std::rc::Rc;
use std::time::Duration;

use splicefuzz_core::lineage::EntryId;
use splicefuzz_engine::{Budget, CampaignConfig, Ports, ProgressInterval, Summary, campaign};
use splicefuzz_synthetic::{ManualClock, SavedFinding, SyntheticTarget, ports, without_times};

use crate::support::{Before, SEEDS, Watched, campaign_ports, executions, havoc, target};

/// @brief Everything that can be observed of a campaign, apart from the times.
type Observed = (
    Vec<Vec<u8>>,
    Vec<EntryId>,
    Vec<SavedFinding>,
    Vec<splicefuzz_engine::Event>,
);

/// @brief Runs a campaign and keeps everything that can be observed.
///
/// @param target The target.
///
/// @param clock The clock.
///
/// @param config The configuration.
///
/// @return The inputs, the reads, the findings and the events without times, and
/// the summary.
fn observe(
    target: SyntheticTarget,
    clock: ManualClock,
    config: &CampaignConfig,
) -> (Observed, Summary) {
    let mut inputs = Vec::new();
    let executor = Before {
        executor: target,
        hook: |input: &[u8]| inputs.push(input.to_vec()),
    };
    let mut ports = Ports {
        clock,
        ..ports(executor, SEEDS, havoc())
    };
    let summary = campaign(&mut ports, config).unwrap();
    let Ports {
        corpus,
        findings,
        events,
        ..
    } = ports;
    let events = without_times(&events.events);
    ((inputs, corpus.reads, findings.saved, events), summary)
}

#[test]
fn the_same_seed_gives_the_same_campaign_whatever_the_clock_says() {
    let config = executions(42, 6000);
    assert!(config.is_deterministic());
    let target = || target().times_out(|input| input.len() == 60);
    let (first, summary) = observe(target(), ManualClock::default(), &config);
    assert!(first.2.len() > 10, "there is something to compare");

    let slow = ManualClock::default();
    slow.advance(Duration::from_secs(5));
    let target = target().takes(&slow, Duration::from_secs(3600));
    let (second, slow_summary) = observe(target, slow, &config);
    assert_eq!(first, second);
    assert_eq!(slow_summary.elapsed, Duration::from_secs(5 + 6000 * 3600));
    assert_eq!(
        summary,
        Summary {
            elapsed: summary.elapsed,
            ..slow_summary
        }
    );
}

#[test]
fn a_campaign_that_the_clock_ended_is_repeated_by_its_executions() {
    let clock = ManualClock::default();
    let timed = CampaignConfig {
        budget: Budget::Duration(Duration::from_secs(3)),
        progress: ProgressInterval::Duration(Duration::from_secs(1)),
        ..executions(9, 0)
    };
    assert!(!timed.is_deterministic());
    let slow = target().takes(&clock, Duration::from_millis(1));
    let (first, summary) = observe(slow, clock, &timed);
    assert_eq!(summary.executions, 3000);

    let again = executions(9, summary.executions);
    let (second, _) = observe(target(), ManualClock::default(), &again);
    assert_eq!((first.0, first.1, first.2), (second.0, second.1, second.2));
}

#[test]
fn different_seeds_give_different_campaigns() {
    let run = |seed| observe(target(), ManualClock::default(), &executions(seed, 500)).0;
    let (one, two) = (run(1), run(2));
    assert_eq!(one.0[..3], two.0[..3], "the seeds are run in order");
    assert_ne!(one.0, two.0);
    assert_ne!(one.1, two.1);
    assert_ne!(one.2, two.2);
}

#[test]
fn the_beginning_of_a_known_campaign() {
    // The parents change only if the streams, the scheduler or the generator
    // change, and with them every campaign changes. The inputs also depend on
    // the mutator, which can change between versions. Both must be on purpose.
    let ((inputs, reads, ..), _) = observe(target(), ManualClock::default(), &executions(7, 11));
    let parents: Vec<u32> = reads[3..].iter().map(|entry| entry.number()).collect();
    let mutated: Vec<String> = inputs[3..]
        .iter()
        .map(|input| input.escape_ascii().to_string())
        .collect();
    assert_eq!(parents, [0, 0, 2, 1, 2, 1, 2, 0]);
    assert_eq!(
        mutated,
        [
            r"[\xfc\x01\x94\xa9\xa0l\x16\x16\nyl\x16/\x16/\x83\x83q\xff\xf0\x00\x00\x16\x16\x16\x16\xec\x16",
            r"28",
            r"\xb6\xa3ey=clx\x00",
            r"5T5\x1f>x>x",
            r"key=valuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuue",
            r"\xff\xff\xfe\x8e\x8e\x8e\x8e\x8e\x8e\x8e\xff\xf6\x8e\x9duuu\'\x10\x8e\x8e\x8e\x8e\x8e\x8e\x8e\x8e\x8e\x8e\x8e\x8e\x8e\x8e\x8e\x02\x00\x8e\x8e\x8e\x8e\x8e\x8e\x8e\x8e\x8e\x8e\x8e\x8e\x02\x00",
            r"\x91\x91\x91\x91\x91\x91\x91\x91\x91\x91\x91\x91\x91\x91\x00\x00\x03;\x9a\xca\x00\x91\x91\x91\x91\x91\x91\x91\x91r\x91\x94\x91\x91\x91\x91\x91\x91\x91\x91\x91\x9d\x91q\x91\x91\x91\x1f\x8e\x91\x91\x91\x91\x91\x91\x91\x91\x91\x91\x91\x91\x91e",
            r"\xfa\xc0L"
        ]
    );
}

#[test]
fn the_buffers_are_used_again() {
    let places = Rc::new(RefCell::new(Vec::new()));
    let mutator = Watched {
        mutator: havoc(),
        places: Rc::clone(&places),
    };
    let mut ports = ports(target(), SEEDS, mutator);
    campaign(&mut ports, &executions(1, 20_000)).unwrap();
    let places = places.borrow();
    assert_eq!(places.len(), 20_000 - SEEDS.len());
    let (warm_up, steady) = places.split_at(2000);
    let last = warm_up.last().unwrap();
    assert!(steady.iter().all(|place| place == last));
}

#[test]
fn a_campaign_can_follow_another_with_the_same_ports() {
    let mut ports = campaign_ports(target());
    let first = campaign(&mut ports, &executions(4, 1000)).unwrap();
    let second = campaign(&mut ports, &executions(4, 1000)).unwrap();
    assert_eq!(first, second, "nothing of the first is left in the engine");
}
