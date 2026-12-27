/*
 * @file trimming.rs
 * @brief What trimming removes, what it keeps, and what is saved about it.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.5.0
 * @copyright Apache-2.0
 */

//! @brief What trimming removes, what it keeps, and what is saved about it.

use std::cell::RefCell;
use std::rc::Rc;

use splicefuzz_core::Verdict;
use splicefuzz_core::coverage::{Buckets, Classified, Novelty, Positions, Raw, Trace};
use splicefuzz_core::lineage::{EntryId, Lineage};
use splicefuzz_core::mutation::{MutationOp, apply_all};
use splicefuzz_engine::{
    CampaignConfig, Corpus as _, Event, Executor as _, Ports, Schedule, StopReason, Trimming,
    campaign,
};
use splicefuzz_mutators::Havoc;
use splicefuzz_synthetic::{
    MemoryCorpus, MemoryFindings, MemoryPorts, StopFlag, SyntheticTarget, ports, scheduled,
};

use crate::support::{After, Before, MAX_LEN, SEEDS, executions, havoc};

/// @brief A configuration with trimming.
///
/// @param seed The seed.
///
/// @param budget The executions.
///
/// @param schedule The schedule.
///
/// @return The configuration.
fn trimming(seed: u64, budget: u64, schedule: Schedule) -> CampaignConfig {
    CampaignConfig {
        schedule,
        trim: 512.try_into().ok(),
        ..executions(seed, budget)
    }
}

/// @brief Takes the trimmings.
///
/// @param events The events of a campaign.
///
/// @return Each one, in order.
fn trimmings(events: &[Event]) -> Vec<Trimming> {
    let trimming = |event: &Event| match event {
        Event::EntryTrimmed(trimming) => Some(*trimming),
        _ => None,
    };
    events.iter().filter_map(trimming).collect()
}

/// @brief Classifies what a target without crashes reaches with an input.
///
/// @param target The target.
///
/// @param input The input.
///
/// @return The trace.
fn reached(target: &mut SyntheticTarget, input: &[u8]) -> Trace<Classified> {
    let mut trace: Trace<Raw> = Trace::new();
    target.run(input, &mut trace).unwrap();
    trace.classify(&Buckets::Classic)
}

/// @brief A target of which a part changes between runs.
///
/// @return The target. Its last two positions are the ones that change.
fn target() -> SyntheticTarget {
    SyntheticTarget::new()
        .stages(6, "FUZZ")
        .loops(b'/')
        .loops(b' ')
        .flickers(2)
}

#[test]
fn a_trimmed_entry_reaches_the_same_is_not_longer_and_is_rebuilt() {
    let long = format!("GET / HTTP/1.1{}", "x".repeat(40));
    for (seed, schedule) in [
        (1, Schedule::Explore),
        (2, Schedule::Fast),
        (3, Schedule::Uniform),
    ] {
        let config = trimming(seed, 30_000, schedule);
        let inputs = Rc::new(RefCell::new(Vec::new()));
        let seen = inputs.clone();
        let executor = Before {
            executor: target(),
            hook: move |input: &[u8]| seen.borrow_mut().push(input.to_vec()),
        };
        let mut ports = scheduled(ports(executor, [long.as_str(), "key"], havoc()), &config);
        let summary = campaign(&mut ports, &config).unwrap();
        let inputs = inputs.borrow();
        let events = &ports.events.events;

        // The positions that change between runs are the last ones.
        let mut unstable = Positions::new(target().map_len());
        let mut some = Trace::new();
        some.reset(target().map_len());
        let clean = some.classify(&Buckets::Classic);
        let mut some = Trace::new();
        some.reset(target().map_len());
        some.counts_mut()[target().map_len() - 2..].fill(1);
        let changing = some.classify(&Buckets::Classic);
        unstable.add_differences(&clean, &changing).unwrap();

        let mut fresh = target();
        let mut shorter = 0;
        for event in events {
            let Event::EntryAdded {
                entry, execution, ..
            } = event
            else {
                continue;
            };
            let before = &inputs[usize::try_from(*execution).unwrap() - 1];
            let after = ports.corpus.bytes(*entry);
            assert!(!after.is_empty() || before.is_empty());
            assert!(after.len() <= before.len());
            shorter += u32::from(after.len() < before.len());
            let [before, after] = [before, after].map(|input| reached(&mut fresh, input));
            assert!(before.is_same(&after, &unstable).unwrap());
        }
        assert!(shorter > 2, "{shorter}");

        for (number, lineage) in (2..).zip(&ports.corpus.added) {
            let entry = EntryId::new(number);
            let Lineage::Derived { parent, ops } = lineage else {
                panic!("only a seed comes from nothing");
            };
            assert!(*parent < entry);
            let mut rebuilt = ports.corpus.bytes(*parent).to_vec();
            apply_all(&mut rebuilt, ops, MAX_LEN).unwrap();
            assert_eq!(rebuilt, ports.corpus.bytes(entry));
        }
        for found in &ports.findings.saved {
            let Lineage::Derived { parent, ops } = &found.lineage else {
                panic!("a finding is never a seed");
            };
            let mut rebuilt = ports.corpus.bytes(*parent).to_vec();
            apply_all(&mut rebuilt, ops, MAX_LEN).unwrap();
            assert_eq!(rebuilt, found.input);
        }

        let told = trimmings(events);
        let sum = |part: fn(&Trimming) -> usize| told.iter().map(part).sum::<usize>();
        let trimmed = summary.queue.trimmed;
        assert_eq!(
            trimmed.executions,
            told.iter().map(|one| u64::from(one.executions)).sum()
        );
        assert_eq!(
            trimmed.bytes,
            (sum(|one| one.before) - sum(|one| one.after)) as u64
        );
        let entries = told.iter().filter(|one| one.after < one.before).count();
        assert_eq!(trimmed.entries, entries as u64);
        assert_eq!(summary.executions, 30_000, "they are part of the budget");
        assert_eq!(inputs.len(), 30_000);
    }
}

/// @brief A target that goes through its input and needs none of it but a word.
///
/// @return The target, whose second position is reached with an `F` at the start.
fn flat() -> SyntheticTarget {
    SyntheticTarget::new().stages(6, "FUZZ")
}

/// @brief Runs only the seeds.
///
/// @param target The target.
///
/// @param seeds The seeds.
///
/// @param config The configuration.
///
/// @return The ports after it.
fn start(
    target: SyntheticTarget,
    seeds: &[&str],
    config: &CampaignConfig,
) -> MemoryPorts<SyntheticTarget, Havoc> {
    let mut ports = scheduled(ports(target, seeds.iter().copied(), havoc()), config);
    campaign(&mut ports, config).unwrap();
    ports
}

#[test]
fn a_shorter_seed_is_an_entry_that_comes_from_it() {
    let config = trimming(1, 400, Schedule::Uniform);
    let ports = start(flat(), &["F234567890123456", "abc"], &config);
    let corpus = &ports.corpus;
    assert_eq!(
        corpus.bytes(EntryId::new(0)),
        b"F234567890123456",
        "never written again"
    );
    // The third entry is the short form of the first one: blocks of 8 and of 4.
    let delete = |offset, len: u32| MutationOp::Delete {
        offset,
        len: len.try_into().unwrap(),
    };
    let lineage = Lineage::Derived {
        parent: EntryId::new(0),
        ops: vec![delete(8, 8), delete(4, 4)],
    };
    assert_eq!(corpus.added[0], lineage);
    assert_eq!(corpus.bytes(EntryId::new(2)), b"F234");

    let events = &ports.events.events;
    let place = events
        .iter()
        .position(|event| matches!(event, Event::EntryAdded { .. }))
        .unwrap();
    assert_eq!(
        events[place],
        Event::EntryAdded {
            entry: EntryId::new(2),
            parent: EntryId::new(0),
            operations: 2,
            execution: 1,
            novelty: Novelty::Nothing,
            positions: 2,
        }
    );
    let trimming = trimmings(events)[0];
    assert_eq!(events[place + 1], Event::EntryTrimmed(trimming));
    assert_eq!(
        trimming,
        Trimming {
            entry: EntryId::new(2),
            execution: 5 + u64::from(trimming.executions),
            executions: trimming.executions,
            before: 16,
            after: 4,
        }
    );
    // It is mutated in the place of the seed, which is not read again.
    let zero = EntryId::new(0);
    assert_eq!(
        corpus.reads.iter().filter(|entry| **entry == zero).count(),
        1
    );
    assert!(corpus.reads.contains(&EntryId::new(2)));
}

#[test]
fn trimming_stops_at_its_limit_and_at_the_budget() {
    let long = "F".to_owned() + &"/".repeat(63);
    let seeds = [long.as_str()];
    let target = || flat().loops(b'/');
    for limit in [1, 2, 7] {
        let mut config = trimming(1, 1000, Schedule::Uniform);
        config.trim = limit.try_into().ok();
        let ports = start(target(), &seeds, &config);
        let told = trimmings(&ports.events.events);
        assert_eq!(told[0].executions, limit);
        assert!(told.iter().all(|one| one.executions <= limit));
    }
    for budget in 5..40 {
        let ports = start(target(), &seeds, &trimming(1, budget, Schedule::Uniform));
        let Some(Event::Finished(summary)) = ports.events.events.last() else {
            panic!("it ends");
        };
        assert_eq!(
            (summary.executions, summary.stop),
            (budget, StopReason::BudgetSpent)
        );
        // What was removed until then is not lost.
        let kept = &ports.corpus;
        if kept.entry_count() > 2 {
            assert!(budget > 20, "the seed is trimmed first");
            continue;
        }
        let last = kept.bytes(EntryId::new(kept.entry_count() - 1));
        let removed = u64::try_from(long.len() - last.len()).unwrap();
        assert_eq!(summary.queue.trimmed.bytes, removed);
    }
}

#[test]
fn an_entry_that_is_late_once_is_not_trimmed_further() {
    let mut calls = 0;
    let executor = After {
        executor: flat(),
        hook: move |_: &[u8], verdict: &mut Verdict, _: &mut Trace<Raw>| {
            calls += 1;
            if calls == 7 {
                *verdict = Verdict::TimedOut;
            }
        },
    };
    let config = trimming(1, 30, Schedule::Uniform);
    let mut ports = scheduled(
        ports(executor, ["F23456789012345678901234"], havoc()),
        &config,
    );
    campaign(&mut ports, &config).unwrap();
    // The first block went away before it.
    let told = trimmings(&ports.events.events)[0];
    assert_eq!((told.executions, told.before, told.after), (2, 24, 16));
    let [found] = &ports.findings.saved[..] else {
        panic!("{:?}", ports.findings.saved);
    };
    assert_eq!((found.execution, found.input.len()), (7, 8));
    let Lineage::Derived { parent, ops } = &found.lineage else {
        panic!("it comes from the seed");
    };
    assert_eq!((parent.number(), ops.len()), (0, 2));
}

#[test]
fn an_entry_is_not_lost_if_something_fails_while_it_is_trimmed() {
    let run = |fails_at: Option<u64>| {
        let config = trimming(1, 3000, Schedule::Uniform);
        let mut target = flat().loops(b'/');
        if let Some(call) = fails_at {
            target = target.fails_at(call);
        }
        let mut ports = scheduled(ports(target, SEEDS, havoc()), &config);
        let result = campaign(&mut ports, &config);
        (result.is_ok(), ports.corpus, ports.events.events)
    };
    let (_, whole, events) = run(None);
    let first = events
        .iter()
        .find_map(|event| match event {
            Event::EntryAdded {
                entry,
                execution,
                novelty,
                ..
            } if novelty.is_new() => Some((*entry, *execution)),
            _ => None,
        })
        .unwrap();
    // It fails in a run of its calibration, or in one of its trimming.
    for call in [first.1 + 1, first.1 + 5] {
        let (ended_well, corpus, events) = run(Some(call));
        assert!(!ended_well);
        assert_eq!(corpus.entry_count(), first.0.number() + 1);
        assert!(corpus.bytes(first.0).len() >= whole.bytes(first.0).len());
        assert!(matches!(
            events.last(),
            Some(Event::EntryAdded { execution, .. }) if *execution == first.1
        ));
    }
}

#[test]
fn what_the_corpus_and_the_findings_cannot_do_ends_the_campaign() {
    let config = trimming(1, 3000, Schedule::Explore);
    let usual = || scheduled(ports(flat(), ["F23456789"], havoc()), &config);
    let mut broken = Ports {
        corpus: MemoryCorpus::new(["F23456789"]).fails_to_add_at(1),
        ..usual()
    };
    let error = campaign(&mut broken, &config).unwrap_err();
    assert!(error.to_string().contains("execution 1"), "{error}");
    assert_eq!(broken.corpus.entry_count(), 1);

    let target = flat().times_out(|input| input.len() < 9);
    let mut broken = Ports {
        findings: MemoryFindings::default().fails_at(1),
        ..scheduled(ports(target, ["F23456789"], havoc()), &config)
    };
    campaign(&mut broken, &config).unwrap_err();
    assert_eq!(broken.findings.saved, []);
}

#[test]
fn a_stop_is_honored_between_two_attempts() {
    let stop = StopFlag::default();
    let request = stop.clone();
    let mut calls = 0;
    let executor = Before {
        executor: flat(),
        hook: move |_: &[u8]| {
            calls += 1;
            if calls == 7 {
                request.request();
            }
        },
    };
    let config = trimming(1, 3000, Schedule::Explore);
    let mut ports = Ports {
        stop,
        ..scheduled(ports(executor, ["F234567890123456"], havoc()), &config)
    };
    let summary = campaign(&mut ports, &config).unwrap();
    assert_eq!(
        (summary.executions, summary.stop),
        (7, StopReason::StopRequested)
    );
    assert_eq!(trimmings(&ports.events.events)[0].executions, 2);
}

#[test]
fn a_blind_campaign_trims_nothing() {
    let config = trimming(1, 500, Schedule::Explore);
    let target = SyntheticTarget::new();
    let ports = start(target, &["F234567890123456"], &config);
    assert_eq!(trimmings(&ports.events.events), []);
    assert_eq!(ports.corpus.entry_count(), 1);
}
