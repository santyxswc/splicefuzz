/*
 * @file resuming.rs
 * @brief A campaign that is cut anywhere goes on as if it had not been.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.8.0
 * @copyright Apache-2.0
 */

//! @brief A campaign that is cut anywhere goes on as if it had not been.

use std::num::{NonZeroU32, NonZeroU64};
use std::time::Duration;

use splicefuzz_core::comparison::{Comparison, Comparisons, Kind, Operand, Site, Width};
use splicefuzz_core::coverage::Novelty;
use splicefuzz_core::dictionary::Dictionary;
use splicefuzz_core::lineage::{EntryId, Lineage, encode};
use splicefuzz_core::mutation::CarriedBytes;
use splicefuzz_core::rng::Rng;
use splicefuzz_core::{Fnv, Signal, Verdict};
use splicefuzz_engine::{
    Budget, CampaignConfig, CampaignError, Checkpoints, ComparisonLog, Corpus as _, Cost, Deadline,
    DeadlineRule, Event, Executor as _, FindingKind, Memento, MementoError, Mutations, Parts,
    Ports, Reader, RestoreError, Restored, Schedule, StopReason, Subject, Summary, TakenBack,
    Writer, campaign, resumable, resume,
};
use splicefuzz_mutators::Stages;
use splicefuzz_synthetic::{
    ManualClock, MemoryCorpus, StagedPorts, SyntheticTarget, without_times,
};

use crate::mutations::{defaults, shipped};
use crate::support::SEEDS;

/// @brief The ports of these tests.
type Campaign = StagedPorts<SyntheticTarget, Stages>;

/// @brief What the campaigns here are about.
const SUBJECT: Subject = Subject {
    program_len: 11,
    program: 22,
    parameters: 33,
};

/// @brief Changes a list that a memento is restored with.
type Change<'a, T> = &'a dyn Fn(&mut Vec<T>);

/// @brief Asks for a memento before each execution.
///
/// @param every Most executions between two of them.
///
/// @return The request.
fn every(every: u64) -> Checkpoints {
    Checkpoints {
        every: Some(NonZeroU64::new(every).unwrap()),
        subject: SUBJECT,
    }
}

/// @brief A target with something of everything: a word that is found one byte at a time,
/// a loop, positions that change, bugs, an input that takes too long, and comparisons.
///
/// @return The target.
fn target() -> SyntheticTarget {
    SyntheticTarget::new()
        .stages(6, "GEX")
        .loops(b'/')
        .flickers(4)
        .crashes(11, |input| input.first().is_some_and(|byte| *byte >= 0xf0))
        .times_out(|input| input.len() == 61)
        .delays(
            |input| input.len() == 59,
            Verdict::Completed { exit_code: 0 },
        )
        .goes_over(|input| input.len() == 57)
        .doubts(7, |input| input.ends_with(b"??"))
        .compares(|input| {
            let operand = |bytes: &[u8]| Operand::new(bytes, false).unwrap();
            let start = input.get(..2).unwrap_or(b"--");
            ComparisonLog::Read(Comparisons {
                list: vec![Comparison {
                    site: Site {
                        module: 0,
                        offset: 1,
                    },
                    kind: Kind::Integer {
                        width: Width::Two,
                        is_first_constant: true,
                    },
                    first: operand(b"PK"),
                    second: operand(start),
                }],
                ..Comparisons::default()
            })
        })
}

/// @brief The words of the user in these tests.
///
/// @return They.
fn words() -> Dictionary {
    let tokens = [&b"GET"[..], b"HOST"].map(|word| CarriedBytes::new(word).unwrap());
    Dictionary::new(tokens.to_vec())
}

/// @brief A configuration with every stage on.
///
/// @param executions The budget.
///
/// @return It.
fn everything(executions: u64) -> CampaignConfig {
    CampaignConfig {
        mutations: Mutations {
            walk: NonZeroU32::new(300),
            comparisons: true,
            auto_dictionary: true,
            ..Mutations::new()
        },
        ..defaults(5, executions)
    }
}

/// @brief Puts the ports of a new campaign together.
///
/// @param config The configuration.
///
/// @return They.
fn fresh(config: &CampaignConfig) -> Campaign {
    around(target(), config)
}

/// @brief Does the same with another target.
///
/// @param target The target.
///
/// @param config The configuration.
///
/// @return They.
fn around(target: SyntheticTarget, config: &CampaignConfig) -> Campaign {
    shipped(target, &SEEDS, config, &words())
}

/// @brief Makes the ports of another process, which finds what the memento speaks of.
///
/// @param before The campaign that was cut. It can be further than the memento.
///
/// @param config The configuration.
///
/// @param memento The memento.
///
/// @return The ports.
fn after(before: &Campaign, config: &CampaignConfig, memento: &Memento) -> Campaign {
    after_with(target(), before, config, memento)
}

/// @brief Does the same with another target.
///
/// @param target The target, which was not run yet.
///
/// @param before The campaign that was cut.
///
/// @param config The configuration.
///
/// @param memento The memento.
///
/// @return The ports.
fn after_with(
    target: SyntheticTarget,
    before: &Campaign,
    config: &CampaignConfig,
    memento: &Memento,
) -> Campaign {
    let mut ports = around(target.after(memento.executions()), config);
    let entries = (0..memento.entries()).map(|entry| before.corpus.bytes(EntryId::new(entry)));
    ports.corpus = MemoryCorpus::new(entries);
    ports
}

/// @brief Gives the findings that a memento speaks of.
///
/// @param before The campaign that was cut.
///
/// @param memento The memento.
///
/// @return Their inputs.
fn findings(before: &Campaign, memento: &Memento) -> Vec<(FindingKind, Vec<u8>)> {
    let recorded = |kind| memento.findings().get(&kind).map_or(0, |one| one.recorded);
    let mut found: Vec<(FindingKind, Vec<u8>)> = Vec::new();
    for saved in &before.findings.saved {
        let same = found.iter().filter(|(kind, _)| *kind == saved.kind).count();
        if u64::try_from(same).unwrap() < recorded(saved.kind) {
            found.push((saved.kind, saved.input.clone()));
        }
    }
    found
}

/// @brief Puts a memento into the ports of another process.
///
/// @param before The campaign that was cut.
///
/// @param config The configuration.
///
/// @param bytes The memento.
///
/// @return The ports and the campaign.
fn restore(before: &Campaign, config: &CampaignConfig, bytes: &[u8]) -> (Campaign, Restored) {
    let memento = Memento::decode(bytes).unwrap();
    assert_eq!(memento.encode(), bytes);
    assert_eq!(memento.subject(), SUBJECT);
    let mut ports = after(before, config, &memento);
    let restored = put(before, config, &memento, &mut ports).unwrap();
    assert_eq!(restored.executions(), memento.executions());
    (ports, restored)
}

/// @brief Reads a memento into some ports.
///
/// @param before The campaign that was cut.
///
/// @param config The configuration.
///
/// @param memento The memento.
///
/// @param ports The ports.
///
/// @return The campaign.
///
/// @retval `Err(_)` It is refused.
fn put(
    before: &Campaign,
    config: &CampaignConfig,
    memento: &Memento,
    ports: &mut Campaign,
) -> Result<Restored, RestoreError<splicefuzz_synthetic::Injected>> {
    let map_len = ports.executor.map_len();
    let state = Parts {
        corpus: &mut ports.corpus,
        feedback: &mut ports.feedback,
        scheduler: &mut ports.scheduler,
        stages: &mut ports.stages,
    };
    Restored::new(memento, config, map_len, state, findings(before, memento))
}

/// @brief Compares a campaign that was resumed with one that was never cut.
///
/// @param whole The one that was not cut.
///
/// @param summary Its summary.
///
/// @param memento Where the other one was cut.
///
/// @param resumed The other one.
///
/// @param other Its summary.
fn compare(
    whole: &Campaign,
    summary: &Summary,
    memento: &Memento,
    resumed: &Campaign,
    other: &Summary,
) {
    let at = memento.executions();
    let count = whole.corpus.entry_count();
    assert_eq!(resumed.corpus.entry_count(), count, "{at}");
    for entry in (0..count).map(EntryId::new) {
        let entries = (whole.corpus.bytes(entry), resumed.corpus.bytes(entry));
        assert_eq!(entries.0, entries.1, "{at} {entry:?}");
    }
    let kept = usize::try_from(memento.entries() - memento.seeds()).unwrap();
    assert_eq!(resumed.corpus.added, whole.corpus.added[kept..], "{at}");

    // What the process ran before is another matter: it is another process.
    let saved = |campaign: &Campaign| {
        let mut saved = campaign.findings.saved.clone();
        for one in &mut saved {
            one.earlier.clear();
        }
        saved
    };
    let later = saved(whole).split_off(findings(whole, memento).len());
    assert_eq!(saved(resumed), later, "{at}");

    let events = without_times(&resumed.events.events);
    let (first, events) = events.split_first().unwrap();
    assert!(matches!(first, Event::Resumed { .. }));
    let later = usize::try_from(memento.log_len()).unwrap();
    assert_eq!(
        events,
        &without_times(&whole.events.events)[later..],
        "{at}"
    );
    let without_time = |summary: &Summary| Summary {
        elapsed: Duration::ZERO,
        ..summary.clone()
    };
    assert_eq!(without_time(other), without_time(summary), "{at}");
}

#[test]
fn a_campaign_goes_on_from_every_place_as_if_it_had_not_been_cut() {
    let all = everything(1500);
    let configs = [
        ("everything", all),
        (
            "fast",
            CampaignConfig {
                schedule: Schedule::Fast,
                ..all
            },
        ),
        ("no trimming", CampaignConfig { trim: None, ..all }),
        (
            "not favored",
            CampaignConfig {
                favored: false,
                ..all
            },
        ),
        ("uniform", all.uniform()),
        ("defaults", defaults(5, 1500)),
    ];
    for (name, config) in configs {
        let mut plain = fresh(&config);
        let expected = campaign(&mut plain, &config).unwrap();
        let mut whole = fresh(&config);
        let summary = resumable(&mut whole, &config, &every(1)).unwrap();
        // To be written down changes nothing.
        assert_eq!(summary, expected, "{name}");
        assert_eq!(whole.events.events, plain.events.events, "{name}");
        assert_eq!(whole.findings.saved, plain.findings.saved, "{name}");

        // One before each execution, one after the seeds and one at the end.
        let mementos = whole.findings.mementos.clone();
        assert!(mementos.len() >= 1501, "{name}: {}", mementos.len());
        // All the first ones once, and then some of each configuration.
        let (first, rest) = mementos.split_at(if name == "everything" { 150 } else { 0 });
        for bytes in first.iter().chain(rest.iter().step_by(41)) {
            let (mut ports, restored) = restore(&whole, &config, bytes);
            let memento = Memento::decode(bytes).unwrap();
            let checkpoints = Checkpoints {
                every: None,
                subject: SUBJECT,
            };
            let taken = TakenBack::default();
            let other = resume(&mut ports, &config, &checkpoints, restored, taken).unwrap();
            assert_eq!(ports.findings.mementos.len(), 0);
            compare(&whole, &summary, &memento, &ports, &other);
        }
    }
}

#[test]
fn a_campaign_whose_budget_is_spent_runs_nothing_more() {
    let config = everything(1000);
    let mut whole = fresh(&config);
    resumable(&mut whole, &config, &every(1)).unwrap();
    for bytes in whole.findings.mementos.iter().step_by(7) {
        let executions = Memento::decode(bytes).unwrap().executions();
        let spent = CampaignConfig {
            budget: Budget::Executions(executions),
            ..config
        };
        let (mut ports, restored) = restore(&whole, &spent, bytes);
        let taken = TakenBack::default();
        let summary = resume(&mut ports, &spent, &every(1000), restored, taken).unwrap();
        assert_eq!(summary.executions, executions);
        assert_eq!(summary.stop, StopReason::BudgetSpent);
    }
}

#[test]
fn a_campaign_that_is_cut_again_and_again_is_still_the_same() {
    let config = everything(4000);
    let mut whole = fresh(&config);
    let summary = campaign(&mut whole, &config).unwrap();

    let mut ports = fresh(&config);
    let mut budget = 0;
    let budgets = |budget| CampaignConfig {
        budget: Budget::Executions(budget),
        ..config
    };
    // It ends after a few executions, which is a clean stop in any place.
    let mut last = resumable(&mut ports, &budgets(0), &every(1000)).unwrap();
    assert_eq!((last.executions, last.stop), (0, StopReason::BudgetSpent));
    let mut times = 0;
    while last.executions < 4000 {
        budget += 1 + budget % 53;
        let bytes = ports.findings.mementos.last().unwrap().clone();
        let config = budgets(budget.min(4000));
        let (mut next, restored) = restore(&ports, &config, &bytes);
        // The findings of this process are only the new ones.
        let found = findings(&ports, &Memento::decode(&bytes).unwrap()).len();
        next.findings.saved = ports.findings.saved[..found].to_vec();
        let taken = TakenBack::default();
        last = resume(&mut next, &config, &every(1000), restored, taken).unwrap();
        times += 1;
        let Some(Event::Resumed { times: said, .. }) = next.events.events.first() else {
            panic!("the first event says that it goes on");
        };
        assert_eq!(*said, times);
        let memento = Memento::decode(next.findings.mementos.last().unwrap()).unwrap();
        assert_eq!(memento.resumes(), times);
        ports = next;
    }
    assert!(times > 100, "{times}");
    let entries = |campaign: &Campaign| {
        let count = campaign.corpus.entry_count();
        let bytes = (0..count).map(|entry| campaign.corpus.bytes(EntryId::new(entry)).to_vec());
        bytes.collect::<Vec<_>>()
    };
    assert_eq!(entries(&ports), entries(&whole));
    let inputs = |campaign: &Campaign| {
        let saved = campaign.findings.saved.iter();
        saved
            .map(|one| (one.kind, one.execution, one.input.clone()))
            .collect::<Vec<_>>()
    };
    assert_eq!(inputs(&ports), inputs(&whole));
    assert_eq!(last, summary);
}

#[test]
fn a_memento_is_made_when_it_is_due_and_not_before() {
    let at = |checkpoints: &Checkpoints| {
        let config = everything(1000);
        let mut ports = fresh(&config);
        resumable(&mut ports, &config, checkpoints).unwrap();
        let mementos = ports.findings.mementos.iter();
        let mementos = mementos.map(|bytes| Memento::decode(bytes).unwrap());
        mementos
            .map(|memento| memento.executions())
            .collect::<Vec<_>>()
    };
    assert_eq!(
        at(&Checkpoints {
            every: None,
            subject: SUBJECT
        }),
        []
    );
    // Before the first one, after the seeds, and at the end.
    let few = at(&every(1_000_000));
    assert!(
        matches!(few[..], [0, seeds, 1000] if seeds < 100),
        "{few:?}"
    );
    let seeds = few[1];
    let many = at(&every(300));
    assert_eq!(
        many,
        [0, seeds, seeds + 300, seeds + 600, seeds + 900, 1000]
    );
}

#[test]
fn the_clock_changes_nothing_and_the_time_before_the_cut_counts() {
    // Forward by hours, and at zero again in each process.
    let config = everything(1500);
    let mut whole = fresh(&config);
    let summary = campaign(&mut whole, &config).unwrap();
    let mut first = fresh(&config);
    let hour = Duration::from_secs(3600);
    first.executor = target().takes(&first.clock.clone(), hour);
    let half = CampaignConfig {
        budget: Budget::Executions(700),
        ..config
    };
    resumable(&mut first, &half, &every(200)).unwrap();
    let bytes = first.findings.mementos[3].clone();
    let (mut second, restored) = restore(&first, &config, &bytes);
    let memento = Memento::decode(&bytes).unwrap();
    let last = resume(
        &mut second,
        &config,
        &every(200),
        restored,
        TakenBack::default(),
    )
    .unwrap();
    let hours = u32::try_from(memento.executions()).unwrap();
    assert_eq!(last.elapsed, hour * hours);
    compare(&whole, &summary, &memento, &second, &last);

    // With a budget of time, what was spent before is spent.
    let config = CampaignConfig {
        budget: Budget::Duration(hour * 100),
        ..config
    };
    let mut first = fresh(&config);
    first.executor = target().takes(&first.clock.clone(), hour);
    assert_eq!(campaign(&mut first, &config).unwrap().executions, 100);
    let mut first = fresh(&config);
    first.executor = target().takes(&first.clock.clone(), hour);
    let clock = first.clock.clone();
    let stop = first.stop.clone();
    let mut cut = first;
    cut.executor = target().takes(&clock, hour).fails_at(61);
    assert!(resumable(&mut cut, &config, &every(1)).is_err());
    assert!(!splicefuzz_engine::StopSignal::is_requested(&stop));
    let bytes = cut.findings.mementos.last().unwrap().clone();
    let (mut second, restored) = restore(&cut, &config, &bytes);
    assert_eq!(restored.executions(), 60);
    let clock = ManualClock::default();
    second.executor = target().after(60).takes(&clock, hour);
    second.clock = clock;
    let last = resume(
        &mut second,
        &config,
        &every(1),
        restored,
        TakenBack::default(),
    )
    .unwrap();
    assert_eq!((last.executions, last.elapsed), (100, hour * 100));
}

#[test]
fn the_deadline_of_the_seeds_and_the_cost_in_time_are_kept() {
    let config = CampaignConfig {
        deadline: Deadline::Calibrated(DeadlineRule::default()),
        cost: Cost::Time,
        ..everything(400)
    };
    let mut first = fresh(&config);
    first.executor = target().takes(&first.clock.clone(), Duration::from_millis(30));
    resumable(&mut first, &config, &every(50)).unwrap();
    let chosen = first.executor.timeouts().to_vec();
    assert_eq!(chosen, [Duration::from_millis(300)]);
    let bytes = first.findings.mementos.last().unwrap().clone();
    let more = CampaignConfig {
        budget: Budget::Executions(500),
        ..config
    };
    let (mut second, restored) = restore(&first, &more, &bytes);
    resume(
        &mut second,
        &more,
        &every(50),
        restored,
        TakenBack::default(),
    )
    .unwrap();
    assert_eq!(second.executor.timeouts(), chosen);
    let again = |event: &Event| matches!(event, Event::DeadlineChosen { .. });
    assert!(!second.events.events.iter().any(again));
}

#[test]
fn a_memento_that_cannot_be_stored_ends_the_campaign() {
    let config = everything(500);
    let mut ports = fresh(&config);
    ports.findings = ports.findings.fails_to_store_at(3);
    let error = resumable(&mut ports, &config, &every(100)).unwrap_err();
    assert!(
        matches!(error, CampaignError::Checkpoint { .. }),
        "{error:?}"
    );
    assert!(error.to_string().contains("cannot be saved"), "{error}");
    assert!(std::error::Error::source(&error).is_some());
    // The one before can be resumed.
    let bytes = ports.findings.mementos.last().unwrap().clone();
    let mut whole = fresh(&config);
    let summary = campaign(&mut whole, &config).unwrap();
    let (mut second, restored) = restore(&ports, &config, &bytes);
    let last = resume(
        &mut second,
        &config,
        &every(100),
        restored,
        TakenBack::default(),
    )
    .unwrap();
    let memento = Memento::decode(&bytes).unwrap();
    compare(&whole, &summary, &memento, &second, &last);

    let mut ports = fresh(&config);
    ports.corpus = MemoryCorpus::new(SEEDS).fails_at(2);
    let error = resumable(&mut ports, &config, &every(100)).unwrap_err();
    assert!(matches!(error, CampaignError::Corpus { .. }), "{error:?}");
    ports.corpus = MemoryCorpus::default();
    let error = resumable(&mut ports, &config, &every(100)).unwrap_err();
    assert!(matches!(error, CampaignError::NoSeeds), "{error:?}");
}

#[test]
fn a_memento_of_another_queue_map_or_findings_is_refused() {
    let config = everything(1500);
    let mut whole = fresh(&config);
    resumable(&mut whole, &config, &every(500)).unwrap();
    let memento = Memento::decode(whole.findings.mementos.last().unwrap()).unwrap();
    assert!(!memento.findings().is_empty());
    let refused = |ports: &mut Campaign, map_len: usize, found: Vec<(FindingKind, Vec<u8>)>| {
        let Ports {
            corpus,
            feedback,
            scheduler,
            stages,
            ..
        } = ports;
        let state = Parts {
            corpus,
            feedback,
            scheduler,
            stages,
        };
        Restored::new(&memento, &config, map_len, state, found).unwrap_err()
    };
    let all = || findings(&whole, &memento);
    let ports = || after(&whole, &config, &memento);
    let error = refused(&mut ports(), 10, all());
    let other = MementoError::OtherMap {
        expected: 10,
        found: 9,
    };
    assert_eq!(error, RestoreError::Memento(other));

    let queue = |change: &dyn Fn(&mut Vec<Vec<u8>>)| {
        let entries = (0..memento.entries()).map(EntryId::new);
        let mut entries = entries
            .map(|entry| whole.corpus.bytes(entry).to_vec())
            .collect();
        change(&mut entries);
        let mut ports = ports();
        ports.corpus = MemoryCorpus::new(entries);
        ports
    };
    let changes: [Change<Vec<u8>>; 4] = [
        &|entries| drop(entries.pop()),
        &|entries| entries.push(b"more".to_vec()),
        &|entries| entries.last_mut().unwrap().push(0),
        &|entries| entries.swap(0, 1),
    ];
    for change in changes {
        let error = refused(&mut queue(change), 9, all());
        assert_eq!(error, RestoreError::Memento(MementoError::OtherQueue));
    }
    let mut ports = ports();
    ports.corpus = ports.corpus.fails_at(2);
    let error = refused(&mut ports, 9, all());
    assert!(matches!(error, RestoreError::Corpus { .. }));
    assert_eq!(error.to_string(), "entry 1 of the corpus cannot be read");
    assert!(std::error::Error::source(&error).is_some());

    let changes: [Change<(FindingKind, Vec<u8>)>; 5] = [
        &|found| drop(found.pop()),
        &|found| found.push(found[0].clone()),
        &|found| found[0].1.push(1),
        &|found| found[0] = found[1].clone(),
        &|found| found.push((FindingKind::TimedOut, b"new".to_vec())),
    ];
    for change in changes {
        let mut found = all();
        change(&mut found);
        let error = refused(&mut after(&whole, &config, &memento), 9, found);
        assert_eq!(error, RestoreError::Memento(MementoError::OtherFindings));
        assert!(std::error::Error::source(&error).is_none());
    }
    // The order of the findings does not matter: it is the one of their files.
    let mut found = all();
    found.reverse();
    let mut ports = after(&whole, &config, &memento);
    let Ports {
        corpus,
        feedback,
        scheduler,
        stages,
        ..
    } = &mut ports;
    let state = Parts {
        corpus,
        feedback,
        scheduler,
        stages,
    };
    assert!(Restored::new(&memento, &config, 9, state, found).is_ok());
}

/// @brief Gives a memento the hash that it has to have, as whoever writes a false one does.
///
/// @param\[in,out\] bytes The memento.
fn sign(bytes: &mut [u8]) {
    let (signed, hash) = bytes.split_last_chunk_mut::<8>().unwrap();
    *hash = Fnv::of(signed).to_le_bytes();
}

#[test]
fn a_memento_that_was_cut_or_changed_is_refused_at_every_place() {
    let config = everything(200);
    let mut ports = fresh(&config);
    resumable(&mut ports, &config, &every(1000)).unwrap();
    let bytes = ports.findings.mementos.first().unwrap();
    assert!(Memento::decode(bytes).is_ok());
    for len in 0..bytes.len() {
        assert!(Memento::decode(&bytes[..len]).is_err(), "{len}");
    }
    for at in 0..bytes.len() {
        for bit in 0..8 {
            let mut changed = bytes.clone();
            changed[at] ^= 1 << bit;
            assert!(Memento::decode(&changed).is_err(), "{at} {bit}");
        }
    }
    let refused = |bytes: &[u8]| Memento::decode(bytes).unwrap_err();
    assert_eq!(refused(b""), MementoError::NotAMemento);
    assert_eq!(
        refused(b"splicefuzz-checkpoint x"),
        MementoError::NotAMemento
    );
    let future = bytes
        .iter()
        .copied()
        .map(|byte| if byte == b'1' { b'2' } else { byte });
    let mut future: Vec<u8> = future.collect();
    sign(&mut future);
    assert_eq!(refused(&future), MementoError::UnknownVersion);
    let mut longer = [&bytes[..], b"more"].concat();
    sign(&mut longer);
    assert_eq!(refused(&longer), MementoError::Lengths);
    let mut changed = bytes.clone();
    *changed.last_mut().unwrap() ^= 1;
    assert_eq!(refused(&changed), MementoError::Damaged);
    for length in 0..5 {
        for wrong in [u64::MAX, 1 << 40, 0] {
            let mut lying = bytes.clone();
            lying[24 + 8 * length..][..8].copy_from_slice(&wrong.to_le_bytes());
            sign(&mut lying);
            assert_eq!(refused(&lying), MementoError::Lengths, "{length} {wrong}");
        }
    }
}

/// @brief A target whose inputs reach the same each time, and with crashes that a new
/// process does not repeat. Its word starts with one of [`words`], so a mutation gets there.
///
/// @return The target.
fn steady() -> SyntheticTarget {
    SyntheticTarget::new()
        .stages(6, "HOST!")
        .loops(b'/')
        .doubts(7, |input| input.last().is_some_and(|byte| *byte >= 0xe0))
}

#[test]
fn a_campaign_goes_on_while_an_input_that_is_new_and_stable_enters() {
    let config = defaults(5, 1500);
    let mut whole = around(steady(), &config);
    let summary = resumable(&mut whole, &config, &every(1)).unwrap();
    let doubted = FindingKind::NotReproduced {
        signal: Signal::new(7).unwrap(),
    };
    let new_positions = whole.events.events.iter().filter_map(|event| match event {
        Event::EntryAdded {
            execution,
            novelty: Novelty::NewPosition,
            ..
        } => Some(*execution),
        _ => None,
    });
    let new_positions: Vec<u64> = new_positions.collect();
    assert_ne!(new_positions, [] as [u64; 0]);
    let (mut entering, mut with_doubts) = (0, 0);
    for bytes in &whole.findings.mementos {
        // Every one of them is accepted.
        let memento = Memento::decode(bytes).unwrap();
        let mut ports = after_with(steady(), &whole, &config, &memento);
        let restored = put(&whole, &config, &memento, &mut ports).unwrap();
        with_doubts += u32::from(memento.findings().contains_key(&doubted));
        // The input is run again and trimmed right after its first run.
        let at = memento.executions();
        if !new_positions
            .iter()
            .any(|first| (*first..first + 20).contains(&at))
        {
            continue;
        }
        entering += 1;
        let taken = TakenBack::default();
        let other = resume(&mut ports, &config, &every(5000), restored, taken).unwrap();
        compare(&whole, &summary, &memento, &ports, &other);
    }
    assert!(
        entering >= 20 && with_doubts > 0,
        "{entering} {with_doubts}"
    );
}

/// @brief Makes a memento of its parts, with the lengths and the hash that they have.
///
/// @param parts The head, the campaign, the feedback, the scheduler and the stages.
///
/// @return Its bytes.
fn framed(parts: &[Vec<u8>; 5]) -> Vec<u8> {
    let mut bytes = b"splicefuzz-checkpoint 1\n".to_vec();
    for part in parts {
        bytes.extend_from_slice(&u64::try_from(part.len()).unwrap().to_le_bytes());
    }
    bytes.extend(parts.iter().flatten());
    bytes.extend_from_slice(&[0; 8]);
    sign(&mut bytes);
    bytes
}

/// @brief Takes a memento that is right into its parts.
///
/// @param bytes The memento.
///
/// @return They, as [`framed`] gets them.
fn parts_of(bytes: &[u8]) -> [Vec<u8>; 5] {
    let (lengths, mut rest) = bytes[24..].split_at(40);
    std::array::from_fn(|part| {
        let length = lengths[8 * part..][..8].try_into().unwrap();
        let length = usize::try_from(u64::from_le_bytes(length)).unwrap();
        let (part, after) = rest.split_at(length);
        rest = after;
        part.to_vec()
    })
}

/// @brief Writes numbers as a part has them.
///
/// @param numbers The numbers. A flag is one too.
///
/// @return The bytes.
fn numbers(numbers: &[u64]) -> Vec<u8> {
    let mut writer = Writer::default();
    for number in numbers {
        writer.number(*number);
    }
    writer.into_bytes()
}

#[test]
fn a_head_that_contradicts_itself_is_refused() {
    let head = |seeds: u64, entries: u64, kinds: &[&[u64]]| {
        // The subject, seven resumes, a budget of 9 executions, 5 of them done, no time,
        // and a map of 9.
        let mut head = numbers(&[1, 2, 3, 7, 0, 9, 5, 0, 9, seeds, entries, 0]);
        head.extend(numbers(&[u64::try_from(kinds.len()).unwrap()]));
        for kind in kinds {
            head.extend(numbers(kind));
            head.extend(numbers(&[1, 0, 0, 0]));
        }
        Memento::decode(&framed(&[head, vec![], vec![], vec![], vec![]]))
    };
    let invalid = MementoError::Invalid { part: "head" };

    // A campaign has a seed, and the seeds are the first entries.
    for (seeds, entries) in [(1, 1), (3, 3), (3, 5)] {
        let memento = head(seeds, entries, &[]).unwrap();
        let found = (memento.seeds().into(), memento.entries().into());
        assert_eq!(found, (seeds, entries));
        assert_eq!(memento.resumes(), 7);
    }
    for (seeds, entries) in [(0, 0), (0, 5), (4, 3)] {
        assert_eq!(head(seeds, entries, &[]), Err(invalid), "{seeds} {entries}");
    }

    // Each kind is there once, and they are in order.
    let signal = Signal::new(6).unwrap();
    let (crashed, timed_out, doubted): (&[u64], &[u64], &[u64]) = (&[0, 6], &[1], &[2, 6]);
    let memento = head(1, 1, &[crashed, timed_out, doubted]).unwrap();
    let kinds: Vec<FindingKind> = memento.findings().keys().copied().collect();
    let expected = [
        FindingKind::Crashed { signal },
        FindingKind::TimedOut,
        FindingKind::NotReproduced { signal },
    ];
    assert_eq!(kinds, expected);
    let wrong: [&[&[u64]]; 4] = [
        &[crashed, crashed],
        &[timed_out, timed_out],
        &[timed_out, crashed],
        &[&[3, 6]],
    ];
    for kinds in wrong {
        assert_eq!(head(1, 1, kinds), Err(invalid), "{kinds:?}");
    }
}

/// @brief What a false memento says of an input that enters.
#[derive(Debug, Clone, Copy)]
struct Entering {
    /// @brief The seed that it is, if it is one.
    seed: Option<u64>,
    /// @brief The entry that it comes from.
    parent: u64,
    /// @brief How new it is.
    novelty: u64,
    /// @brief Positions of the map.
    map_len: usize,
}

impl Entering {
    /// @brief Writes the place, in the calibration.
    ///
    /// @return The bytes.
    fn encode(self) -> Vec<u8> {
        let mut to = Writer::default();
        to.number(3);
        to.option(self.seed);
        // The depth, the first execution, how new it is, and the positions up to then.
        for number in [0, 1, self.novelty, 0, self.parent] {
            to.number(number);
        }
        let lineage = Lineage::Derived {
            parent: EntryId::new(0),
            ops: vec![],
        };
        to.bytes(encode(&lineage).as_bytes());
        to.bytes(b"GET");
        to.map(&vec![0; self.map_len]);
        to.map(&vec![0; self.map_len]);
        to.time(Duration::ZERO);
        to.number(1);
        to.into_bytes()
    }
}

#[test]
fn a_place_that_a_campaign_cannot_be_at_is_refused() {
    let config = everything(1000);
    // With coverage and without. The second memento is the one after the seeds, where no
    // entry has its turn and the scheduler is asked next.
    let blind = || SyntheticTarget::new().crashes(11, |input| input.first() == Some(&0xff));
    for (target, map_len) in [(target as fn() -> SyntheticTarget, 9), (blind, 0)] {
        let mut whole = around(target(), &config);
        resumable(&mut whole, &config, &every(1_000_000)).unwrap();
        assert_eq!(whole.executor.map_len(), map_len);
        let pieces = parts_of(&whole.findings.mementos[1]);
        let memento = Memento::decode(&framed(&pieces)).unwrap();
        let (seeds, entries) = (memento.seeds().into(), memento.entries().into());
        let campaign = pieces[1].strip_suffix(&[0, 1]).unwrap();
        let is_accepted = |turn: &[u8], place: &[u8]| {
            let mut pieces = pieces.clone();
            pieces[1] = [campaign, turn, place].concat();
            let memento = Memento::decode(&framed(&pieces)).unwrap();
            let mut ports = after_with(target(), &whole, &config, &memento);
            match put(&whole, &config, &memento, &mut ports) {
                Ok(_) => true,
                Err(error) => {
                    let invalid = MementoError::Invalid { part: "campaign" };
                    assert_eq!(error, RestoreError::Memento(invalid));
                    false
                }
            }
        };
        // The turn of the first entry, with an energy of 1.
        let (none, turn): (&[u8], &[u8]) = (&[0], &[1, 0, 0, 1, 0, 1]);

        // The stages are only asked in a turn, and the others are only without one.
        assert!(is_accepted(none, &[1]));
        assert!(!is_accepted(turn, &[1]));
        assert!(is_accepted(turn, &[2]));
        assert!(!is_accepted(none, &[2]));
        for (next, is_right) in [(0, true), (seeds, true), (seeds + 1, false)] {
            let place = numbers(&[0, next]);
            assert_eq!(is_accepted(none, &place), is_right, "{next}");
            assert!(!is_accepted(turn, &place), "{next}");
        }

        // An input that enters is a seed, or comes from the entry that has its turn. In a
        // blind campaign there is none.
        let derived = Entering {
            seed: None,
            parent: entries - 1,
            novelty: 2,
            map_len,
        };
        let seed = Entering {
            seed: Some(seeds - 1),
            ..derived
        };
        let is_enterable = map_len > 0;
        for novelty in 0..3 {
            let (derived, seed) = (
                Entering { novelty, ..derived },
                Entering { novelty, ..seed },
            );
            assert_eq!(is_accepted(turn, &derived.encode()), is_enterable);
            assert_eq!(is_accepted(none, &seed.encode()), is_enterable);
        }
        assert!(!is_accepted(none, &derived.encode()));
        assert!(!is_accepted(turn, &seed.encode()));
        let wrong = [
            Entering {
                parent: entries,
                ..seed
            },
            Entering {
                seed: Some(seeds),
                ..seed
            },
            Entering { novelty: 3, ..seed },
        ];
        for wrong in wrong {
            assert!(!is_accepted(none, &wrong.encode()), "{wrong:?}");
        }
    }
}

/// @brief Writes another deadline into a memento, with the hash of the result.
///
/// @param bytes The memento.
///
/// @param deadline The deadline that it is to name, in nanoseconds.
///
/// @return The false one.
fn with_deadline(bytes: &[u8], deadline: Option<u64>) -> Vec<u8> {
    let mut pieces = parts_of(bytes);
    // What comes before the deadline: the slow ones, those over a limit, the slowest, the
    // first timeout and the time of the last progress.
    let mut from = Reader::new(&pieces[1], "campaign");
    let mut before = Writer::default();
    before.number(from.number().unwrap());
    before.number(from.number().unwrap());
    before.option(from.option().unwrap());
    before.option(from.option().unwrap());
    before.time(from.time().unwrap());
    let before = before.into_bytes();
    let mut honest = Writer::default();
    honest.option(from.option().unwrap());
    let after = pieces[1][before.len() + honest.into_bytes().len()..].to_vec();
    let mut false_one = Writer::default();
    false_one.option(deadline);
    pieces[1] = [before, false_one.into_bytes(), after].concat();
    framed(&pieces)
}

#[test]
fn a_false_memento_does_not_choose_the_deadline() {
    let is_accepted = |whole: &Campaign, config: &CampaignConfig, bytes: &[u8]| {
        let memento = Memento::decode(bytes).unwrap();
        let mut ports = after_with(target(), whole, config, &memento);
        put(whole, config, &memento, &mut ports).is_ok()
    };
    let nanos = |deadline: Duration| u64::try_from(deadline.as_nanos()).unwrap();

    // A fixed one is of the command line, and an honest memento names none. With one that
    // was accepted, an input that hangs would have had as long as the file says.
    let config = everything(1000);
    assert_eq!(config.deadline, Deadline::Fixed);
    let mut whole = fresh(&config);
    resumable(&mut whole, &config, &every(1_000_000)).unwrap();
    let honest = whole.findings.mementos[1].clone();
    assert_eq!(with_deadline(&honest, None), honest);
    assert!(is_accepted(&whole, &config, &honest));
    for deadline in [0, 1, 300_000_000, u64::MAX] {
        let false_one = with_deadline(&honest, Some(deadline));
        assert!(!is_accepted(&whole, &config, &false_one), "{deadline}");
    }

    // The one of the seeds is within the limits of its rule.
    let rule = DeadlineRule::default();
    let config = CampaignConfig {
        deadline: Deadline::Calibrated(rule),
        ..everything(400)
    };
    let mut whole = fresh(&config);
    whole.executor = target().takes(&whole.clock.clone(), Duration::from_millis(30));
    resumable(&mut whole, &config, &every(50)).unwrap();
    let honest = whole.findings.mementos.last().unwrap().clone();
    assert!(is_accepted(&whole, &config, &honest));
    let (least, most) = (nanos(rule.minimum), nanos(rule.maximum));
    for (deadline, is_right) in [
        (least, true),
        (most, true),
        (least - 1, false),
        (most + 1, false),
        (0, false),
        (u64::MAX, false),
    ] {
        let changed = with_deadline(&honest, Some(deadline));
        assert_eq!(
            is_accepted(&whole, &config, &changed),
            is_right,
            "{deadline}"
        );
    }
}

#[test]
fn a_false_memento_with_a_right_hash_is_refused_or_harmless() {
    let config = everything(1200);
    let mut whole = fresh(&config);
    resumable(&mut whole, &config, &every(1)).unwrap();
    let more = CampaignConfig {
        budget: Budget::Executions(1230),
        ..config
    };
    let mementos = whole.findings.mementos.clone();
    let mut rng = Rng::from_seed(3);
    let mut index = |below: usize| rng.index(below.try_into().unwrap());
    let (mut refused, mut accepted) = (0, 0);
    for _ in 0..1200 {
        let mut bytes = mementos[index(mementos.len())].clone();
        // Not the frame, which is another test.
        for _ in 0..=index(2) {
            let at = 64 + index(bytes.len() - 72);
            bytes[at] = [0, 1, 0x7f, 0x80, 0xff, bytes[at] ^ 1, bytes[at] ^ 0x40][index(7)];
        }
        sign(&mut bytes);
        let Ok(memento) = Memento::decode(&bytes) else {
            refused += 1;
            continue;
        };
        if memento.entries() > whole.corpus.entry_count() {
            refused += 1;
            continue;
        }
        let mut ports = after(&whole, &more, &memento);
        match put(&whole, &more, &memento, &mut ports) {
            Err(_) => refused += 1,
            Ok(restored) => {
                accepted += 1;
                let taken = TakenBack::default();
                // Whatever it says, the campaign goes on and ends.
                drop(resume(&mut ports, &more, &every(1), restored, taken));
            }
        }
    }
    assert!(refused > 150 && accepted > 150, "{refused} {accepted}");
}
