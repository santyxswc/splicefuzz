/*
 * @file coverage.rs
 * @brief What a campaign keeps, calibrates and saves when it has coverage.
 * @author Santiago Caicedo
 * @date 2026-12-26
 * @since 0.3.0
 * @copyright Apache-2.0
 */

//! @brief What a campaign keeps, calibrates and saves when it has coverage.

use std::collections::BTreeSet;
use std::error::Error as _;
use std::time::Duration;

use splicefuzz_core::coverage::{
    Buckets, Classified, LengthMismatch, Novelty, Positions, Raw, Trace,
};
use splicefuzz_core::lineage::{EntryId, Lineage};
use splicefuzz_core::mutation::apply_all;
use splicefuzz_core::{Signal, Verdict};
use splicefuzz_engine::{
    Budget, Calibration, CalibrationOutcome, CampaignConfig, CampaignError, Corpus as _, Coverage,
    CoverageFeedback, Ending, Event, Executor, Feedback, FindingKind, Origin, Ports,
    PositionCounts, ProgressInterval, QueueWork, Reproducibility, StopReason, Summary, campaign,
};
use splicefuzz_mutators::Havoc;
use splicefuzz_synthetic::{
    Injected, ManualClock, MemoryPorts, StopFlag, SyntheticTarget, ports, without_times,
};

use crate::support::{After, Before, MAX_LEN, SEEDS, campaign_ports, crash, executions, havoc};

/// @brief Runs of each entry, if a test says nothing else.
const RUNS: u64 = 5;

/// @brief A target with something of everything: a word, two loops, positions
/// that change, a crash and a timeout.
///
/// @return The target.
fn everything() -> SyntheticTarget {
    SyntheticTarget::new()
        .stages(6, "FUZZ")
        .loops(b'/')
        .loops(b' ')
        .flickers(3)
        .crashes(11, |input| input.first().is_some_and(|byte| *byte >= 0xf0))
        .times_out(|input| input.len() == 60)
}

/// @brief A target with a long map of which every seed reaches the first
/// position.
///
/// @return The target.
fn flat() -> SyntheticTarget {
    // The position of no byte. No input has the whole word.
    SyntheticTarget::new().stages(6, [0; 300])
}

/// @brief Takes the calibrations.
///
/// @param events The events of a campaign.
///
/// @return Each one, in order.
fn calibrations(events: &[Event]) -> Vec<Calibration> {
    let calibration = |event: &Event| match event {
        Event::Calibrated(calibration) => Some(*calibration),
        _ => None,
    };
    events.iter().filter_map(calibration).collect()
}

/// @brief Takes the entries that were added.
///
/// @param events The events of a campaign.
///
/// @return The identifier, the parent, the number of operations and how new it
/// was.
fn added(events: &[Event]) -> Vec<(EntryId, EntryId, usize, Novelty)> {
    let entry = |event: &Event| match event {
        Event::EntryAdded {
            entry,
            parent,
            operations,
            novelty,
            ..
        } => Some((*entry, *parent, *operations, *novelty)),
        _ => None,
    };
    events.iter().filter_map(entry).collect()
}

/// @brief Looks for the crash behind a word of 4 bytes, which the only seed does
/// not have.
///
/// @param seed The seed of the campaign.
///
/// @param budget How many executions it has at most. It stops at the crash.
///
/// @param blind Whether the target hides what it reaches.
///
/// @return The execution that found it.
fn solve(seed: u64, budget: u64, blind: bool) -> Option<u64> {
    let target = if blind {
        SyntheticTarget::new().crashes(6, |input| input.starts_with(b"FUZZ"))
    } else {
        SyntheticTarget::new().stages(6, "FUZZ")
    };
    let stop = StopFlag::default();
    let request = stop.clone();
    let executor = After {
        executor: target,
        hook: move |_: &[u8], verdict: &mut Verdict, _: &mut Trace<Raw>| {
            if verdict.is_finding() {
                request.request();
            }
        },
    };
    let mut ports = Ports {
        stop,
        ..ports(executor, ["seed"], havoc())
    };
    campaign(&mut ports, &executions(seed, budget)).unwrap();
    let found = ports.findings.saved.first()?;
    assert!(found.input.starts_with(b"FUZZ"));
    Some(found.execution)
}

#[test]
fn coverage_solves_a_word_that_a_blind_campaign_does_not() {
    // More than four times what the slowest of these ten seeds needs, which is
    // 65 739 executions. A budget is a choice and not a guarantee: of 200 seeds
    // that were tried, half need less than 30 000 and the slowest 700 318. An
    // entry that grew long is what makes a campaign slow: nothing trims it here.
    const BUDGET: u64 = 300_000;
    // Each campaign has a thread. What they do does not depend on it.
    let solve_all = |blind| {
        std::thread::scope(|scope| {
            let start = |seed| scope.spawn(move || solve(seed, BUDGET, blind));
            [1, 2, 3, 4, 5, 6, 7, 8, 9, 10]
                .map(start)
                .map(|campaign| campaign.join().unwrap())
        })
    };
    let solved = solve_all(false);
    println!("with coverage: {solved:?}");
    assert!(solved.iter().all(Option::is_some), "{solved:?}");
    assert_eq!(solve_all(true), [None; 10]);
}

#[test]
fn an_input_with_something_new_is_an_entry_that_its_lineage_rebuilds() {
    let mut ports = ports(everything(), SEEDS, havoc());
    let summary = campaign(&mut ports, &executions(1, 20_000)).unwrap();
    let added = added(&ports.events.events);
    assert!(added.len() > 8, "{}", added.len());
    assert_eq!(added.len(), ports.corpus.added.len());

    let mut generations = 0;
    for (number, (entry, parent, operations, novelty)) in (3..).zip(&added) {
        assert_eq!(*entry, EntryId::new(number));
        assert!(parent < entry);
        assert!(novelty.is_new());
        let lineage = &ports.corpus.added[usize::try_from(number).unwrap() - 3];
        let Lineage::Derived { parent: saved, ops } = lineage else {
            panic!("only a seed comes from nothing");
        };
        assert_eq!((saved, ops.len()), (parent, *operations));
        let mut rebuilt = ports.corpus.bytes(*parent).to_vec();
        apply_all(&mut rebuilt, ops, MAX_LEN).unwrap();
        assert_eq!(rebuilt, ports.corpus.bytes(*entry));
        generations += u32::from(parent.number() >= 3);
    }
    assert!(generations > 0, "an entry that was added is a parent too");
    for novelty in [Novelty::NewBucket, Novelty::NewPosition] {
        assert!(added.iter().any(|(.., found)| *found == novelty));
    }
    // Every one of them can be chosen.
    let read: BTreeSet<_> = ports.corpus.reads.iter().collect();
    assert_eq!(read.len(), 3 + added.len());

    let coverage = summary.coverage.unwrap();
    assert_eq!(coverage.entries, ports.corpus.entry_count());
    assert_eq!(coverage.entries, u32::try_from(3 + added.len()).unwrap());
    assert_eq!(coverage.map_len, 5 + 2 + 3);
    // The last position of the word is reached only by a crash. The ones that
    // change are the only unstable ones.
    assert_eq!(coverage.unstable, 3);
    assert!((6..=9).contains(&coverage.positions), "{coverage:?}");
}

#[test]
fn two_equal_campaigns_tell_the_same_story() {
    let run = |config: &CampaignConfig, step: u64| {
        let clock = ManualClock::default();
        let target = everything().takes(&clock, Duration::from_millis(step));
        let mut ports = Ports {
            clock,
            ..ports(target, SEEDS, havoc())
        };
        campaign(&mut ports, config).unwrap();
        (
            without_times(&ports.events.events),
            ports.corpus.added,
            ports.corpus.reads,
            ports.findings.saved,
        )
    };
    let config = executions(42, 6000);
    assert!(config.is_deterministic());
    let first = run(&config, 0);
    assert_eq!(first, run(&config, 7), "the clock changes nothing");
    let story = &first.0;
    for kind in [
        |event: &Event| matches!(event, Event::EntryAdded { .. }),
        |event: &Event| matches!(event, Event::Calibrated(_)),
        |event: &Event| matches!(event, Event::FindingRecorded { .. }),
        |event: &Event| matches!(event, Event::ReproducibilityLost { .. }),
        |event: &Event| matches!(event, Event::Progress { .. }),
    ] {
        assert!(story.iter().any(kind), "there is something to compare");
    }
    assert_ne!(first.1, run(&executions(43, 6000), 0).1);
}

#[test]
fn the_beginning_is_in_order() {
    let mut config = executions(0, 7);
    config.calibration_runs = 3.try_into().unwrap();
    config.progress = ProgressInterval::Executions(2.try_into().unwrap());
    let target = SyntheticTarget::new()
        .loops(b'a')
        .loops(b'b')
        .crashes(11, |input| input == b"bad");
    let mut ports = ports(target, ["bad", "aa", "ab"], havoc());
    let summary = campaign(&mut ports, &config).unwrap();
    let completed = Verdict::Completed { exit_code: 0 };
    let entry = EntryId::new;
    let calibrated = |number, execution, reached, positions| {
        Event::Calibrated(Calibration {
            entry: entry(number),
            execution,
            runs: 3,
            reached,
            unstable: 0,
            outcome: CalibrationOutcome::Stable,
            positions,
        })
    };
    let coverage = |positions| {
        Some(Coverage {
            entries: 3,
            map_len: 2,
            positions,
            unstable: 0,
        })
    };
    let progress = |executions, positions| Event::Progress {
        slow: 0,
        limited: 0,
        executions,
        findings: summary.findings.clone(),
        coverage: coverage(positions),
        queue: QueueWork::default(),
        elapsed: Duration::ZERO,
    };
    assert_eq!(
        ports.events.events,
        [
            Event::Started {
                config,
                entries: 3,
                map_len: 2,
            },
            Event::SeedRun {
                entry: entry(0),
                slow: false,
                verdict: Verdict::Crashed {
                    signal: Signal::new(11).unwrap(),
                },
            },
            Event::FindingRecorded {
                kind: crash(11),
                execution: 1,
                origin: Origin::Seed { entry: entry(0) },
            },
            Event::SeedRun {
                entry: entry(1),
                verdict: completed,
                slow: false,
            },
            progress(2, 1),
            calibrated(1, 4, 1, 1),
            progress(4, 1),
            Event::SeedRun {
                entry: entry(2),
                verdict: completed,
                slow: false,
            },
            progress(6, 2),
            calibrated(2, 7, 2, 2),
            Event::Finished(summary.clone()),
        ]
    );
    assert_eq!(summary.coverage, coverage(2));
}

#[test]
fn every_calibration_run_is_an_execution_of_the_budget() {
    for budget in 0..=RUNS * 3 + 1 {
        let mut ports = campaign_ports(flat());
        let summary = campaign(&mut ports, &executions(0, budget)).unwrap();
        assert_eq!(summary.executions, budget);
        assert_eq!(ports.executor.calls(), budget);
        assert_eq!(summary.stop, StopReason::BudgetSpent);

        let calibrations = calibrations(&ports.events.events);
        let runs: u64 = calibrations.iter().map(|found| u64::from(found.runs)).sum();
        assert_eq!(runs, budget.min(RUNS * 3));
        for found in &calibrations {
            let outcome = if u64::from(found.runs) == RUNS {
                CalibrationOutcome::Stable
            } else {
                CalibrationOutcome::Unfinished
            };
            assert_eq!((found.outcome, found.reached), (outcome, 1));
        }
    }
}

#[test]
fn a_stop_is_honored_between_two_calibration_runs() {
    let stop = StopFlag::default();
    let request = stop.clone();
    let mut calls = 0;
    let executor = Before {
        executor: flat(),
        hook: move |_: &[u8]| {
            calls += 1;
            if calls == RUNS + 2 {
                request.request();
            }
        },
    };
    let mut ports = Ports {
        stop,
        ..ports(executor, SEEDS, havoc())
    };
    let summary = campaign(&mut ports, &executions(0, 1000)).unwrap();
    assert_eq!(summary.executions, RUNS + 2);
    assert_eq!(summary.stop, StopReason::StopRequested);
    let last = calibrations(&ports.events.events).pop().unwrap();
    assert_eq!(last.outcome, CalibrationOutcome::Unfinished);
    assert_eq!((last.entry, last.runs), (EntryId::new(1), 2));
}

#[test]
fn an_entry_can_be_run_only_once() {
    let mut config = executions(1, 2000);
    config.calibration_runs = 1.try_into().unwrap();
    let mut ports = ports(everything(), SEEDS, havoc());
    campaign(&mut ports, &config).unwrap();
    let calibrations = calibrations(&ports.events.events);
    assert_eq!(calibrations.len(), 3 + ports.corpus.added.len());
    assert!(calibrations.iter().all(|found| found.runs == 1));
}

#[test]
fn positions_that_change_are_not_news() {
    let target = SyntheticTarget::new().loops(b'!').flickers(40);
    let mut ports = ports(target, ["seed"], havoc());
    let summary = campaign(&mut ports, &executions(3, 5000)).unwrap();
    let events = &ports.events.events;
    let first = calibrations(events)[0];
    assert_eq!((first.reached, first.unstable), (40, 40));
    assert_eq!(first.outcome, CalibrationOutcome::Unstable);
    // The only news are the buckets of the loop.
    let added = added(events);
    assert!((1..=8).contains(&added.len()), "{added:?}");
    let coverage = summary.coverage.unwrap();
    assert_eq!((coverage.positions, coverage.unstable), (41, 40));
    assert_eq!(coverage.stability(), 24);
}

/// @brief Ends one execution in another way.
///
/// @param call Its number, from 1.
///
/// @param verdict How it ends.
///
/// @return A hook for [`After`].
fn once(call: u64, verdict: Verdict) -> impl FnMut(&[u8], &mut Verdict, &mut Trace<Raw>) {
    let mut calls = 0;
    move |_, found, _| {
        calls += 1;
        if calls == call {
            *found = verdict;
        }
    }
}

#[test]
fn a_calibration_run_that_is_a_finding_is_saved_and_the_entry_stays() {
    let signal = Signal::new(11).unwrap();
    for (verdict, kind) in [
        (Verdict::Crashed { signal }, crash(11)),
        (Verdict::TimedOut, FindingKind::TimedOut),
    ] {
        let executor = After {
            executor: flat(),
            hook: once(3, verdict),
        };
        let mut ports = ports(executor, ["seed"], havoc());
        let summary = campaign(&mut ports, &executions(0, 50)).unwrap();
        let entry = EntryId::new(0);

        let [found] = &ports.findings.saved[..] else {
            panic!("{:?}", ports.findings.saved);
        };
        assert_eq!((found.kind, found.execution), (kind, 3));
        assert_eq!(found.input, b"seed");
        let ops = Vec::new();
        assert_eq!(found.lineage, Lineage::Derived { parent: entry, ops });

        let events = &ports.events.events;
        assert!(events.contains(&Event::FindingRecorded {
            kind,
            execution: 3,
            origin: Origin::Derived {
                parent: entry,
                operations: 0,
            },
        }));
        assert_eq!(
            calibrations(events)[0],
            Calibration {
                entry,
                execution: 3,
                runs: 3,
                reached: 1,
                unstable: 0,
                outcome: CalibrationOutcome::Finding(kind),
                positions: 1,
            }
        );
        // It is mutated all the same.
        assert_eq!(summary.executions, 50);
        assert!(ports.corpus.reads.len() > 10);
        let lost = Reproducibility::Lost { execution: 3 };
        let expected = if kind == FindingKind::TimedOut {
            lost
        } else {
            Reproducibility::Kept
        };
        assert_eq!(summary.reproducibility, expected);
    }
}

#[test]
fn a_finding_is_saved_if_it_reached_something_new_among_its_own() {
    // The loop has news for a crash that it had for the inputs that completed.
    let target = SyntheticTarget::new()
        .loops(b'a')
        .crashes(11, |input| input.ends_with(b"c"))
        .crashes(6, |input| input.ends_with(b"d"))
        .times_out(|input| input.ends_with(b"t"));
    let seeds = ["a", "ac", "axc", "ad", "aac", "at", "axt", "aat"];
    let mut ports = ports(target, seeds, havoc());
    let summary = campaign(&mut ports, &executions(0, RUNS + 7)).unwrap();
    let saved: Vec<_> = ports
        .findings
        .saved
        .iter()
        .map(|found| (found.kind, &found.input[..]))
        .collect();
    assert_eq!(
        saved,
        [
            (crash(11), &b"ac"[..]),
            (crash(11), b"aac"),
            (FindingKind::TimedOut, b"at"),
            (FindingKind::TimedOut, b"aat"),
        ]
    );
    let counts = |kind| {
        let counts = summary.findings[&kind];
        (counts.recorded, counts.known_trace, counts.dropped())
    };
    assert_eq!(counts(crash(11)), (2, 1, 1));
    // Every crash is one ending, whatever the signal is.
    assert_eq!(counts(crash(6)), (0, 1, 1));
    assert_eq!(counts(FindingKind::TimedOut), (2, 1, 1));
}

#[test]
fn the_limit_of_each_kind_is_for_what_is_new() {
    let target = SyntheticTarget::new()
        .loops(b'a')
        .crashes(11, |input| input != b"seed");
    let mut config = executions(2, 5000);
    config.max_findings_per_kind = 2.try_into().unwrap();
    let mut ports = ports(target, ["seed"], havoc());
    let summary = campaign(&mut ports, &config).unwrap();
    let counts = summary.findings[&crash(11)];
    assert_eq!(counts.recorded, 2);
    assert!((1..=7).contains(&counts.over_limit), "{counts:?}");
    assert!(counts.known_trace > 4000, "{counts:?}");
}

#[test]
fn the_table_of_the_buckets_decides_what_is_new() {
    // A crash with 3 turns after one with 2.
    let saved = |buckets| {
        let target = SyntheticTarget::new()
            .loops(b'a')
            .crashes(6, |input| input.starts_with(b"a"));
        let mut config = executions(0, 3);
        config.buckets = buckets;
        let mut ports = ports(target, ["aa", "aaa", "b"], havoc());
        campaign(&mut ports, &config).unwrap();
        ports.findings.saved.len()
    };
    assert_eq!(saved(Buckets::Classic), 2);
    assert_eq!(saved(Buckets::V5), 1);
}

#[test]
fn an_executor_that_breaks_its_promise_ends_the_campaign() {
    for (call, len) in [(1, 0), (3, 302), (RUNS * 3 + 1, 300)] {
        let mut calls = 0;
        let executor = After {
            executor: flat(),
            hook: move |_: &[u8], _: &mut Verdict, trace: &mut Trace<Raw>| {
                calls += 1;
                if calls == call {
                    trace.reset(len);
                }
            },
        };
        let mut ports = ports(executor, SEEDS, havoc());
        let error = campaign(&mut ports, &executions(0, 100)).unwrap_err();
        let source = LengthMismatch {
            expected: 301,
            found: len,
        };
        assert_eq!(
            error,
            CampaignError::Trace {
                execution: call,
                source,
            }
        );
        let text = format!("the trace of execution {call} has the wrong length");
        assert_eq!(error.to_string(), text);
        assert_eq!(error.source().unwrap().to_string(), source.to_string());
        assert_eq!(ports.executor.executor.calls(), call);
    }
}

#[test]
fn an_executor_that_does_nothing_with_the_trace_is_noticed() {
    // It leaves what it found, and that is never the trace of the run before.
    let executor = Before {
        executor: Forgetful(flat()),
        hook: |_: &[u8]| {},
    };
    let mut ports = ports(executor, SEEDS, havoc());
    let error = campaign(&mut ports, &executions(0, 100)).unwrap_err();
    let source = LengthMismatch {
        expected: 301,
        found: 0,
    };
    let execution = 2;
    assert_eq!(error, CampaignError::Trace { execution, source });
}

/// @brief An executor that fills only the first trace that it gets.
struct Forgetful(SyntheticTarget);

impl Executor for Forgetful {
    type Error = Injected;

    /// @brief Gives what the target says.
    ///
    /// @return The number of positions.
    fn map_len(&self) -> usize {
        self.0.map_len()
    }

    /// @brief Runs the target.
    ///
    /// @param input The input.
    ///
    /// @param\[out\] trace Written only the first time.
    ///
    /// @return What the target says.
    ///
    /// @retval `Err(_)` It could not be started.
    fn run(
        &mut self,
        input: &[u8],
        trace: &mut Trace<Raw>,
    ) -> Result<splicefuzz_engine::Execution, Injected> {
        if self.0.calls() == 0 {
            self.0.run(input, trace)
        } else {
            self.0.run(input, &mut Trace::new())
        }
    }

    /// @brief Gives the diagnostics of the target.
    ///
    /// @return The bytes.
    fn diagnostics(&self) -> &[u8] {
        self.0.diagnostics()
    }
}

#[test]
fn a_feedback_for_another_map_ends_the_campaign() {
    let mut ports = ports(flat(), SEEDS, havoc());
    ports.feedback = CoverageFeedback::new(300);
    let error = campaign(&mut ports, &executions(0, 100)).unwrap_err();
    let source = LengthMismatch {
        expected: 300,
        found: 301,
    };
    let execution = 1;
    assert_eq!(error, CampaignError::Feedback { execution, source });
    assert_eq!(error.to_string(), "the feedback cannot judge execution 1");
    assert_eq!(error.source().unwrap().to_string(), source.to_string());
}

#[test]
fn an_entry_that_cannot_be_added_ends_the_campaign() {
    let mut ports = ports(everything(), SEEDS, havoc());
    ports.corpus = ports.corpus.fails_to_add_at(2);
    let error = campaign(&mut ports, &executions(0, 20_000)).unwrap_err();
    let execution = ports.executor.calls();
    let source = Injected { call: 2 };
    assert_eq!(error, CampaignError::Entry { execution, source });
    assert_eq!(
        error.to_string(),
        format!("the input of execution {execution} cannot be added to the corpus")
    );
    assert_eq!(error.source().unwrap().to_string(), source.to_string());
    assert_eq!(added(&ports.events.events).len(), 1, "the first one stays");
    assert_eq!(ports.corpus.added.len(), 1);
}

#[test]
fn the_traces_are_used_again() {
    let mut places = Vec::new();
    let executor = After {
        executor: everything(),
        hook: |_: &[u8], _: &mut Verdict, trace: &mut Trace<Raw>| {
            places.push(trace.counts().as_ptr().addr());
        },
    };
    let mut ports = ports(executor, SEEDS, havoc());
    campaign(&mut ports, &executions(1, 5000)).unwrap();
    drop(ports);
    let places: BTreeSet<_> = places.into_iter().collect();
    assert!(places.len() <= 3, "{places:?}");
}

/// @brief A feedback that notes what it is asked, and has an answer for
/// everything.
#[derive(Debug, Default)]
struct Noted {
    /// @brief The answer.
    answer: Option<Novelty>,
    /// @brief The endings that it was asked about.
    judged: Vec<Ending>,
    /// @brief The unstable positions of each mark.
    marked: Vec<usize>,
}

impl Feedback for Noted {
    /// @brief Notes the ending.
    ///
    /// @param ending The ending.
    ///
    /// @param _trace Not used.
    ///
    /// @return The answer.
    fn judge(
        &mut self,
        ending: Ending,
        _trace: &Trace<Classified>,
    ) -> Result<Novelty, LengthMismatch> {
        self.judged.push(ending);
        Ok(self.answer.expect("this feedback was not to be asked"))
    }

    /// @brief Notes how many there are.
    ///
    /// @param positions The positions.
    ///
    /// @return Nothing.
    fn mark_unstable(&mut self, positions: &Positions) -> Result<(), LengthMismatch> {
        self.marked.push(positions.count());
        Ok(())
    }

    /// @brief Gives numbers that no other feedback gives.
    ///
    /// @return The counts.
    fn counts(&self) -> PositionCounts {
        PositionCounts {
            seen: 1234,
            unstable: 0,
        }
    }
}

/// @brief Replaces the feedback of a campaign.
///
/// @param usual The ports.
///
/// @param feedback The other feedback.
///
/// @return The ports with it.
fn with_feedback<B>(
    usual: MemoryPorts<SyntheticTarget, Havoc>,
    feedback: B,
) -> Ports<
    SyntheticTarget,
    splicefuzz_synthetic::MemoryCorpus,
    splicefuzz_synthetic::MemoryFindings,
    B,
    splicefuzz_engine::Configured,
    splicefuzz_engine::Random<Havoc>,
    splicefuzz_synthetic::Recorder,
    ManualClock,
    StopFlag,
> {
    Ports {
        executor: usual.executor,
        corpus: usual.corpus,
        findings: usual.findings,
        feedback,
        scheduler: usual.scheduler,
        stages: usual.stages,
        events: usual.events,
        clock: usual.clock,
        stop: usual.stop,
    }
}

#[test]
fn in_a_pair_the_most_novel_answer_wins() {
    let config = executions(5, 400);
    let feedback = || CoverageFeedback::new(everything().map_len());
    let noted = |answer| Noted {
        answer: Some(answer),
        ..Noted::default()
    };

    let pair = (feedback(), noted(Novelty::Nothing));
    let mut silent = with_feedback(ports(everything(), SEEDS, havoc()), pair);
    campaign(&mut silent, &config).unwrap();
    let mut alone = campaign_ports(everything());
    let summary = campaign(&mut alone, &config).unwrap();
    assert_eq!(silent.events.events, alone.events.events);
    let (_, second) = silent.feedback;
    assert!(second.judged.contains(&Ending::Completed));
    assert!(!second.marked.is_empty(), "both are told what is unstable");
    assert_ne!(summary.coverage.unwrap().positions, 1234);

    let pair = (noted(Novelty::NewPosition), feedback());
    let mut eager = with_feedback(ports(everything(), SEEDS, havoc()), pair);
    campaign(&mut eager, &config).unwrap();
    let completed = eager.events.events.iter().filter_map(|event| match event {
        Event::EntryAdded {
            novelty, positions, ..
        } => Some((*novelty, *positions)),
        _ => None,
    });
    let completed: Vec<_> = completed.collect();
    assert!(completed.len() > 30, "every input that completes is new");
    assert!(
        completed
            .iter()
            .all(|found| *found == (Novelty::NewPosition, 1234))
    );
}

#[test]
fn a_blind_campaign_asks_for_no_judgment_and_repeats_nothing() {
    let target = crate::support::target();
    let mut ports = with_feedback(campaign_ports(target), Noted::default());
    let summary = campaign(&mut ports, &executions(1, 3000)).unwrap();
    assert!(!summary.findings.is_empty());
    assert_eq!(summary.coverage, None);
    assert_eq!(ports.corpus.added, []);
    assert_eq!(ports.corpus.reads.len(), 3000, "one for each execution");
    let events = &ports.events.events;
    assert_eq!((calibrations(events).len(), added(events).len()), (0, 0));
    let known: u64 = summary
        .findings
        .values()
        .map(|found| found.known_trace)
        .sum();
    assert_eq!(known, 0);
}

#[test]
fn the_stability_is_in_thousandths_and_never_rounded_up() {
    let stability = |positions, unstable| {
        Coverage {
            entries: 1,
            map_len: 1 << 16,
            positions,
            unstable,
        }
        .stability()
    };
    assert_eq!(stability(0, 0), 1000, "nothing changed");
    assert_eq!(stability(10, 0), 1000);
    assert_eq!(stability(60_000, 1), 999);
    assert_eq!(stability(3, 1), 666);
    assert_eq!(stability(5, 5), 0);
    assert_eq!(stability(5, 6), 0);
    assert_eq!(stability(usize::MAX, 1), 999);
}

#[test]
fn a_campaign_that_the_clock_ended_is_repeated_by_its_executions() {
    let clock = ManualClock::default();
    let timed = CampaignConfig {
        budget: Budget::Duration(Duration::from_secs(3)),
        ..executions(9, 0)
    };
    let mut slow = Ports {
        executor: everything().takes(&clock, Duration::from_millis(1)),
        clock,
        ..ports(everything(), SEEDS, havoc())
    };
    let summary = campaign(&mut slow, &timed).unwrap();
    let mut again = ports(everything(), SEEDS, havoc());
    let repeated = campaign(&mut again, &executions(9, summary.executions)).unwrap();
    assert_eq!(slow.corpus.added, again.corpus.added);
    assert_eq!(slow.findings.saved, again.findings.saved);
    let elapsed = summary.elapsed;
    assert_eq!(
        summary,
        Summary {
            elapsed,
            ..repeated
        }
    );
}
