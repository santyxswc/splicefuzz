/*
 * @file tests.rs
 * @brief Tests of the text of a campaign.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

//! @brief Tests of the text of a campaign.

use std::num::NonZeroU32;

use splicefuzz::{
    BlockSizes, Budget, CampaignConfig, Cost, Layer, LayerState, MemoryLimit, Mutations,
    ResourceLimits, Signal, TargetGuards, Trimmed,
};

use super::super::tests::no_sandbox;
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
        config: CampaignConfig::new(7, Budget::Executions(2000)),
        executor: ExecutorKind::Persistent,
        iterations: NonZeroU32::new(50),
        timeout: Duration::from_millis(120),
        confirmations: 41,
        suspicious: 0,
        last_suspicion: None,
        summary: Summary {
            executions: 2000,
            findings: findings(),
            slow: 0,
            limited: 0,
            stop: StopReason::BudgetSpent,
            reproducibility: Reproducibility::Kept,
            coverage: None,
            queue: QueueWork::default(),
            elapsed: Duration::from_millis(2543),
        },
        guards: None,
        target: "/t\x1b".into(),
        output: "out\r".into(),
        dictionaries: Vec::new(),
        words_above_level: 0,
        comparisons: None,
        seeds_used: 3,
        skipped: Vec::new(),
        resumed: None,
        incomplete_sweeps: 0,
        cleanup_complete: true,
        limits: ResourceLimits {
            file_size: Some(1 << 30),
            memory: MemoryLimit::AddressSpace(2 << 30),
            ..ResourceLimits::default()
        },
        sandbox: no_sandbox(),
        sandbox_restart: Some(RESTART),
        no_room: None,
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
         executor   persistent, with a deadline of 120 ms, and 41 inputs run again in a new process\n\
         limits     1GiB for a file, 2GiB of address space\n\
         sandbox    none: why\n\
         repeat     --seed 7 --budget 2000x --deterministic --executor persistent --iterations 50\n\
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
        text.contains(
            "\nrepeat     not exactly: execution 9 reached its deadline, and what follows"
        ),
        "{text}"
    );
}

#[test]
fn what_was_doubtful_is_told() {
    let mut report = report();
    report.executor = ExecutorKind::Forkserver;
    report.iterations = None;
    report.confirmations = 1;
    let signal = Signal::new(6).unwrap();
    report.summary.findings = BTreeMap::from([(
        FindingKind::NotReproduced { signal },
        FindingCounts {
            recorded: 2,
            ..FindingCounts::default()
        },
    )]);
    for (slow, words) in [(1, "1 input"), (3, "3 inputs")] {
        report.summary.slow = slow;
        let verb = if slow == 1 { "is" } else { "are" };
        let text = fuzz(&report, Style::PLAIN);
        let expected = format!(
            "\n  SIGABRT (signal 6), not reproduced in a new process: 2 saved, 0 repeated, 0 over the \
             limit\n\
             slow       {words} needed more than the deadline and ended, and {verb} not saved\n\
             executor   forkserver, with a deadline of 120 ms, and 1 input run again in a new \
             process\n\
             limits     1GiB for a file, 2GiB of address space\n\
             sandbox    none: why\n\
             repeat     --seed 7 --budget 2000x --deterministic --executor forkserver\n"
        );
        assert!(text.contains(&expected), "{text}");
    }
}

#[test]
fn a_sandbox_that_is_replaced_says_when_and_can_be_asked_for_again() {
    let mut report = report();
    report.sandbox.layers = vec![
        (Layer::User, LayerState::InPlace),
        (Layer::Pid, LayerState::InPlace),
        (Layer::Network, LayerState::Missing("b".to_owned())),
        (Layer::Mount, LayerState::Missing("a".to_owned())),
        (Layer::Proc, LayerState::Missing("a".to_owned())),
        (Layer::Processes, LayerState::Off),
    ];
    report.sandbox.options.hide = vec!["/a b".into()];
    report.sandbox.options.show = vec!["/c".into()];
    report.sandbox.options.write = vec!["/d".into()];
    report.sandbox.options.processes = None;
    report.sandbox.options.temporary_size = 1 << 20;
    report.sandbox_restart = NonZeroU32::new(9);
    let text = fuzz(&report, Style::PLAIN);
    let line = "\nsandbox    user, pid; no network: b; no mount, proc: a; no process outlives it; \
                a new one after 9 inputs\n";
    assert!(text.contains(line), "{text}");
    let options = " --sandbox-hide '/a b' --sandbox-show /c --sandbox-write /d \
                   --sandbox-tmp-size 1MiB --process-limit none --sandbox-restart 9 --executor ";
    assert!(text.contains(options), "{text}");
    // Each input has a sandbox of its own, or there is none to replace.
    report.executor = ExecutorKind::ForkExec;
    report.sandbox_restart = None;
    let text = fuzz(&report, Style::PLAIN);
    assert!(text.contains("no process outlives it\n"), "{text}");
    assert!(text.contains(" --sandbox-restart none "), "{text}");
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
        started(7, 1, 0, None),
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
    let mut queue = QueueWork {
        cycle: 3,
        favored: 5,
        trimmed: Trimmed {
            executions: 1,
            entries: 1,
            bytes: 170,
        },
    };
    report.summary.queue = queue;
    report.guards = Some(TargetGuards {
        guards: 4095,
        late_guards: 0,
        late_module: false,
        unplaced: false,
        has_log: false,
    });
    let timeouts = report.summary.findings.get_mut(&FindingKind::TimedOut);
    timeouts.unwrap().known_trace = 6;
    let text = fuzz(&report, Style::PLAIN);
    assert!(
        text.contains(
            "\n  timeout: 1 saved, 0 repeated, 1 over the limit, 6 with nothing new\n\
             guards     4095 in the target\n\
             coverage   12 entries, 1000 of 4096 positions seen, 98.5% stable\n\
             queue      explore, in cycle 3, 5 favored\n\
             trimming   170 bytes removed from 1 entry, in 1 execution\n\
             compared   nothing: the target was built without --cmp\n\
             executor   persistent, "
        ),
        "{text}"
    );

    assert!(
        text.contains("2000x --deterministic --schedule explore --trim --executor "),
        "{text}"
    );

    coverage.entries = 1;
    coverage.unstable = 0;
    assert_eq!(
        progress(
            1,
            &Findings::new(),
            Some((&coverage, &queue)),
            Duration::ZERO
        ),
        "progress   1 execution in 0.0 s, no findings, \
         1 entry, 1000 of 4096 positions seen, 100.0% stable, cycle 3 with 5 favored\n"
    );
    queue.cycle = 0;
    let text = progress(
        1,
        &Findings::new(),
        Some((&coverage, &queue)),
        Duration::ZERO,
    );
    assert!(text.ends_with("100.0% stable\n"), "{text}");
    assert_eq!(
        started(7, 2, 4096, Some(ExecutorKind::Forkserver)),
        "started    --seed 7, 2 seeds in the queue, 4096 positions in the map, forkserver \
         executor\n"
    );
}

#[test]
fn the_repeat_line_has_what_decides_the_inputs() {
    let mut report = report();
    report.summary.coverage = Some(Coverage {
        entries: 1,
        map_len: 1,
        positions: 1,
        unstable: 0,
    });
    report.summary.queue.cycle = 2;
    report.summary.queue.trimmed.entries = 2;
    report.config.schedule = Schedule::Fast;
    report.config.favored = false;
    let text = fuzz(&report, Style::PLAIN);
    for part in [
        "\nqueue      fast, in cycle 2, none favored\n",
        "\ntrimming   0 bytes removed from 2 entries, in 0 executions\n",
        "x --deterministic --schedule fast --no-favored --trim --executor persistent",
    ] {
        assert!(text.contains(part), "{text}");
    }

    report.config.schedule = Schedule::Uniform;
    report.config.trim = None;
    report.deterministic = false;
    report.summary.queue.cycle = 0;
    let text = fuzz(&report, Style::PLAIN);
    assert!(text.contains("\nqueue      uniform\n"), "{text}");
    assert!(!text.contains("trimming"), "{text}");
    assert!(
        text.contains("2000x --schedule uniform --executor "),
        "{text}"
    );

    report.config.schedule = Schedule::Explore;
    report.config.mutations = Mutations {
        blocks: BlockSizes::Even,
        splice: false,
        walk: Some(Mutations::WALK_INPUTS),
        tokens: 1,
        comparisons: false,
        auto_dictionary: false,
    };
    report.dictionaries = vec!["a.dict".into(), "b\x1b".into()];
    let text = fuzz(&report, Style::PLAIN);
    assert!(text.contains("\ndictionary 1 word\n"), "{text}");
    let options = "--schedule explore --no-favored --cost work --no-splice --walk \
                   --block-sizes even -x a.dict -x b\\x1b --executor ";
    assert!(text.contains(options), "{text}");
    report.config.cost = Cost::Time;
    let text = fuzz(&report, Style::PLAIN);
    assert!(
        text.contains("\nrepeat     not exactly: how long an entry takes"),
        "{text}"
    );

    // A blind campaign has the ones that are not about its queue.
    report.summary.coverage = None;
    report.config.schedule = Schedule::Uniform;
    let text = fuzz(&report, Style::PLAIN);
    let options = "2000x --walk --block-sizes even -x a.dict -x b\\x1b --executor ";
    assert!(text.contains(options), "{text}");
}
