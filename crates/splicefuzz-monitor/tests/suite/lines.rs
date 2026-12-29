/*
 * @file lines.rs
 * @brief The line of each event, with every field.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

//! @brief The line of each event, with every field.

use std::collections::BTreeMap;
use std::num::{NonZeroU32, NonZeroUsize};
use std::time::Duration;

use serde_json::Value;
use splicefuzz_core::coverage::{Buckets, Novelty};
use splicefuzz_core::lineage::EntryId;
use splicefuzz_core::{Resource, Signal, Verdict};
use splicefuzz_engine::{
    Budget, Calibration, CalibrationOutcome, CampaignConfig, Cost, Coverage, Event, EventSink as _,
    FindingCounts, FindingKind, Origin, ProgressInterval, QueueWork, Reproducibility, StopReason,
    Summary, TakenBack, Trimmed, Trimming,
};
use splicefuzz_monitor::{JsonLines, SCHEMA};

/// @brief Writes an event.
///
/// @param event The event.
///
/// @return Its line, without the line feed.
fn line(event: &Event) -> String {
    let mut lines = JsonLines::new(Vec::new());
    lines.emit(event);
    let text = String::from_utf8(lines.finish().unwrap()).unwrap();
    text.strip_suffix('\n').unwrap().to_owned()
}

/// @brief Puts the schema before the other fields of a line.
///
/// @param rest The other fields.
///
/// @return The line.
fn expected(rest: &str) -> String {
    format!("{{\"schema\":\"{SCHEMA}\",{rest}}}")
}

/// @brief Gives the kind of a crash.
///
/// @param signal The number of the signal.
///
/// @return The kind.
fn crash(signal: u8) -> FindingKind {
    FindingKind::Crashed {
        signal: Signal::new(signal).unwrap(),
    }
}

/// @brief Some findings of three kinds, and how they are written.
///
/// @return The counts and the JSON.
fn findings() -> (BTreeMap<FindingKind, FindingCounts>, &'static str) {
    let counts = |recorded, duplicates, over_limit| FindingCounts {
        recorded,
        duplicates,
        over_limit,
        known_trace: 0,
    };
    let findings = BTreeMap::from([
        (FindingKind::TimedOut, counts(1, 0, 0)),
        (crash(40), counts(4, 5, 6)),
        (crash(11), counts(8, 2, 30)),
    ]);
    (
        findings,
        concat!(
            r#""findings":[{"kind":"crashed","signal":11,"signal_name":"SIGSEGV","#,
            r#""saved":8,"duplicates":2,"over_limit":30},"#,
            r#"{"kind":"crashed","signal":40,"signal_name":null,"#,
            r#""saved":4,"duplicates":5,"over_limit":6},"#,
            r#"{"kind":"timed_out","saved":1,"duplicates":0,"over_limit":0}]"#,
        ),
    )
}

#[test]
fn the_first_event_has_the_seed_and_the_configuration() {
    let mut config = CampaignConfig::new(u64::MAX, Budget::Executions(2000));
    let started = |config| {
        line(&Event::Started {
            config,
            entries: 3,
            map_len: 0,
        })
    };
    assert_eq!(
        started(config),
        expected(concat!(
            r#""event":"started","seed":"18446744073709551615","entries":3,"#,
            r#""budget":{"executions":2000},"progress":{"executions":1000},"#,
            r#""max_findings":8,"deterministic":true,"#,
            r#""mutations":{"block_sizes":"small","splice":true,"walk_inputs":null,"dictionary_tokens":0,"comparisons":false,"auto_dictionary":false}"#
        ))
    );
    config.budget = Budget::Duration(Duration::from_secs(90));
    config.progress = ProgressInterval::Duration(Duration::from_secs(1));
    config.max_findings_per_kind = NonZeroUsize::MIN;
    assert_eq!(
        started(config),
        expected(concat!(
            r#""event":"started","seed":"18446744073709551615","entries":3,"#,
            r#""budget":{"duration_us":90000000},"progress":{"duration_us":1000000},"#,
            r#""max_findings":1,"deterministic":false,"#,
            r#""mutations":{"block_sizes":"small","splice":true,"walk_inputs":null,"dictionary_tokens":0,"comparisons":false,"auto_dictionary":false}"#
        ))
    );
    config.budget = Budget::Executions(u64::MAX);
    assert!(started(config).contains(r#""budget":null"#));
}

#[test]
fn what_happens_to_an_input_has_its_verdict() {
    let run = |verdict, slow| {
        line(&Event::SeedRun {
            entry: EntryId::new(4),
            verdict,
            slow,
        })
    };
    let signal = Signal::new(6).unwrap();
    for (verdict, text) in [
        (
            Verdict::Completed { exit_code: 3 },
            r#"{"kind":"completed","exit_code":3}"#,
        ),
        (
            Verdict::Crashed { signal },
            r#"{"kind":"crashed","signal":6,"signal_name":"SIGABRT"}"#,
        ),
        (Verdict::TimedOut, r#"{"kind":"timed_out"}"#),
        (
            Verdict::LimitReached {
                resource: Resource::FileSize,
            },
            r#"{"kind":"limit_reached","resource":"file_size"}"#,
        ),
    ] {
        for slow in [false, true] {
            let fields = format!(r#""event":"seed_run","entry":4,"verdict":{text},"slow":{slow}"#);
            assert_eq!(run(verdict, slow), expected(&fields));
        }
    }

    let saved = |kind, origin| {
        line(&Event::FindingRecorded {
            kind,
            execution: 12,
            origin,
        })
    };
    let entry = EntryId::new(2);
    assert_eq!(
        saved(crash(6), Origin::Seed { entry }),
        expected(concat!(
            r#""event":"finding_saved","verdict":{"kind":"crashed","signal":6,"#,
            r#""signal_name":"SIGABRT"},"execution":12,"parent":2,"operations":0"#
        ))
    );
    let origin = Origin::Derived {
        parent: entry,
        operations: 5,
    };
    assert_eq!(
        saved(FindingKind::TimedOut, origin),
        expected(concat!(
            r#""event":"finding_saved","verdict":{"kind":"timed_out"},"#,
            r#""execution":12,"parent":2,"operations":5"#
        ))
    );
    let doubtful = FindingKind::NotReproduced { signal };
    assert_eq!(
        saved(doubtful, origin),
        expected(concat!(
            r#""event":"finding_saved","verdict":{"kind":"not_reproduced","signal":6,"#,
            r#""signal_name":"SIGABRT"},"execution":12,"parent":2,"operations":5"#
        ))
    );
    assert_eq!(
        line(&Event::DeadlineChosen {
            slowest: Duration::from_micros(1500),
            timeout: Duration::from_millis(100),
        }),
        expected(r#""event":"deadline_chosen","slowest_us":1500,"timeout_us":100000"#)
    );
    assert_eq!(
        line(&Event::ReproducibilityLost { execution: 9 }),
        expected(r#""event":"reproducibility_lost","execution":9"#)
    );
}

#[test]
fn the_counts_are_the_same_in_the_progress_and_at_the_end() {
    let (findings, text) = findings();
    assert_eq!(
        line(&Event::Progress {
            executions: 1000,
            findings: findings.clone(),
            slow: 7,
            limited: 3,
            coverage: None,
            queue: QueueWork::default(),
            elapsed: Duration::from_micros(1_234_567),
        }),
        expected(&format!(
            r#""event":"progress","executions":1000,{text},"slow":7,"limited":3,"elapsed_us":1234567"#
        ))
    );
    let mut summary = Summary {
        executions: 2000,
        findings,
        slow: 7,
        limited: 3,
        stop: StopReason::BudgetSpent,
        reproducibility: Reproducibility::Kept,
        coverage: None,
        queue: QueueWork::default(),
        elapsed: Duration::MAX,
    };
    assert_eq!(
        line(&Event::Finished(summary.clone())),
        expected(&format!(
            r#""event":"finished","executions":2000,{text},"slow":7,"limited":3,"stop":"budget_spent","first_timeout":null,"elapsed_us":18446744073709551615"#
        ))
    );
    summary.stop = StopReason::StopRequested;
    summary.reproducibility = Reproducibility::Lost { execution: 77 };
    assert!(
        line(&Event::Finished(summary)).contains(r#""stop":"stop_requested","first_timeout":77,"#)
    );
}

#[test]
fn a_campaign_with_coverage_says_what_it_reaches() {
    let mut config = CampaignConfig::new(1, Budget::Executions(2000));
    config.buckets = Buckets::V5;
    let started = line(&Event::Started {
        config,
        entries: 3,
        map_len: 4096,
    });
    assert!(
        started.ends_with(concat!(
            r#""mutations":{"block_sizes":"small","splice":true,"walk_inputs":null,"dictionary_tokens":0,"comparisons":false,"auto_dictionary":false},"#,
            r#""coverage":{"map_len":4096,"buckets":"v5","#,
            r#""calibration_runs":5,"schedule":"explore","favored":true,"cost":"work","#,
            r#""trim_executions":512}}"#
        )),
        "{started}"
    );
    config.buckets = Buckets::Classic;
    let started = line(&Event::Started {
        config,
        entries: 3,
        map_len: 1,
    });
    assert!(started.contains(r#""buckets":"classic""#), "{started}");
    let coverage = Coverage {
        entries: 12,
        map_len: 4096,
        positions: 300,
        unstable: 1,
    };
    let findings = BTreeMap::from([(
        FindingKind::TimedOut,
        FindingCounts {
            recorded: 1,
            duplicates: 2,
            over_limit: 3,
            known_trace: 4,
        },
    )]);
    let known = concat!(
        r#""findings":[{"kind":"timed_out","saved":1,"duplicates":2,"over_limit":3,"#,
        r#""known_trace":4}]"#
    );
    let reached = concat!(
        r#""coverage":{"entries":12,"map_len":4096,"positions":300,"unstable":1,"#,
        r#""stability_permille":996},"queue":{"cycle":5,"favored":6,"#,
        r#""trim_executions":70,"trimmed_entries":8,"trimmed_bytes":900}"#
    );
    let queue = QueueWork {
        cycle: 5,
        favored: 6,
        trimmed: Trimmed {
            executions: 70,
            entries: 8,
            bytes: 900,
        },
    };
    assert_eq!(
        line(&Event::Progress {
            executions: 10,
            findings: findings.clone(),
            slow: 7,
            limited: 3,
            coverage: Some(coverage),
            queue,
            elapsed: Duration::ZERO,
        }),
        expected(&format!(
            r#""event":"progress","executions":10,{known},"slow":7,"limited":3,{reached},"elapsed_us":0"#
        ))
    );
    let summary = Summary {
        executions: 10,
        findings,
        slow: 7,
        limited: 3,
        stop: StopReason::BudgetSpent,
        reproducibility: Reproducibility::Kept,
        coverage: Some(coverage),
        queue,
        elapsed: Duration::ZERO,
    };
    assert_eq!(
        line(&Event::Finished(summary)),
        expected(&format!(
            r#""event":"finished","executions":10,{known},"slow":7,"limited":3,"stop":"budget_spent","first_timeout":null,{reached},"elapsed_us":0"#
        ))
    );
}

#[test]
fn the_first_event_says_how_the_queue_is_gone_through() {
    let mut config = CampaignConfig::new(1, Budget::Executions(2000));
    let started = line(&Event::Started {
        config: config.uniform(),
        entries: 3,
        map_len: 1,
    });
    assert!(
        started.ends_with(r#","schedule":"uniform","favored":false,"trim_executions":null}}"#),
        "{started}"
    );
    assert!(started.contains(r#""splice":false"#), "{started}");
    config.cost = Cost::Time;
    config.mutations.walk = NonZeroU32::new(9);
    config.mutations.tokens = 4;
    config.mutations.comparisons = true;
    let started = line(&Event::Started {
        config,
        entries: 3,
        map_len: 1,
    });
    assert!(started.contains(r#""deterministic":false"#), "{started}");
    assert!(started.contains(r#""cost":"time""#), "{started}");
    let changes = r#""splice":true,"walk_inputs":9,"dictionary_tokens":4,"comparisons":true,"auto_dictionary":false"#;
    assert!(started.contains(changes), "{started}");
}

#[test]
fn the_cycles_and_the_trimming_are_told() {
    assert_eq!(
        line(&Event::EntryTrimmed(Trimming {
            entry: EntryId::new(9),
            execution: 120,
            executions: 14,
            before: 80,
            after: 12,
        })),
        expected(concat!(
            r#""event":"entry_trimmed","entry":9,"execution":120,"executions":14,"#,
            r#""before":80,"after":12"#
        ))
    );
    assert_eq!(
        line(&Event::CycleStarted {
            cycle: 4,
            executions: 9000,
            entries: 30,
            favored: 7,
        }),
        expected(concat!(
            r#""event":"cycle_started","cycle":4,"executions":9000,"entries":30,"#,
            r#""favored":7"#
        ))
    );
}

#[test]
fn an_entry_is_told_when_it_is_added_and_when_it_is_calibrated() {
    for (novelty, name) in [
        (Novelty::Nothing, "nothing"),
        (Novelty::NewBucket, "new_bucket"),
        (Novelty::NewPosition, "new_position"),
    ] {
        assert_eq!(
            line(&Event::EntryAdded {
                entry: EntryId::new(9),
                parent: EntryId::new(4),
                operations: 3,
                execution: 77,
                novelty,
                positions: 120,
            }),
            expected(&format!(
                r#""event":"entry_added","entry":9,"parent":4,"operations":3,"execution":77,"novelty":"{name}","positions":120"#
            ))
        );
    }
    for (outcome, text) in [
        (CalibrationOutcome::Stable, r#""stable""#),
        (CalibrationOutcome::Unstable, r#""unstable""#),
        (CalibrationOutcome::Slow, r#""slow""#),
        (CalibrationOutcome::Limited, r#""limited""#),
        (CalibrationOutcome::Unfinished, r#""unfinished""#),
        (
            CalibrationOutcome::Finding(FindingKind::TimedOut),
            r#""finding","verdict":{"kind":"timed_out"}"#,
        ),
    ] {
        assert_eq!(
            line(&Event::Calibrated(Calibration {
                entry: EntryId::new(9),
                execution: 81,
                runs: 5,
                reached: 40,
                unstable: 2,
                outcome,
                positions: 121,
            })),
            expected(&format!(
                r#""event":"entry_calibrated","entry":9,"execution":81,"runs":5,"reached":40,"unstable":2,"outcome":{text},"positions":121"#
            ))
        );
    }
}

#[test]
fn a_name_cannot_control_whoever_prints_it() {
    let mut lines = JsonLines::new(Vec::new());
    let name = b"a\"\\\x1b[2J\r\n\xff\xe2\x80\xae\0b";
    lines.seed_skipped(name, &"because \x1b[31m\u{202e}");
    let bytes = lines.finish().unwrap();
    let (last, text) = bytes.split_last().unwrap();
    assert_eq!(*last, b'\n');
    assert!(text.iter().all(|byte| (b' '..=b'~').contains(byte)));

    // Also when a reader has undone the escapes of JSON.
    let value: Value = serde_json::from_slice(text).unwrap();
    assert_eq!(value["event"], "seed_skipped");
    assert_eq!(value["name"], r#"a"\\\x1b[2J\x0d\x0a\xff\xe2\x80\xae\x00b"#);
    assert_eq!(value["reason"], r"because \x1b[31m\xe2\x80\xae");
}

#[test]
fn a_campaign_that_goes_on_says_from_where() {
    let event = Event::Resumed {
        config: CampaignConfig::new(7, Budget::Executions(2000)),
        times: 2,
        executions: 81,
        entries: 9,
        map_len: 64,
        taken_back: TakenBack {
            entries: 3,
            findings: 1,
            log_bytes: 400,
        },
    };
    let text = concat!(
        r#""event":"resumed","times":2,"executions":81,"entries":9,"#,
        r#""budget":{"executions":2000},"#,
        r#""taken_back":{"entries":3,"findings":1,"log_bytes":400}"#
    );
    assert_eq!(line(&event), expected(text));
}

#[test]
fn the_bytes_of_the_lines_are_counted_from_where_the_log_was() {
    let mut lines = JsonLines::after(Vec::new(), 1000);
    assert_eq!(lines.position(), Some(1000));
    lines.emit(&Event::ReproducibilityLost { execution: 7 });
    lines.executor_chosen("forkserver", None);
    let written = u64::try_from(lines.writer().len()).unwrap();
    assert_eq!(lines.position(), Some(1000 + written));
}

#[test]
fn the_executor_has_a_line() {
    let mut lines = JsonLines::new(Vec::new());
    lines.executor_chosen("forkserver", None);
    lines.executor_chosen("persistent", NonZeroU32::new(1000));
    let text = String::from_utf8(lines.finish().unwrap()).unwrap();
    let start = r#"{"schema":"splicefuzz.event/1","event":"executor_chosen","executor":"#;
    let expected =
        format!("{start}\"forkserver\"}}\n{start}\"persistent\",\"iterations\":1000}}\n");
    assert_eq!(text, expected);
}
