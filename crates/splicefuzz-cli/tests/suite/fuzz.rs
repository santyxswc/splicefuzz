/*
 * @file fuzz.rs
 * @brief Campaigns that find bugs, that repeat, and that say what they did.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

//! @brief Campaigns that find bugs, that repeat, and that say what they did.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::{Value, json};

use crate::campaign::{Place, SEEDS, finish, list, on, start};
use crate::support::{harmless, parse, repro, stdout, take_sandbox};

#[test]
fn it_finds_the_planted_bug_and_repro_repeats_it() {
    let place = Place::new("fuzz-planted", &SEEDS);
    let output = place.run("--seed 1 --budget 500x --deterministic", "planted-overflow");
    let text = stdout(&output, 1);
    assert!(text.starts_with("seed       1\n"), "{text}");
    assert!(text.contains("  SIGABRT (signal 6): 8 saved, "), "{text}");
    assert!(
        text.contains("\nrepeat     --seed 1 --budget 500x --deterministic --executor forkexec\n"),
        "{text}"
    );

    let crashes = list(&place.out.join("crashes"));
    assert_eq!(crashes.len(), 8);
    for crash in crashes {
        let mut command = repro();
        let output = on(command.arg(crash), "planted-overflow").output().unwrap();
        let text = stdout(&output, 1);
        assert!(text.contains("crashed with SIGABRT (signal 6)"), "{text}");
        assert!(text.contains("heap-buffer-overflow"), "{text}");
    }
}

#[test]
fn a_campaign_without_findings_ends_with_zero() {
    let place = Place::new("fuzz-clean", &SEEDS);
    let output = place.run("--budget 50x --quiet", "echo-input");
    let text = stdout(&output, 0);
    assert!(text.contains("\nfindings   no findings\n"), "{text}");
    assert_eq!(output.stderr, b"");
    assert_eq!(list(&place.out.join("queue")).len(), 3);
}

#[test]
fn the_same_seed_leaves_the_same_tree() {
    let campaign = |name: &str, options: &str, program: &str| {
        let place = Place::new(name, &SEEDS);
        stdout(&place.run(options, program), 1);
        place.tree()
    };
    for (program, budget) in [("planted-overflow", 300), ("planted-signal", 1000)] {
        let run = |name: &str, seed: u32| {
            let options =
                format!("--seed {seed} --budget {budget}x --deterministic --max-findings 20");
            campaign(&format!("fuzz-same-{program}-{name}"), &options, program)
        };
        let first = run("first", 7);
        assert!(first.len() > 40, "{}", first.len());
        assert_eq!(first, run("second", 7));

        let other = run("other", 8);
        let crashes = |tree: &BTreeMap<PathBuf, Vec<u8>>| {
            tree.iter()
                .filter(|(path, _)| path.starts_with("crashes"))
                .map(|(_, bytes)| bytes.clone())
                .collect::<Vec<_>>()
        };
        assert_ne!(crashes(&first), crashes(&other));
    }
}

#[test]
fn a_seed_from_the_system_can_be_given_again() {
    let first = Place::new("fuzz-system-first", &SEEDS);
    let output = first.run("--budget 300x --format json", "planted-signal");
    let seed = parse(&stdout(&output, 1))["seed"]
        .as_str()
        .unwrap()
        .to_owned();
    // It is known from the first line, before anything can go wrong.
    let errors = String::from_utf8(output.stderr).unwrap();
    let line = format!("started    --seed {seed}, 3 seeds in the queue, forkexec executor");
    assert!(errors.starts_with("sandbox    "), "{errors}");
    assert_eq!(errors.lines().nth(1), Some(line.as_str()));
    assert_eq!(first.events()[0]["seed"], seed.as_str());

    let second = Place::new("fuzz-system-second", &SEEDS);
    let hexadecimal = format!("{:#x}", seed.parse::<u64>().unwrap());
    let options = format!("--budget 300x --seed {hexadecimal}");
    stdout(&second.run(&options, "planted-signal"), 1);
    assert_eq!(first.tree(), second.tree());
}

#[test]
fn a_time_is_a_budget_too() {
    let place = Place::new("fuzz-time", &SEEDS);
    let output = place.run("--budget 2s --format json", "echo-input");
    let summary = parse(&stdout(&output, 0));
    assert_eq!(summary["stop"], "budget_spent");
    assert_eq!(summary["deterministic"], false);
    assert!(summary["elapsed_us"].as_u64().unwrap() >= 2_000_000);
    assert_eq!(
        place.events()[0]["budget"],
        json!({"duration_us": 2_000_000})
    );
    let errors = String::from_utf8(output.stderr).unwrap();
    assert!(errors.contains("\nprogress   "), "{errors}");
}

#[test]
fn a_deterministic_campaign_reports_every_thousand_executions() {
    let place = Place::new("fuzz-progress", &SEEDS);
    let output = place.run("--seed 3 --budget 2500x --deterministic", "planted-signal");
    stdout(&output, 1);
    let shown = String::from_utf8(output.stderr).unwrap();
    let shown: Vec<&str> = shown.lines().collect();
    assert_eq!(shown.len(), 4, "{shown:?}");
    assert!(shown[2].starts_with("progress   1000 executions in "));
    assert!(shown[3].starts_with("progress   2000 executions in "));
    let events = place.events();
    let logged: Vec<&Value> = events
        .iter()
        .filter(|event| event["event"] == "progress")
        .map(|event| &event["executions"])
        .collect();
    assert_eq!(logged, [1000, 2000]);
}

#[test]
fn the_summary_has_the_fields_of_the_document() {
    let place = Place::new("fuzz-summary", &SEEDS);
    fs::create_dir(place.seeds.join("directory")).unwrap();
    let output = place.run(
        "--seed 0xffffffffffffffff --budget 400x --deterministic --max-findings 2 --format json",
        "planted-signal",
    );
    let mut summary = parse(&stdout(&output, 1));
    let warning = "the seed directory is not used: it is not a regular file";
    let errors = String::from_utf8(output.stderr).unwrap();
    assert!(
        errors.contains(&format!("splicefuzz: warning: {warning}\n")),
        "{errors}"
    );

    // The parts that change with the machine and with the mutator.
    take_sandbox(&mut summary);
    assert!(summary["elapsed_us"].take().is_u64());
    let mut saved = 0;
    for (finding, (signal, name)) in summary["findings"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .zip([(6, "SIGABRT"), (11, "SIGSEGV")])
    {
        assert_eq!(finding["kind"], "crashed");
        assert_eq!(finding["signal"], signal);
        assert_eq!(finding["signal_name"], name);
        assert_eq!(finding["saved"], 2);
        assert!(finding["duplicates"].is_u64() && finding["over_limit"].is_u64());
        assert_eq!(finding.as_object().unwrap().len(), 6);
        saved += 2;
    }
    assert_eq!(list(&place.out.join("crashes")).len(), saved);
    assert_eq!(summary["findings"].take().as_array().unwrap().len(), 2);
    let out = place.out.to_str().unwrap();
    assert_eq!(
        summary,
        json!({
            "schema": "splicefuzz.fuzz/1",
            "seed": "18446744073709551615",
            "deterministic": true,
            // What a blind campaign has whatever the options say.
            "schedule": "uniform",
            "favored": false,
            "trim_executions": null,
            "mutations": {
                "block_sizes": "small",
                "splice": false,
                "walk_inputs": null,
                "dictionary_tokens": 0,
                "comparisons": false,
                "auto_dictionary": false,
            },
            "executor": "forkexec",
            "iterations": null,
            "timeout_us": 120_000_000,
            "slow": 0,
            "limited": 0,
            "confirmations": 0,
            "suspicious": 0,
            "executions": 400,
            "elapsed_us": null,
            "stop": "budget_spent",
            "first_timeout": null,
            "findings": null,
            "limits": {
                "file_size": 1_073_741_824,
                "memory": {"kind": "address_space", "bytes": 2_147_483_648_u64},
                "oom_is_bug": false,
            },
            "sandbox": null,
            "sandbox_restart": null,
            "target": splicefuzz_e2e::program("planted-signal").to_str().unwrap(),
            "output": out,
            "seeds": {"used": 3, "skipped": 1},
            "resumed": null,
            "incomplete_sweeps": 0,
            "cleanup_complete": true,
            "log": {"path": format!("{out}/events.jsonl"), "complete": true},
            "warnings": [warning],
        })
    );
}

#[test]
fn the_log_tells_the_campaign_from_start_to_end() {
    let place = Place::new("fuzz-log", &SEEDS);
    fs::create_dir(place.seeds.join("directory")).unwrap();
    stdout(
        &place.run(
            "--seed 5 --budget 500x --deterministic --quiet",
            "planted-signal",
        ),
        1,
    );
    harmless(&fs::read(place.out.join("events.jsonl")).unwrap());
    let events = place.events();
    let names: Vec<&str> = events
        .iter()
        .map(|event| event["event"].as_str().unwrap())
        .collect();
    assert_eq!(
        names[..6],
        [
            "started",
            "executor_chosen",
            "seed_skipped",
            "seed_run",
            "seed_run",
            "seed_run"
        ]
    );
    assert_eq!(names.last(), Some(&"finished"));
    assert!(
        events
            .iter()
            .all(|event| event["schema"] == "splicefuzz.event/1")
    );

    // The crashes are in the order of the numbers of their files.
    let found: Vec<String> = events
        .iter()
        .filter(|event| event["event"] == "finding_saved")
        .enumerate()
        .map(|(number, event)| {
            let signal = event["verdict"]["signal"].as_u64().unwrap();
            format!("id:{number:06},sig:{signal:02}")
        })
        .collect();
    let files: Vec<String> = list(&place.out.join("crashes"))
        .iter()
        .map(|path| path.file_name().unwrap().to_str().unwrap().to_owned())
        .collect();
    assert!(found.len() > 1, "{found:?}");
    assert_eq!(found, files);
}

#[test]
fn the_target_gets_the_environment_and_the_standard_input() {
    // It has no `@@`, so the input is the standard input. It aborts only if
    // it got both.
    let place = Place::new("fuzz-stdin", &[("a", b"name\n")]);
    let script = r#"read -r line; [ -n "$line" ] && [ "$MARK" = yes ] && kill -ABRT $$"#;
    let mut command = place.fuzz("--seed 1 --budget 20x --env MARK=yes");
    // Every seed crashes, which is an error of its own, so a second one that
    // does not is needed.
    fs::write(place.seeds.join("b"), "\n").unwrap();
    command.args(["--", "sh", "-c", script]);
    let output = finish(start(&mut command));
    let text = stdout(&output, 1);
    assert!(text.contains("  SIGABRT (signal 6): "), "{text}");
    let parameters = fs::read_to_string(place.out.join("splicefuzz/parameters")).unwrap();
    assert!(
        parameters.contains("\ntarget sh\nargument -c\n"),
        "{parameters}"
    );
    assert!(parameters.ends_with("\nenv MARK=yes\n"), "{parameters}");
}

#[test]
fn the_table_of_the_buckets_changes_nothing_in_a_blind_campaign() {
    let run = |name: &str, options: &str| {
        let place = Place::new(name, &SEEDS);
        let options = format!("--seed 4 --budget 200x --quiet {options}");
        let text = stdout(&place.run(&options, "planted-signal"), 1);
        assert!(!text.contains("\ncoverage "), "{text}");
        let events = place.events();
        assert!(events.iter().all(|event| event.get("coverage").is_none()));
        let mut tree = place.tree();
        let parameters = tree.remove(Path::new("splicefuzz/parameters")).unwrap();
        (String::from_utf8(parameters).unwrap(), tree)
    };
    let (default, tree) = run("fuzz-buckets-default", "");
    assert!(default.contains("\nbuckets classic\n"), "{default}");
    let (classic, same) = run("fuzz-buckets-classic", "--buckets classic");
    assert_eq!((&classic, &same), (&default, &tree));
    let (v5, same) = run("fuzz-buckets-v5", "--buckets v5");
    assert_eq!(v5, default.replace("\nbuckets classic\n", "\nbuckets v5\n"));
    assert_eq!(same, tree, "nobody looks at the coverage");
}

#[test]
fn no_core_dump_is_left() {
    // The limit is a hard one of the target, whatever the shell allows.
    let place = Place::new("fuzz-core", &[("a", b"name\n")]);
    let mut command = Command::new("sh");
    let fuzz = place.fuzz("--budget 1x --quiet");
    command.args(["-c", "ulimit -S -c \"$(ulimit -H -c)\"; exec \"$0\" \"$@\""]);
    command.arg(fuzz.get_program()).args(fuzz.get_args());
    let script = r#"[ "$(ulimit -H -c)" = "$(ulimit -S -c)" ] && [ "$(ulimit -S -c)" -le 1 ]"#;
    // A signal if the limit is another one: the campaign would not end with 0.
    let script = format!("{script} || kill -KILL $$");
    command.args(["--", "sh", "-c", &script]);
    stdout(&finish(start(&mut command)), 0);
}
