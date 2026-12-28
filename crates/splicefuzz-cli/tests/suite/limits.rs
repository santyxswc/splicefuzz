/*
 * @file limits.rs
 * @brief What every command says about a target that uses too much.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.8.0
 * @copyright Apache-2.0
 */

//! @brief What every command says about a target that uses too much.
//!
//! The target writes at most 8 MiB by itself, so nothing here can fill a disk if a
//! limit fails.

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;
use std::process::Output;

use serde_json::{Value, json};
use splicefuzz_e2e::program;

use crate::campaign::{Place, finish, start};
use crate::support::{complaint, input, parse, repro, splicefuzz, stdout, vacant};
use crate::triage::Found;

/// @brief The smallest limit that the command line takes: one byte more than what is
/// kept of the standard error.
const SMALL: &str = "1048577";

/// @brief Runs a test program on an input.
///
/// @param test A name that is unique among the tests.
///
/// @param bytes The input.
///
/// @param options Options of `repro`, separated by spaces.
///
/// @param name The test program.
///
/// @return What `splicefuzz` did.
fn run(test: &str, bytes: &[u8], options: &str, name: &str) -> Output {
    repro()
        .args(options.split_whitespace())
        .arg(input(test, bytes))
        .arg("--")
        .arg(program(name))
        .output()
        .unwrap()
}

/// @brief Writes a script that starts a program with AddressSanitizer, which its own
/// file does not show.
///
/// @param test A name that is unique among the tests.
///
/// @return The script.
fn hiding(test: &str) -> PathBuf {
    let path = input(test, b"");
    let name = program("resources-asan");
    fs::write(&path, format!("#!/bin/sh\nexec '{}'\n", name.display())).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
    path
}

#[test]
fn repro_tells_a_limit_from_a_crash_and_from_an_exit() {
    let options = format!("--file-size-limit {SMALL}");
    let text = stdout(&run("limits-text", b"w", &options, "resources"), 5);
    assert!(
        text.starts_with("verdict    ended at the limit on the size of a file\n"),
        "{text}"
    );
    assert!(
        text.contains("\nlimits     1048577 for a file, 2GiB of address space\n"),
        "{text}"
    );
    let options = format!("--format json {options}");
    let found = parse(&stdout(&run("limits-json", b"w", &options, "resources"), 5));
    assert_eq!(
        found["verdict"],
        json!({"kind": "limit_reached", "resource": "file_size"})
    );
    assert_eq!(found["finding"], false);
    assert_eq!(
        found["limits"],
        json!({
            "file_size": 1_048_577,
            "memory": {"kind": "address_space", "bytes": 2_147_483_648_u64},
            "oom_is_bug": false,
        })
    );
    // Without the limit it ends at its own total, and by default that is far below it.
    for options in ["--file-size-limit none", ""] {
        stdout(&run("limits-none", b"w", options, "resources"), 0);
    }
    // The signal alone is a crash if there was no limit.
    let options = "--file-size-limit none";
    let text = stdout(&run("limits-signal", b"s", options, "resources"), 1);
    assert!(text.contains("SIGXFSZ (signal 25)"), "{text}");
}

#[test]
fn a_report_of_a_sanitizer_is_read_under_the_smallest_limit() {
    let options = format!("--format json --file-size-limit {SMALL} --memory-limit 1MiB");
    let output = run("limits-report", b"", &options, "heap-overflow");
    let found = parse(&stdout(&output, 1));
    let report = &found["sanitizer"]["report"];
    assert_eq!(report["kind"], "heap-buffer-overflow");
    assert_eq!(report["access"], "write");
    assert_eq!(
        found["limits"]["memory"],
        json!({"kind": "single_allocation", "bytes": 1 << 20})
    );
    assert_eq!(found["warnings"], json!([]));
}

#[test]
fn a_limit_that_leaves_no_room_for_the_standard_error_is_refused() {
    let output = run("limits-low", b"", "--file-size-limit 1MiB", "resources");
    let line = complaint(&output, 2);
    assert!(line.contains("is 1048576 bytes, and"), "{line}");
    assert!(line.contains("more than the 1048576 bytes"), "{line}");
    for value in ["", "0", "1GB", "unlimited", "9223372036854775808"] {
        for name in ["--file-size-limit", "--memory-limit"] {
            let option = format!("{name}={value}");
            complaint(&run("limits-bad", b"", &option, "resources"), 2);
        }
    }
}

#[test]
fn an_allocation_that_cannot_be_made_is_a_bug_only_if_it_is_asked() {
    for name in ["resources", "resources-asan"] {
        let text = stdout(&run("limits-null", b"m", "", name), 0);
        assert!(text.contains("completed with exit code 4"), "{text}");
        assert!(text.contains("null"), "{text}");
    }
    let output = run("limits-oom", b"m", "--oom-is-bug", "resources-asan");
    let text = stdout(&output, 1);
    assert!(
        text.contains("\nreport     AddressSanitizer: allocation-size-too-big\n"),
        "{text}"
    );
    // There is nobody who could report it.
    let output = run("limits-oom-plain", b"m", "--oom-is-bug", "resources");
    let text = stdout(&output, 0);
    assert!(text.contains("--oom-is-bug changes nothing"), "{text}");
    // The variable of the user cannot say something else.
    let options = "--env ASAN_OPTIONS=max_allocation_size_mb=1";
    let line = complaint(&run("limits-both", b"", options, "resources-asan"), 2);
    assert!(line.contains("max_allocation_size_mb"), "{line}");
}

#[test]
fn a_sanitizer_that_the_file_does_not_show_is_told_what_to_do() {
    let script = hiding("limits-hidden");
    let run = |options: &str| {
        let mut command = repro();
        command.args(options.split_whitespace());
        command.arg(input("limits-hidden-input", b"x"));
        command.arg("--").arg(&script).output().unwrap()
    };
    let output = run("");
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("use `--memory-limit none`"), "{text}");
    stdout(&run("--memory-limit none"), 0);

    // A campaign without coverage has nothing to ask before the seeds.
    let place = Place::new("limits-hidden-fuzz", &[("a", b"x")]);
    let mut command = place.fuzz("--quiet --budget 5x --seed 1");
    let output = finish(start(command.arg("--").arg(&script)));
    let line = complaint(&output, 3);
    assert!(line.contains("use `--memory-limit none`"), "{line}");

    let small = vacant("limits-hidden-small");
    let mut command = splicefuzz();
    command.arg("tmin").arg(input("limits-hidden-tmin", b"x"));
    command.arg("-o").arg(&small).arg("--").arg(&script);
    let line = complaint(&command.output().unwrap(), 3);
    assert!(line.contains("use `--memory-limit none`"), "{line}");
    assert!(!small.exists());

    let found = Found::new(
        "limits-hidden-triage",
        &[("crashes/id:000000,sig:06", b"x")],
    );
    let mut command = found.triage("");
    let output = finish(start(command.arg("--").arg(&script)));
    let errors = String::from_utf8(output.stderr).unwrap();
    assert!(errors.contains("Use `--memory-limit none`"), "{errors}");
}

#[test]
fn a_campaign_counts_what_goes_over_the_limit_and_goes_on() {
    for (name, blind) in [("resources", true), ("resources-coverage", false)] {
        let place = Place::new(&format!("limits-{name}"), &[("a", b"a"), ("b", b"bb")]);
        let options = format!(
            "--quiet --deterministic --budget 600x --seed 3 --file-size-limit {SMALL} \
             --format json --timeout 60s"
        );
        let mut command = if blind {
            place.fuzz(&options)
        } else {
            place.guided(&options)
        };
        let output = finish(start(command.arg("--").arg(program(name))));
        let summary = parse(&String::from_utf8(output.stdout).unwrap());
        assert_eq!(summary["executions"], 600, "{name}");
        let limited = summary["limited"].as_u64().unwrap();
        assert!(limited > 0 && limited < 300, "{summary}");
        assert_eq!(summary["limits"]["file_size"], 1_048_577);
        // Nothing that was saved has the signal of the limit.
        for kind in summary["findings"].as_array().unwrap() {
            assert_ne!(kind["signal"], 25, "{summary}");
        }
        for entry in fs::read_dir(place.out.join("queue")).unwrap() {
            let bytes = fs::read(entry.unwrap().path()).unwrap();
            assert_ne!(bytes.first().map(|byte| byte % 16), Some(7), "{bytes:?}");
        }
        let log = fs::read_to_string(place.out.join("events.jsonl")).unwrap();
        let last: Value = serde_json::from_str(log.lines().last().unwrap()).unwrap();
        assert_eq!(last["limited"], limited);
        let parameters = fs::read_to_string(place.out.join("splicefuzz/parameters")).unwrap();
        assert!(
            parameters.contains("\nfile-size-limit 1048577\nmemory-limit 2147483648\n"),
            "{parameters}"
        );
    }
}

#[test]
fn a_campaign_whose_inputs_mostly_go_over_the_limit_gets_a_warning() {
    // The other seed keeps it alive. Its changes are mostly like it.
    let seeds: [(&str, &[u8]); 4] = [("a", b"w"), ("b", b"g"), ("c", b"7"), ("d", b"x")];
    let place = Place::new("limits-warning", &seeds);
    let options = format!("--quiet --budget 4x --seed 1 --file-size-limit {SMALL}");
    let mut command = place.fuzz(&options);
    let output = finish(start(command.arg("--").arg(program("resources"))));
    let errors = String::from_utf8(output.stderr.clone()).unwrap();
    assert!(errors.contains("most inputs end at the limit"), "{errors}");
    let text = stdout(&output, 0);
    assert!(
        text.contains("over limit 3 inputs went over the limit on the size of a file, and are"),
        "{text}"
    );
    assert!(
        text.contains(&format!(" --file-size-limit {SMALL} --executor ")),
        "{text}"
    );

    // If there is no other seed, there is nothing to change.
    let place = Place::new("limits-only", &seeds[..3]);
    let mut command = place.fuzz(&options);
    let output = finish(start(command.arg("--").arg(program("resources"))));
    let line = complaint(&output, 2);
    assert!(line.contains("go over a limit"), "{line}");
}

#[test]
fn the_commands_about_coverage_say_how_it_ended() {
    let mut command = splicefuzz();
    command.args(["showmap", "--no-core", "--file-size-limit", SMALL]);
    command.arg(input("limits-showmap", b"w"));
    command.arg("--").arg(program("resources-coverage"));
    let text = stdout(&command.output().unwrap(), 5);
    assert!(
        text.starts_with("verdict    ended at the limit on the size of a file\n"),
        "{text}"
    );

    let place = Place::new("limits-cmin", &[("a", b"a"), ("w", b"w")]);
    let mut command = splicefuzz();
    command.args(["cmin", "--format", "json", "--file-size-limit", SMALL]);
    command
        .arg("-i")
        .arg(&place.seeds)
        .arg("-o")
        .arg(&place.out);
    command.arg("--").arg(program("resources-coverage"));
    // It is no finding, and what is left is complete.
    let output = command.output().unwrap();
    let report = parse(&stdout(&output, 0));
    assert_eq!(
        report["not_completed"],
        json!([{"name": "w", "verdict": {"kind": "limit_reached", "resource": "file_size"}}])
    );
    assert_eq!(report["kept"][0]["from"], "a");
    assert_eq!(report["output"]["files"], 1);
    let errors = String::from_utf8(output.stderr).unwrap();
    assert!(errors.contains("the file w is not kept"), "{errors}");
    fs::remove_dir_all(&place.out).unwrap();
    let mut command = splicefuzz();
    command.args(["cmin", "--file-size-limit", SMALL]);
    command
        .arg("-i")
        .arg(&place.seeds)
        .arg("-o")
        .arg(&place.out);
    command.arg("--").arg(program("resources-coverage"));
    let text = stdout(&command.output().unwrap(), 0);
    assert!(
        text.contains("\nover limit 1 file\n  w: ended at the limit on the size of a file\n"),
        "{text}"
    );
}

#[test]
fn triage_does_not_take_a_limit_for_the_crash() {
    let found = Found::new(
        "limits-triage",
        &[
            ("crashes/id:000000,sig:25", b"w"),
            ("crashes/id:000001,sig:06", b"m"),
        ],
    );
    let options = format!("--file-size-limit {SMALL} --oom-is-bug");
    let output = found.report(&options, "resources-asan");
    let text = stdout(&output, 1);
    assert!(
        text.starts_with("found      1 finding in 1 group\n"),
        "{text}"
    );
    assert!(text.contains("allocation-size-too-big"), "{text}");
    assert!(
        text.contains("  crashes/id:000000,sig:25: ended at the limit on the size of a file\n"),
        "{text}"
    );
    let report = found.json();
    assert_eq!(
        report["not_reproduced"][0]["verdict"],
        json!({"kind": "limit_reached", "resource": "file_size"})
    );
    // The command of the example has the same limits.
    let page = found.read("report.md");
    let group = report["groups"][0]["id"].as_str().unwrap();
    let example = found.read(&format!("groups/{group}/README.md"));
    let command = format!(" --file-size-limit {SMALL} --oom-is-bug input -- ");
    assert!(example.contains(&command), "{example}\n{page}");
}

#[test]
fn tmin_has_nothing_to_keep_of_a_limit() {
    let small = vacant("limits-tmin-small");
    let mut command = splicefuzz();
    command.args(["tmin", "--file-size-limit", SMALL]);
    command.arg(input("limits-tmin", b"w"));
    command.arg("-o").arg(&small);
    command.arg("--").arg(program("resources"));
    let line = complaint(&command.output().unwrap(), 2);
    assert!(line.contains("did not fail"), "{line}");
    assert!(!small.exists());
}

#[test]
fn a_campaign_that_cannot_stop_the_core_dumps_says_so_once() {
    let pattern = fs::read_to_string("/proc/sys/kernel/core_pattern").unwrap();
    let place = Place::new("limits-cores", &[("a", b"a")]);
    let mut command = std::process::Command::new("prlimit");
    command.args(["--core=0:0", "--"]);
    command.arg(crate::support::binary());
    // No input of this campaign crashes: it only runs the seed.
    command.args([
        "fuzz", "--blind", "--quiet", "--budget", "1x", "--seed", "1",
    ]);
    command
        .arg("-i")
        .arg(&place.seeds)
        .arg("-o")
        .arg(&place.out);
    command.arg("--").arg(program("resources"));
    let output = command.output().unwrap();
    stdout(&output, 0);
    let errors = String::from_utf8(output.stderr).unwrap();
    let told = errors
        .matches("hard limit of this process on core dumps is 0")
        .count();
    assert_eq!(told, usize::from(pattern.starts_with('|')), "{errors}");

    let mut command = std::process::Command::new("prlimit");
    command.args(["--core=0:0", "--fsize=5000000", "--"]);
    command.arg(crate::support::binary());
    command.args(["doctor", "--format", "json"]);
    let report = parse(&stdout(&command.output().unwrap(), 0));
    let check = |name: &str| {
        let checks = report["checks"].as_array().unwrap();
        checks
            .iter()
            .find(|check| check["name"] == name)
            .unwrap()
            .clone()
    };
    if pattern.starts_with('|') {
        let cores = check("core_pattern");
        assert_eq!(cores["status"], "warning");
        let note = cores["note"].as_str().unwrap();
        assert!(note.contains("hard limit that is not 0"), "{note}");
    }
    let file = check("file_size_limit");
    assert_eq!(file["status"], "warning");
    assert_eq!(file["value"], "5000000");
    assert_eq!(check("memory_limit")["value"], "2GiB");
}
