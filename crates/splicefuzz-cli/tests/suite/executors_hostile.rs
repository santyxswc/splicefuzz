/*
 * @file executors_hostile.rs
 * @brief Whole campaigns on targets that stay alive and attack the fuzzer.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.4.0
 * @copyright Apache-2.0
 */

//! @brief Whole campaigns on targets that stay alive and attack the fuzzer.
//!
//! Whatever they do, the campaign ends by itself, says how with one of its exit
//! codes, leaves no process, and leaves a directory in which everything can be
//! rebuilt. [`finish`] fails after its own deadline.

use std::fs;
use std::time::Duration;

use splicefuzz_contract::marked;

use crate::campaign::{Place, all_rebuild, finish, send, start};
use crate::support::{harmless, parse, stdout};

/// @brief Runs a campaign, and checks what is true of every one.
///
/// @param name A name that is unique among the tests.
///
/// @param seeds The seeds.
///
/// @param options The options, separated by spaces.
///
/// @param program The test program and its arguments.
///
/// @param codes The exit codes that it may have.
///
/// @return The summary, or nothing if there is none.
fn survive(
    name: &str,
    seeds: &[(&str, &[u8])],
    options: &str,
    program: &[&str],
    codes: &[i32],
) -> Option<serde_json::Value> {
    let place = Place::new(name, seeds);
    let mark = format!("-mark-{name}");
    let mut command = place.guided(&format!("--quiet --seed 1 --format json {options}"));
    command.arg("--").arg(splicefuzz_e2e::program(program[0]));
    command.args(&program[1..]).arg(&mark);
    let output = finish(start(&mut command));
    let code = output.status.code().unwrap();
    assert!(codes.contains(&code), "{name}: {output:?}");
    let text = stdout(&output, code);
    assert_eq!(marked(&mark), [0; 0], "{name}");
    if place.out.exists() {
        harmless(&fs::read(place.out.join("events.jsonl")).unwrap());
        all_rebuild(&place);
    }
    (!text.is_empty()).then(|| {
        let summary = parse(&text);
        assert_eq!(summary["cleanup_complete"], true, "{summary}");
        summary
    })
}

#[test]
fn a_harness_that_does_everything_wrong() {
    // One seed for each thing that it can do.
    let seeds: Vec<(String, Vec<u8>)> = b"abdefhklmnoprsz"
        .iter()
        .map(|byte| (char::from(*byte).to_string(), vec![*byte, 7, 7]))
        .collect();
    let seeds: Vec<(&str, &[u8])> = seeds
        .iter()
        .map(|(name, bytes)| (name.as_str(), bytes.as_slice()))
        .collect();
    for (program, executor) in [
        ("harness", "forkserver"),
        ("harness", "persistent"),
        ("harness-asan", "persistent"),
    ] {
        let options = format!(
            "--budget 400x --timeout 300ms --hang-timeout 600ms --max-len 64 --iterations 20 \
             --executor {executor}"
        );
        let name = format!("wrong-{program}-{executor}");
        let summary = survive(&name, &seeds, &options, &[program], &[1]).unwrap();
        assert_eq!(summary["executions"], 400, "{summary}");
        assert!(summary["suspicious"].as_u64().unwrap() > 0, "{summary}");
        let kinds: Vec<_> = summary["findings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|finding| finding["kind"].as_str().unwrap())
            .collect();
        assert!(kinds.contains(&"crashed") && kinds.contains(&"timed_out"));
    }
}

#[test]
fn a_target_that_breaks_the_protocol() {
    // These say something wrong before there is a campaign.
    for attack in [
        "exits",
        "flood",
        "magic",
        "version",
        "guards",
        "capabilities",
        "reserved",
        "first",
    ] {
        let name = format!("greets-{attack}");
        let program = ["hostile-channel", attack];
        let seeds: [(&str, &[u8]); 1] = [("a", b"a")];
        let summary = survive(&name, &seeds, "--budget 5x", &program, &[3]);
        assert!(summary.is_none());
    }
    // These wait for a campaign. A new process of this program always exits, so
    // no lie becomes a finding.
    for executor in ["forkserver", "persistent"] {
        for attack in [
            "iteration",
            "two-done",
            "echo",
            "refuses",
            "generation",
            "stopped",
            "two-ended",
            "early-done",
            "half-end",
            "alive",
            "leaves-writer",
            "none",
        ] {
            let name = format!("breaks-{executor}-{attack}");
            let options = format!("--budget 5x --timeout 300ms --executor {executor}");
            let seeds: [(&str, &[u8]); 2] = [("a", b"a"), ("b", b"b")];
            let program = ["hostile-channel", attack];
            // One that says nothing about its child is slow with every seed. If no
            // child can be created, the campaign cannot go on.
            let summary = survive(&name, &seeds, &options, &program, &[0, 2, 4]);
            if let Some(summary) = summary {
                assert_eq!(summary["findings"], serde_json::json!([]), "{attack}");
            }
        }
    }
}

#[test]
fn a_program_that_hangs_floods_or_leaves_processes() {
    let quiet: [(&str, &[u8]); 2] = [("a", b"ok, this one ends"), ("b", b"no")];
    let times = "--budget 12x --timeout 300ms --hang-timeout 600ms";
    // It never ends, so no seed is left.
    let program = ["ignore-signals-coverage"];
    survive("ignores", &quiet, times, &program, &[2]);
    survive("sessions", &quiet, times, &["new-session-coverage"], &[2]);
    survive(
        "leaves",
        &quiet,
        times,
        &["hang-and-leave-coverage", "@@"],
        &[1],
    )
    .unwrap();
    // The process that is left does not hold the campaign.
    let options = "--budget 12x --timeout 120s";
    let program = ["new-session-coverage", "exit"];
    survive("leaves-session", &quiet, options, &program, &[0]).unwrap();
    let program = ["hostile-crash-coverage", "@@"];
    survive("escapes", &quiet, options, &program, &[1]).unwrap();
    // 40 MB for each input, of which 1 MiB is kept.
    let program = ["flood-coverage", "10000"];
    survive("floods", &quiet, options, &program, &[0]).unwrap();
}

#[test]
fn no_process_of_a_target_that_stays_alive_survives_the_fuzzer() {
    for executor in ["forkserver", "persistent"] {
        for signal in ["INT", "KILL"] {
            // The second seed hangs for much longer than the test.
            let seeds: [(&str, &[u8]); 2] = [("a", b"x"), ("b", b"h")];
            let place = Place::new(&format!("death-{executor}-{signal}"), &seeds);
            let mark = format!("-mark-death-{executor}-{signal}");
            let (options, seed) = if signal == "INT" {
                ("", "progress")
            } else {
                ("--budget 100x --timeout 110s", "seed_run")
            };
            let mut command = place.guided(&format!("--quiet --executor {executor} {options}"));
            let program = if signal == "INT" {
                "planted-harness"
            } else {
                "harness"
            };
            command.arg("--").arg(splicefuzz_e2e::program(program));
            let mut child = start(command.arg(&mark));
            place.wait_for(seed, &mut child);
            // The mark is an argument of the fuzzer too.
            let mut processes = marked(&mark);
            processes.retain(|pid| *pid != child.id());
            assert_ne!(processes, [0; 0]);
            // None of them can leave a core dump: 1 is for a program that gets it.
            let program_of = |pid: u32| std::fs::read_link(format!("/proc/{pid}/exe")).ok();
            let fuzzer = program_of(child.id());
            for pid in processes {
                // A process that the fuzzer has just created is still the fuzzer, with
                // its arguments and its limits, until it executes the target. It sets
                // the limit before that. The program is read first: once it is the
                // target, the limit was set.
                if program_of(pid) == fuzzer {
                    continue;
                }
                let limits = std::fs::read_to_string(format!("/proc/{pid}/limits"));
                let limits = limits.unwrap_or_default();
                let core = limits.lines().find(|line| line.starts_with("Max core"));
                if let Some(core) = core {
                    let words: Vec<_> = core.split_whitespace().collect();
                    assert!(
                        words[4..6].iter().all(|most| matches!(*most, "0" | "1")),
                        "{core}"
                    );
                }
            }
            send(&child, signal);
            let output = finish(child);
            assert_eq!(output.status.code().is_none(), signal == "KILL");
            // The kernel kills one after the other.
            let begin = std::time::Instant::now();
            while !marked(&mark).is_empty() {
                assert!(begin.elapsed() < Duration::from_secs(60), "they survive");
                std::thread::sleep(Duration::from_millis(5));
            }
            all_rebuild(&place);
        }
    }
}
