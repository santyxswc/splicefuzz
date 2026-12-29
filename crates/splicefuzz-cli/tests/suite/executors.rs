/*
 * @file executors.rs
 * @brief Campaigns with each executor: which one runs, and what they have in common.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.4.0
 * @copyright Apache-2.0
 */

//! @brief Campaigns with each executor: which one runs, and what they have in common.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::process::{Child, Output};
use std::thread::sleep;
use std::time::{Duration, Instant};

use serde_json::Value;
use splicefuzz_contract::marked;

use crate::campaign::{Place, all_rebuild, finish, list, on, start};
use crate::support::{complaint, input, parse, splicefuzz, starter, stdout};

/// @brief Seeds that keep the planted programs from ending with a signal.
const SEEDS: [(&str, &[u8]); 2] = [("a", b"key=value"), ("b", b"AAAAAAAA")];

/// @brief How long a test waits for something that should happen soon.
const LONG: Duration = Duration::from_secs(120);

/// @brief The executors that keep the target alive.
const ALIVE: [&str; 2] = ["forkserver", "persistent"];

/// @brief Runs a campaign on a program that reads its standard input.
///
/// @param place The directories.
///
/// @param options The options, separated by spaces.
///
/// @param program The test program and its arguments.
///
/// @return What the program did.
fn run(place: &Place, options: &str, program: &[&str]) -> Output {
    let mut command = place.guided(options);
    command.arg("--").arg(splicefuzz_e2e::program(program[0]));
    command.args(&program[1..]);
    finish(start(&mut command))
}

/// @brief Reads the part of the output directory that repeats, without the lines
/// of the parameters that name the executor.
///
/// @param place The campaign.
///
/// @return The bytes of each file, by its path.
pub fn tree(place: &Place) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut tree = place.tree();
    let parameters = tree
        .get_mut(&PathBuf::from("splicefuzz/parameters"))
        .unwrap();
    let text = String::from_utf8(parameters.clone()).unwrap();
    let common = |line: &&str| !line.starts_with("executor ") && !line.starts_with("iterations ");
    *parameters = text
        .lines()
        .filter(common)
        .collect::<Vec<_>>()
        .join("\n")
        .into_bytes();
    tree
}

/// @brief Finds the event with a name.
///
/// @param place The campaign.
///
/// @param name The name.
///
/// @return The first one.
fn event(place: &Place, name: &str) -> Option<Value> {
    let events = place.events();
    events.into_iter().find(|event| event["event"] == name)
}

#[test]
fn the_target_decides_and_the_choice_is_told_everywhere() {
    for (program, given, chosen) in [
        ("planted-harness", "", "persistent"),
        ("magic-bytes", "", "forkserver"),
        ("magic-bytes", "--blind", "forkexec"),
        ("planted-harness", "--executor auto", "persistent"),
        ("planted-harness", "--executor forkserver", "forkserver"),
        ("planted-harness", "--executor forkexec", "forkexec"),
        ("planted-harness", "--blind --executor forkexec", "forkexec"),
    ] {
        let place = Place::new("executor-choice", &SEEDS);
        let options = format!("--seed 3 --budget 2x --deterministic --iterations 70 {given}");
        let output = run(&place, &options, &[program]);
        let text = stdout(&output, 0);
        let errors = String::from_utf8(output.stderr).unwrap();
        let persistent = chosen == "persistent";

        let line = errors.lines().nth(1).unwrap();
        assert!(line.ends_with(&format!(", {chosen} executor")), "{line}");
        assert!(text.contains(&format!("\nexecutor   {chosen}, ")), "{text}");
        let more = if persistent { " --iterations 70" } else { "" };
        let schedule = if given.contains("--blind") {
            ""
        } else {
            " --schedule explore"
        };
        let line = format!(
            "\nrepeat     --seed 3 --budget 2x --deterministic{schedule} --executor {chosen}{more}\n"
        );
        assert!(text.contains(&line), "{text}");
        let logged = event(&place, "executor_chosen").unwrap();
        assert_eq!(logged["executor"], chosen);
        assert_eq!(logged["iterations"].as_u64(), persistent.then_some(70));
        let parameters = fs::read_to_string(place.out.join("splicefuzz/parameters")).unwrap();
        let iterations = if persistent { "70" } else { "none" };
        let lines = format!("\nexecutor {chosen}\niterations {iterations}\n");
        assert!(parameters.contains(&lines), "{parameters}");
    }
}

#[test]
fn what_an_executor_cannot_do_is_refused_with_a_way_out() {
    let place = Place::new("executor-refused", &SEEDS);
    for (program, options, code, reason, way) in [
        (
            &["magic-bytes"][..],
            "--executor persistent",
            3,
            "has no driver",
            "--executor forkserver",
        ),
        // It has coverage, and a main that knows nothing of the pipes, as what an
        // older version built.
        (
            &["hostile-map", "resize"],
            "--env GUARDS=7",
            3,
            "ended by itself",
            "--executor forkexec",
        ),
        (
            &["hostile-map", "resize"],
            "--env GUARDS=7 --executor forkserver",
            3,
            "as a forkserver",
            "--executor forkexec",
        ),
        (
            &["magic-bytes"],
            "--blind --executor forkserver",
            2,
            "a blind campaign",
            "cannot use forkserver",
        ),
        (
            &["planted-harness"],
            "--blind --executor persistent",
            2,
            "a blind campaign",
            "cannot use persistent",
        ),
        (
            &["magic-bytes"],
            "--timeout 2s --hang-timeout 1999ms",
            2,
            "cannot be shorter",
            "which is 2000 ms",
        ),
    ] {
        let options = format!("--budget 5x {options}");
        let line = complaint(&run(&place, &options, program), code);
        assert!(line.contains(reason) && line.ends_with(way), "{line}");
        assert!(!place.out.exists());
    }
    // The same target works with a process for each input.
    let options = "--budget 5x --env GUARDS=7 --executor forkexec";
    stdout(&run(&place, options, &["hostile-map", "resize"]), 0);
}

#[test]
fn every_executor_gives_the_same_campaign() {
    for (program, options, code, executors) in [
        ("magic-bytes", "--budget 1500x --max-len 48", 0, &ALIVE[..1]),
        ("planted-coverage", "--budget 600x", 1, &ALIVE[..1]),
        ("planted-harness", "--budget 1500x --max-len 48", 1, &ALIVE),
        // The schedules and the trimming ask no clock and no process either.
        (
            "planted-harness",
            "--budget 1500x --max-len 48 --schedule fast --no-favored",
            1,
            &ALIVE,
        ),
        (
            "planted-harness",
            "--budget 1500x --max-len 48 --schedule uniform --no-trim",
            1,
            &ALIVE,
        ),
        // Nor do the stages.
        (
            "planted-harness",
            "--budget 1500x --max-len 48 --walk --no-splice --block-sizes even",
            1,
            &ALIVE,
        ),
    ] {
        let campaign = |executor: &str, round: u32| {
            let place = Place::new(&format!("same-{program}-{executor}-{round}"), &SEEDS);
            // Each start in a sandbox takes longer, and these are thousands. What one
            // changes is in `namespaces.rs` and `landlock.rs`.
            let mut command = place.guided(&format!(
                "--deterministic --quiet --seed 9 --executor {executor} --format json {options} \
                 --sandbox off"
            ));
            if program == "planted-coverage" {
                on(&mut command, program);
            } else {
                command.arg("--").arg(splicefuzz_e2e::program(program));
            }
            let summary = parse(&stdout(&finish(start(&mut command)), code));
            assert_eq!(summary["suspicious"], 0, "{summary}");
            assert_eq!(summary["executor"], executor);
            let found = (summary["findings"].clone(), summary["coverage"].clone());
            (tree(&place), found, place.tree())
        };
        let (expected, found, _) = campaign("forkexec", 0);
        for executor in executors {
            let (tree, same, whole) = campaign(executor, 0);
            assert_eq!(tree, expected, "{program} {executor}");
            assert_eq!(same, found, "{program} {executor}");
            // And it repeats, with every byte of the parameters.
            assert_eq!(campaign(executor, 1).2, whole, "{program} {executor}");
        }
    }
}

#[test]
fn a_crash_that_a_new_process_does_not_have_is_kept_apart_with_what_came_before() {
    let campaign = |name: &str, options: &str, code: i32| {
        let place = Place::new(&format!("state-{name}"), &SEEDS);
        let options = format!(
            "--deterministic --quiet --seed 4 --max-len 16 --format json --env STATE=count {options}"
        );
        let output = run(&place, &options, &["planted-harness"]);
        (parse(&stdout(&output, code)), place)
    };
    let (summary, place) = campaign("first", "--budget 300x --max-findings 3", 1);
    let doubtful = summary["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|finding| finding["kind"] == "not_reproduced")
        .unwrap();
    assert_eq!(doubtful["signal"], 6);
    assert_eq!(doubtful["saved"], 3, "{summary}");
    let folder = list(&place.out.join("not-reproduced"));
    // Each one with the last eight inputs of its process.
    assert_eq!(folder.len(), 3 * 9);
    let name = folder[0].file_name().unwrap();
    assert_eq!(name, "id:000000,sig:06");
    all_rebuild(&place);
    let saved = event(&place, "finding_saved").unwrap();
    assert!(saved["verdict"]["kind"].is_string());

    // What is in the directory of the crashes always repeats.
    for crash in list(&place.out.join("crashes")) {
        let mut command = splicefuzz();
        command.args(["repro", "--no-core", "--timeout", "120s"]);
        command.arg(crash).arg("--");
        command.arg(splicefuzz_e2e::program("planted-harness"));
        assert_eq!(finish(start(&mut command)).status.code(), Some(1));
    }

    // The state is part of what repeats.
    let (_, again) = campaign("second", "--budget 300x --max-findings 3", 1);
    assert_eq!(place.tree(), again.tree());

    // Without state there is nothing to doubt.
    let place = campaign("alone", "--budget 300x --iterations 1", 1).1;
    assert_eq!(list(&place.out.join("not-reproduced")).len(), 0);
    let forking = campaign("forking", "--budget 300x --executor forkserver", 1).1;
    assert_eq!(tree(&place), tree(&forking));
}

#[test]
fn a_read_past_the_end_of_a_harness_is_found_with_a_sanitizer_and_only_with_it() {
    for (program, code) in [("echo-records-asan", 1), ("echo-records", 0)] {
        let place = Place::new("executor-harness-of-the-readme", &[("a", b"n\x05hello")]);
        let options = "--seed 1 --budget 5000x --deterministic";
        let text = stdout(&run(&place, options, &[program]), code);
        assert!(text.contains("\nexecutor   persistent, "), "{text}");
        assert_eq!(list(&place.out.join("not-reproduced")).len(), 0);
        let crashes = list(&place.out.join("crashes"));
        assert_eq!(crashes.is_empty(), code == 0, "{program}: {text}");
        if let Some(crash) = crashes.first() {
            // The report is the one of the new process that confirmed it.
            let report = place.out.join("splicefuzz/diagnostics/crashes/000000");
            let report = fs::read_to_string(report).unwrap();
            assert!(report.contains("heap-buffer-overflow"), "{report}");
            assert!(crash.to_str().unwrap().ends_with(",sig:06"), "{crash:?}");
        }
    }
}

#[test]
fn what_runs_at_the_exit_is_only_seen_where_an_input_has_a_process() {
    // A persistent child is told to end, and does it at once.
    for (executor, code) in [("forkexec", 1), ("forkserver", 1), ("persistent", 0)] {
        let seeds: [(&str, &[u8]); 2] = [("a", b"g"), ("b", b"a")];
        let place = Place::new(&format!("state-exit-{executor}"), &seeds);
        let options = format!(
            "--quiet --seed 4 --budget 7x --iterations 2 --env STATE=exit --format json \
             --executor {executor}"
        );
        let output = run(&place, &options, &["planted-harness"]);
        let summary = parse(&stdout(&output, code));
        assert_eq!(list(&place.out.join("not-reproduced")).len(), 0);
        assert_eq!(summary["suspicious"], 0, "{summary}");
    }
}

#[test]
fn an_input_that_is_only_slow_is_counted_and_not_saved() {
    for executor in ["forkexec", "forkserver", "persistent"] {
        // The first seed needs half a second, and the other almost nothing.
        let seeds: [(&str, &[u8]); 2] = [("a", b"g"), ("b", b"b")];
        let place = Place::new(&format!("slow-{executor}"), &seeds);
        let options = format!(
            "--seed 2 --budget 7x --timeout 250ms --hang-timeout 120s --env STATE=slow \
             --format json --quiet --executor {executor}"
        );
        let output = run(&place, &options, &["planted-harness"]);
        let summary = parse(&stdout(&output, 0));
        // A busy machine can make the others slow too.
        assert!(summary["slow"].as_u64().unwrap() >= 1, "{summary}");
        assert_eq!(summary["confirmations"], summary["slow"]);
        assert!(summary["first_timeout"].is_u64(), "{summary}");
        assert_eq!(list(&place.out.join("hangs")).len(), 0);
        let events = place.events();
        let slow = events
            .iter()
            .find(|event| event["event"] == "seed_run" && event["entry"] == 0);
        assert_eq!(slow.unwrap()["slow"], true);
    }
}

#[test]
fn without_a_deadline_the_seeds_give_one_and_only_the_log_has_it() {
    let campaign = |name: &str, options: &str| {
        let place = Place::new(name, &SEEDS);
        let mut command = splicefuzz();
        command.arg("fuzz").arg("-i").arg(&place.seeds);
        command.arg("-o").arg(&place.out);
        command.args(["--budget", "30x", "--quiet", "--format", "json"]);
        command.args(options.split_whitespace());
        command
            .arg("--")
            .arg(splicefuzz_e2e::program("magic-bytes"));
        let summary = parse(&stdout(&finish(start(&mut command)), 0));
        let parameters = fs::read_to_string(place.out.join("splicefuzz/parameters")).unwrap();
        let chosen = event(&place, "deadline_chosen");
        (summary["timeout_us"].as_u64().unwrap(), parameters, chosen)
    };
    let (timeout, parameters, chosen) = campaign("deadline-seeds", "");
    let chosen = chosen.unwrap();
    assert_eq!(chosen["timeout_us"], timeout);
    assert!((100_000..=1_000_000).contains(&timeout), "{timeout}");
    assert!(chosen["slowest_us"].as_u64().unwrap() * 10 <= timeout.max(1_000_000));
    assert!(
        parameters.contains("\ntimeout-us calibrated\nhang-timeout-us default\n"),
        "{parameters}"
    );

    // Nothing may depend on the clock, so it is not measured.
    let (timeout, parameters, chosen) = campaign("deadline-deterministic", "--deterministic");
    assert_eq!((timeout, chosen), (1_000_000, None));
    assert!(
        parameters.contains("\ntimeout-us 1000000\n"),
        "{parameters}"
    );
    let options = "--timeout 3s --hang-timeout 4s";
    let (timeout, parameters, chosen) = campaign("deadline-given", options);
    assert_eq!((timeout, chosen), (3_000_000, None));
    assert!(
        parameters.contains("\ntimeout-us 3000000\nhang-timeout-us 4000000\n"),
        "{parameters}"
    );
}

#[test]
fn a_harness_can_be_a_target_of_the_commands_with_one_process() {
    // By its standard input and by a file, which the driver reads by itself.
    let target = splicefuzz_e2e::program("planted-harness");
    let run = |command: &str, bytes: &[u8], argument: Option<&str>| {
        let mut run = splicefuzz();
        run.args([command, "--no-core", "--timeout", "120s"]);
        run.args(["--no-symbolize", "--format", "json"]);
        run.arg(input(&format!("harness-{command}"), bytes));
        run.arg("--").arg(&target).args(argument);
        finish(start(&mut run))
    };
    for argument in [None, Some("@@")] {
        let edges = |bytes| {
            let report = parse(&stdout(&run("showmap", bytes, argument), 0));
            report["positions"].as_array().unwrap().clone()
        };
        let counts = |bytes| -> Vec<u64> {
            let edges = edges(bytes);
            edges.iter().map(|e| e["count"].as_u64().unwrap()).collect()
        };
        // The function that is called for each sign was called three times.
        assert!(counts(b"a===").contains(&3));
        assert!(edges(b"a===").len() > edges(b"aaaa").len());

        let report = parse(&stdout(&run("repro", b"a===", argument), 0));
        assert_eq!(report["finding"], false, "{report}");
        let report = parse(&stdout(&run("repro", b"\xff", argument), 1));
        assert_eq!(report["verdict"]["signal"], 11, "{report}");
        let report = parse(&stdout(&run("showmap", b"\x80", argument), 1));
        assert_eq!(report["verdict"]["signal"], 6, "{report}");
    }
}

/// @brief Gives the parent of a process.
///
/// @param pid The process.
///
/// @return The PID of the parent. `None` if the process has ended.
fn parent(pid: u32) -> Option<u32> {
    let text = fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    let mut lines = text.lines();
    lines
        .find_map(|line| line.strip_prefix("PPid:"))?
        .trim()
        .parse()
        .ok()
}

/// @brief Finds the forkservers of a campaign.
///
/// @param campaign The campaign.
///
/// @param mark The mark in the arguments of its target.
///
/// @return Their PIDs. Each one is a child of the process that starts the targets, or of
/// the two processes of the launcher that are between them in a sandbox.
fn servers(campaign: &Child, mark: &str) -> Vec<u32> {
    let own = starter(campaign.id());
    let is_server = |pid: &u32| {
        // A process that has not executed the target yet has the arguments of the
        // campaign, and is not the target.
        let program = fs::read_link(format!("/proc/{pid}/exe"));
        if program.is_ok_and(|path| path == crate::support::binary()) {
            return false;
        }
        let above = parent(*pid);
        let far = above.and_then(parent).and_then(parent);
        above == Some(own) || (far == Some(own) && !marked(mark).contains(&above.unwrap_or(0)))
    };
    marked(mark).into_iter().filter(is_server).collect()
}

/// @brief Sends a SIGKILL to a process of a target.
///
/// @param pid The process.
fn kill(pid: u32) {
    let status = std::process::Command::new("sh")
        .args(["-c", "kill -s KILL \"$1\" 2>/dev/null", "sh"])
        .arg(pid.to_string())
        .status();
    // It can have ended by itself.
    let _ = status.unwrap();
}

#[test]
fn a_forkserver_that_somebody_kills_changes_nothing() {
    for executor in ALIVE {
        let mark = format!("-killed-{executor}");
        let campaign = |name: &str, kills: usize| {
            let place = Place::new(&format!("killed-{executor}-{name}"), &SEEDS);
            // Every finding of these campaigns starts the target again, twice, and a
            // start in the sandbox costs much more where the launcher counts its
            // coverage. What a sandbox changes in a campaign is in `landlock.rs` and
            // `namespaces.rs`, and a launcher that is killed too.
            let mut command = place.guided(&format!(
                "--deterministic --quiet --seed 2 --budget 20000x --max-len 48 --format json \
                 --executor {executor} --sandbox off"
            ));
            command.arg("--");
            command
                .arg(splicefuzz_e2e::program("planted-harness"))
                .arg(&mark);
            let mut child = start(&mut command);
            let begin = Instant::now();
            let mut killed = Vec::new();
            while killed.len() < kills && child.try_wait().unwrap().is_none() {
                assert!(begin.elapsed() < LONG, "{killed:?}");
                // A process that is there twice is not the one of a confirmation.
                let first = servers(&child, &mark);
                sleep(Duration::from_millis(10));
                let second = servers(&child, &mark);
                if let Some(server) = first.iter().find(|pid| second.contains(pid))
                    && !killed.contains(server)
                {
                    kill(*server);
                    killed.push(*server);
                }
            }
            let summary = parse(&stdout(&finish(child), 1));
            assert_eq!(summary["executions"], 20_000);
            assert_eq!(marked(&mark), [0; 0]);
            (place.tree(), summary, killed.len())
        };
        let (expected, quiet, _) = campaign("quiet", 0);
        assert_eq!(quiet["suspicious"], 0);
        let (tree, summary, killed) = campaign("disturbed", 5);
        assert!(killed >= 1, "it was never seen");
        assert_eq!(tree, expected, "{executor}");
        assert_eq!(summary["findings"], quiet["findings"]);
        println!("{executor}: {killed} kills, {}", summary["suspicious"]);
        let warnings = summary["warnings"].to_string();
        if summary["suspicious"] != 0 {
            assert!(warnings.contains("stopped working"), "{warnings}");
        }
    }
}

#[test]
fn a_target_that_kills_its_forkserver_has_every_input_judged() {
    for executor in ALIVE {
        let campaign = |name: &str, options: &str| {
            let place = Place::new(&format!("suicide-{executor}-{name}"), &SEEDS);
            let options = format!(
                "--deterministic --quiet --seed 2 --budget 60x --max-len 48 --format json {options}"
            );
            let output = run(&place, &options, &["planted-harness"]);
            (parse(&stdout(&output, 1)), place)
        };
        let options = format!("--env STATE=kill --executor {executor}");
        let (summary, place) = campaign("kill", &options);
        assert_eq!(summary["executions"], 60);
        assert_eq!(summary["suspicious"], 60, "{summary}");
        assert_eq!(summary["confirmations"], 60);
        let (clean, reference) = campaign("clean", "--env STATE=none --executor forkexec");
        assert_eq!(summary["findings"], clean["findings"]);
        let inputs = |place: &Place| place.saved().len();
        assert_eq!(inputs(&place), inputs(&reference));
    }
}

#[test]
fn a_target_that_cannot_be_started_again_ends_the_campaign() {
    for executor in ALIVE {
        let place = Place::new(&format!("gone-{executor}"), &SEEDS);
        let mark = format!("-gone-{executor}");
        let flag = place.seeds.with_file_name("flag");
        let options = format!(
            "--quiet --seed 1 --executor {executor} --env FLAG={}",
            flag.display()
        );
        let mut command = place.guided(&options);
        let target = splicefuzz_e2e::program("planted-harness");
        command.arg("--").arg(target).arg(&mark);
        let mut child = start(&mut command);
        place.wait_for("seed_run", &mut child);
        fs::write(&flag, "").unwrap();
        let begin = Instant::now();
        while child.try_wait().unwrap().is_none() {
            assert!(begin.elapsed() < LONG);
            servers(&child, &mark).into_iter().for_each(kill);
            sleep(Duration::from_millis(5));
        }
        let line = complaint(&finish(child), 4);
        assert!(line.contains("after 3 attempts in a row"), "{line}");
        // The last attempt ends because of the flag, or because this test killed
        // it before it saw the flag.
        let ends = ["(exit code 9)", "(signal 9)"].map(|end| format!("ended by itself {end}"));
        assert!(ends.iter().any(|end| line.ends_with(end)), "{line}");
        assert_eq!(marked(&mark), [0; 0]);
        all_rebuild(&place);
    }
}
