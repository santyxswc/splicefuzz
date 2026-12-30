/*
 * @file engine.rs
 * @brief The fuzzer that confines itself, and the process that starts its targets.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.8.0
 * @copyright Apache-2.0
 */

//! @brief The fuzzer that confines itself, and the process that starts its targets.
//!
//! What a confined engine is denied is tested in `testing/e2e/tests/engine`, with a
//! program that attacks from inside a campaign. This is about the real command: that every
//! process ends, that the results are the same, and what is said.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

use serde_json::json;
use splicefuzz_contract::marked;
use splicefuzz_e2e::{landlock, namespaces_are_promised as promised, program};

use crate::campaign::{Place, SEEDS, all_rebuild, finish, list, start};
use crate::namespaces::{LONG, SECRET, wait_until};
use crate::support::{
    binary, children, complaint, input, parse, splicefuzz, starter, stdout, vacant,
};

/// @brief The three executors.
const EXECUTORS: [&str; 3] = ["forkexec", "forkserver", "persistent"];

/// @brief Kills a process that is not a child of the test.
///
/// @param pid The process.
fn kill(pid: u32) {
    let status = Command::new("sh")
        .args(["-c", "kill -s KILL \"$1\"", "sh", &pid.to_string()])
        .status();
    assert!(status.unwrap().success());
}

/// @brief Tells whether a process is alive. One that nobody has reaped is not.
///
/// @param pid The process.
///
/// @return Whether it is.
fn is_alive(pid: u32) -> bool {
    let status = fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default();
    let state = status.lines().find(|line| line.starts_with("State:"));
    state.is_some_and(|state| !state.contains('Z') && !state.contains('X'))
}

/// @brief Lists the processes below another one.
///
/// @param top The process.
///
/// @return Their PIDs, and its own.
fn family(top: u32) -> Vec<u32> {
    let below = children(top).into_iter().flat_map(family);
    std::iter::once(top).chain(below).collect()
}

/// @brief Starts a campaign whose second seed hangs, and waits until it does.
///
/// @param name A name that is unique among the tests.
///
/// @param executor The executor.
///
/// @return The campaign, the fuzzer, its auxiliary process and every process below it.
fn hanging(name: &str, executor: &str) -> (Place, Child, u32, Vec<u32>) {
    let seeds: [(&str, &[u8]); 2] = [("a", b"x"), ("b", b"h")];
    let place = Place::new(name, &seeds);
    let options = format!("--quiet --budget 100x --timeout 110s --executor {executor}");
    let mut command = place.guided(&options);
    command.arg("--").arg(program("harness"));
    let mut child = start(command.arg(format!("-mark-{name}")));
    place.wait_for("seed_run", &mut child);
    let auxiliary = starter(child.id());
    assert_ne!(auxiliary, child.id(), "there is no auxiliary process");
    // The fuzzer itself starts nothing else.
    assert_eq!(children(child.id()), [auxiliary]);
    wait_until(LONG, || family(auxiliary).len() > 1);
    let all = family(auxiliary);
    (place, child, auxiliary, all)
}

/// @brief Tells whether a process has a mark, besides the fuzzer.
///
/// @param mark The mark.
///
/// @param fuzzer The fuzzer.
///
/// @return Whether one has.
fn is_left(mark: &str, fuzzer: u32) -> bool {
    marked(mark).iter().any(|pid| *pid != fuzzer)
}

/// @brief Kills one side, and checks that the other one ends with everything.
///
/// @param name A name that is unique among the tests.
fn deaths(name: &str) {
    for executor in EXECUTORS {
        let test = format!("{name}-fuzzer-{executor}");
        let (place, mut child, _, all) = hanging(&test, executor);
        child.kill().unwrap();
        child.wait().unwrap();
        wait_until(LONG, || !all.iter().any(|pid| is_alive(*pid)));
        wait_until(LONG, || !is_left(&format!("-mark-{test}"), 0));
        all_rebuild(&place);

        let test = format!("{name}-auxiliary-{executor}");
        let (place, child, auxiliary, all) = hanging(&test, executor);
        let fuzzer = child.id();
        kill(auxiliary);
        // An error, and no verdict about the input that was running.
        let line = complaint(&finish(child), 4);
        let reason = "the auxiliary process ended before the fuzzer did";
        assert!(line.contains(reason), "{line}");
        wait_until(LONG, || !all.iter().any(|pid| is_alive(*pid)));
        assert!(!is_left(&format!("-mark-{test}"), fuzzer));
        for folder in ["crashes", "hangs", "not-reproduced"] {
            assert!(list(&place.out.join(folder)).is_empty(), "{folder}");
        }
        // What it wrote can be read. The first seed was complete.
        assert!(all_rebuild(&place) > 0);
        assert!(
            place
                .events()
                .iter()
                .any(|event| event["event"] == "seed_run")
        );
    }
}

#[test]
fn nothing_is_left_if_the_engine_or_its_auxiliary_process_is_killed() {
    if landlock().is_some() {
        deaths("engine-deaths");
    }
}

#[test]
fn nothing_is_left_if_the_engine_or_its_auxiliary_process_is_killed_in_namespaces() {
    if promised() {
        deaths("engine-deaths-namespaces");
    }
}

/// @brief Checks that a campaign finds the same with and without the auxiliary process,
/// and that a target that hangs is ended in both.
///
/// @param name A name that is unique among the tests.
fn same_campaigns(name: &str) {
    for executor in EXECUTORS {
        let run = |mode: &str| {
            let place = Place::new(&format!("{name}-{executor}-{mode}"), &SEEDS);
            let options = format!(
                "--executor {executor} --seed 7 --budget 2000x --deterministic --sandbox {mode} \
                 --format json"
            );
            let mut command = place.guided(&options);
            command.arg("--").arg(program("planted-harness"));
            let output = finish(start(&mut command));
            let mut report = parse(&stdout(&output, 1));
            let engine = report["sandbox"]["engine"]["state"].take();
            let mut tree = place.tree();
            // It holds the options and the paths.
            tree.remove(Path::new("splicefuzz/parameters")).unwrap();
            let numbers = ["executions", "crashes", "hangs", "queue"];
            let numbers = numbers.map(|name| report[name].take());
            (engine, tree, numbers)
        };
        let (engine, confined, numbers) = run("auto");
        assert_eq!(engine, "in_place");
        let (engine, free, others) = run("off");
        assert_eq!(engine, "off");
        assert_eq!(numbers, others, "{executor}");
        assert!(confined.len() > 10);
        assert_eq!(confined, free, "{executor}");

        let place = Place::new(
            &format!("{name}-{executor}-hang"),
            &[("a", b"x"), ("b", b"h")],
        );
        let mut command = place.guided(&format!(
            "--executor {executor} --seed 7 --budget 9x --timeout 300ms --hang-timeout 300ms"
        ));
        command.arg("--").arg(program("harness"));
        // `finish` has a deadline of its own, and without the end of the target there is
        // no end of the campaign. How long all of it takes depends on the machine.
        stdout(&finish(start(&mut command)), 1);
        assert_eq!(list(&place.out.join("hangs")).len(), 1, "{executor}");
    }
}

#[test]
fn a_campaign_is_the_same_with_a_confined_engine() {
    if landlock().is_some() {
        same_campaigns("engine-same");
    }
}

#[test]
fn a_campaign_is_the_same_with_a_confined_engine_in_namespaces() {
    if promised() {
        same_campaigns("engine-same-namespaces");
    }
}

#[test]
fn a_confined_engine_gets_a_thousand_new_targets() {
    if landlock().is_none() {
        return;
    }
    // One descriptor that somebody keeps for each start would be over the limit.
    let place = Place::new("engine-restarts", &[("a", b"x")]);
    let mut command = place
        .guided("--executor forkserver --sandbox-restart 2 --seed 7 --budget 2400x --format json");
    command.arg("--").arg(program("harness-nothing"));
    let report = parse(&stdout(&finish(start(&mut command)), 0));
    assert_eq!(report["executions"], 2400);
    assert_eq!(report["sandbox"]["engine"]["state"], "in_place");
}

/// @brief Checks that a target has the descriptors that it has without all this.
///
/// @param name A name that is unique among the tests.
fn same_descriptors(name: &str) {
    let run = |mode: &str| {
        let script = "for one in /proc/$$/fd/*; do echo \"${one##*/}\" >&2; done";
        let mut command = splicefuzz();
        command.args(["repro", "--format", "json", "--sandbox", mode]);
        command
            .arg(input(name, b""))
            .args(["--", "sh", "-c", script]);
        let report = parse(&stdout(&command.output().unwrap(), 0));
        report["diagnostics"]["text"].clone()
    };
    // The last one is the directory that the shell is reading.
    let expected = r"0\x0a1\x0a2\x0a3\x0a";
    assert_eq!(run("off"), expected);
    assert_eq!(run("auto"), expected);
}

#[test]
fn a_target_of_a_confined_engine_has_only_its_own_descriptors() {
    same_descriptors("engine-descriptors");
}

#[test]
fn a_target_of_a_confined_engine_has_only_its_own_descriptors_in_namespaces() {
    if promised() {
        same_descriptors("engine-descriptors-namespaces");
    }
}

/// @brief Runs each command, and reads what it says about its engine.
///
/// @param place Where they work.
///
/// @param mode The mode of the sandbox.
///
/// @param format The format.
///
/// @return The name of each command and its standard output.
fn outputs(place: &Place, mode: &str, format: &str) -> Vec<(&'static str, String)> {
    let root = place.out.parent().unwrap();
    let bytes = input("engine-lists-input", b"b");
    let text = |words: &[&str]| words.iter().map(PathBuf::from).collect::<Vec<_>>();
    let new = |name: &str| root.join(format!("{name}-{mode}-{format}"));
    let commands: [(&str, Vec<PathBuf>); 6] = [
        ("repro", vec![bytes.clone()]),
        ("showmap", vec![bytes.clone()]),
        (
            "fuzz",
            [
                text(&["--budget=20x", "--seed=1", "-i"]),
                vec![place.seeds.clone(), "-o".into(), new("fuzz")],
            ]
            .concat(),
        ),
        (
            "cmin",
            vec!["-i".into(), place.seeds.clone(), "-o".into(), new("cmin")],
        ),
        (
            "tmin",
            [
                text(&["--keep=edges"]),
                vec![bytes, "-o".into(), new("tmin")],
            ]
            .concat(),
        ),
        (
            "triage",
            vec![new("fuzz"), "--report".into(), new("triage")],
        ),
    ];
    let run = |(name, arguments): (&'static str, Vec<PathBuf>)| {
        let mut command = splicefuzz();
        command.arg(name).args(arguments);
        command.args(["--sandbox", mode, "--format", format]);
        command.arg("--").arg(program("coverage"));
        (name, stdout(&command.output().unwrap(), 0))
    };
    commands.into_iter().map(run).collect()
}

#[test]
fn every_command_says_what_its_engine_can_read_and_write() {
    let place = Place::new("engine-lists", &SEEDS);
    let root = place.out.parent().unwrap().canonicalize().unwrap();
    let path = |name: &str, format: &str| {
        let path = root.join(format!("{name}-auto-{format}"));
        path.to_str().unwrap().to_owned()
    };
    let there = landlock().is_some();
    let expected = |name: &str, format: &str| -> (Vec<String>, Vec<String>) {
        let own = path(name, format);
        match name {
            "fuzz" | "cmin" => (vec![own.clone()], vec![own]),
            "tmin" => (vec![], vec![own]),
            "triage" => (vec![path("fuzz", format), own.clone()], vec![own]),
            _ => (vec![], vec![]),
        }
    };
    for (name, text) in outputs(&place, "auto", "text") {
        let only = |paths: Vec<String>| match paths.as_slice() {
            [] => "nothing".to_owned(),
            paths => format!("only {}", paths.join(", ")),
        };
        let (read, written) = expected(name, "text");
        let line = match name {
            "showmap" if there => {
                "the engine is not confined: this command starts a symbolizer".to_owned()
            }
            _ if there => format!(
                "the engine writes {}, reads {}, executes nothing, and is denied by Landlock",
                only(written),
                only(read)
            ),
            _ => "the engine is not confined: cannot find Landlock".to_owned(),
        };
        assert_eq!(text.matches(&line).count(), 1, "{name}: {line}\n{text}");
    }
    for (name, text) in outputs(&place, "auto", "json") {
        // The one of `triage` is a report for other programs, and has no such object.
        if name == "triage" {
            continue;
        }
        let engine = parse(&text)["sandbox"]["engine"].take();
        let (read, written) = expected(name, "json");
        let is_confined = there && name != "showmap";
        let state = if is_confined { "in_place" } else { "missing" };
        assert_eq!(engine["state"], state, "{name}");
        assert_eq!(engine["reason"].is_null(), is_confined);
        let lists = if is_confined {
            (json!(read), json!(written))
        } else {
            (json!([]), json!([]))
        };
        let found = (engine["readable"].clone(), engine["writable"].clone());
        assert_eq!(found, lists, "{name}");
    }
    for (name, text) in outputs(&place, "off", "text") {
        assert!(!text.contains("the engine"), "{name}: {text}");
    }
    for (name, text) in outputs(&place, "off", "json") {
        if name == "triage" {
            continue;
        }
        let expected = json!({
            "state": "off", "reason": null, "landlock": null, "readable": [], "writable": [],
        });
        assert_eq!(parse(&text)["sandbox"]["engine"], expected, "{name}");
    }
}

#[test]
fn an_engine_that_cannot_be_confined_is_refused_if_everything_is_required() {
    // This process has as many layers of Landlock as there can be, so the trial of the
    // sandbox fails, and with it the engine.
    if landlock().is_none() {
        return;
    }
    let run = |mode: &str| {
        let mut command = Command::new(program("landlocked"));
        command.arg("16").arg(binary());
        command.args(["repro", "--no-core", "--format", "json", "--sandbox", mode]);
        command.arg(input("engine-layers", b""));
        command.arg("--").arg(program("exit-code")).arg("7");
        command.output().unwrap()
    };
    let report = parse(&stdout(&run("auto"), 0));
    assert_eq!(report["verdict"]["exit_code"], 7);
    let engine = &report["sandbox"]["engine"];
    assert_eq!(engine["state"], "missing");
    let reason = engine["reason"].as_str().unwrap();
    assert!(reason.contains("Argument list too long"), "{reason}");
    let line = complaint(&run("require"), 3);
    assert!(line.contains("Argument list too long"), "{line}");
}

#[test]
fn a_result_of_a_confined_engine_appears_only_if_there_is_one() {
    let root = vacant("engine-results");
    fs::create_dir_all(root.join("seeds")).unwrap();
    fs::write(root.join("seeds/a"), "x").unwrap();
    let left = || {
        let mut names: Vec<PathBuf> = fs::read_dir(&root)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into())
            .collect();
        names.sort();
        names
    };
    let missing = program("missing");
    for (name, option) in [("fuzz", "--budget=9x"), ("cmin", "--timeout=9s")] {
        let mut command = splicefuzz();
        command.args([name, option, "-i"]).arg(root.join("seeds"));
        command.arg("-o").arg(root.join("new"));
        complaint(&command.arg("--").arg(&missing).output().unwrap(), 3);
        // Its auxiliary process removes it, and may need a moment.
        wait_until(LONG, || left() == [Path::new("seeds")]);
    }
    let mut command = splicefuzz();
    command.arg("tmin").arg(input("engine-results-input", b"x"));
    command.arg("-o").arg(root.join("new"));
    complaint(&command.arg("--").arg(&missing).output().unwrap(), 3);
    wait_until(LONG, || left() == [Path::new("seeds")]);

    let mut command = splicefuzz();
    command
        .args(["tmin", "--keep=edges"])
        .arg(input("engine-results-2", b"x"));
    command.arg("-o").arg(root.join("new"));
    stdout(
        &command.arg("--").arg(program("coverage")).output().unwrap(),
        0,
    );
    assert_eq!(fs::read(root.join("new")).unwrap(), b"");
    // What the user writes in the end can be read by the user.
    assert!(
        !fs::metadata(root.join("new"))
            .unwrap()
            .permissions()
            .readonly()
    );
}

#[test]
fn the_entry_of_the_auxiliary_process_does_nothing_for_anybody_else() {
    let root = vacant("engine-entry");
    fs::create_dir(&root).unwrap();
    let kept = root.join("kept");
    fs::write(&kept, SECRET).unwrap();
    let kept = kept.to_str().unwrap();
    let cases: [&[&str]; 7] = [
        &[],
        &["0"],
        &["0", "0", "/tmp", kept, "4"],
        &["0", "1", "/tmp", kept, "4", "0", "0"],
        &["3", "4", "/tmp", kept, "4"],
        &["3", "4", "/tmp", kept, "4294967296", "5", "0"],
        &["-1", "", "/tmp", kept, "x"],
    ];
    for arguments in cases {
        let output = splicefuzz()
            .arg("__splicefuzz-auxiliary")
            .args(arguments)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        let code = output.status.code();
        assert!(matches!(code, Some(2 | 125)), "{arguments:?}: {output:?}");
        assert_eq!(output.stdout, b"", "{arguments:?}");
        assert_eq!(fs::read_to_string(kept).unwrap(), SECRET);
    }
}

#[test]
fn nothing_of_a_target_outlives_an_engine_that_is_killed() {
    if landlock().is_none() {
        return;
    }
    let temporary = vacant("engine-temporary");
    fs::create_dir(&temporary).unwrap();
    let mark = "-engine-temporary";
    let mut command = splicefuzz();
    command.args(["repro", "--no-core", "--timeout", "110s"]);
    command.arg(input("engine-temporary-input", b"h"));
    command
        .arg("--")
        .arg(program("escape"))
        .args(["hang", mark]);
    let mut child = start(command.env("TMPDIR", &temporary));
    let fuzzer = child.id();
    wait_until(LONG, || is_left(mark, fuzzer));
    child.kill().unwrap();
    child.wait().unwrap();
    wait_until(LONG, || !is_left(mark, fuzzer));
    wait_until(LONG, || fs::read_dir(&temporary).unwrap().count() == 0);
}
