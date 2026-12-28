/*
 * @file comparisons.rs
 * @brief What `splicefuzz showmap --cmp` lists, and what `splicefuzz cc --cmp` builds.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.6.0
 * @copyright Apache-2.0
 */

//! @brief What `splicefuzz showmap --cmp` lists, and what `splicefuzz cc --cmp`
//! builds.

use std::path::Path;
use std::process::Output;

use serde_json::{Value, json};

use crate::campaign::{Place, SEEDS, finish, on, start};
use crate::support::{complaint, has_symbolizer, input, parse, splicefuzz, stdout, take_sandbox};

/// @brief Lists what a test program compares.
///
/// @param test Name of the test, for the input.
///
/// @param bytes The input.
///
/// @param options More options, separated by spaces.
///
/// @param program The test program and its arguments.
///
/// @return What `splicefuzz` did.
fn run(test: &str, bytes: &[u8], options: &str, program: &[&str]) -> Output {
    let mut command = splicefuzz();
    command.args(["showmap", "--cmp", "--no-core", "--timeout", "120s"]);
    command.args(options.split_whitespace());
    command.arg(input(test, bytes)).arg("--");
    command.arg(splicefuzz_e2e::program(program[0]));
    command.args(&program[1..]).output().unwrap()
}

#[test]
fn two_runs_list_the_same_comparisons_wherever_the_program_is_loaded() {
    for program in ["compare", "compare-static", "compare-harness"] {
        for format in ["text", "json"] {
            let [first, second] = [(); 2].map(|()| {
                let test = format!("cmp-same-{program}");
                let output = run(&test, b"b", &format!("--format {format}"), &[program]);
                assert_eq!(output.stderr, b"");
                stdout(&output, 0)
            });
            assert_eq!(first, second);
            assert!(first.contains(&format!("/{program}")), "{first}");
        }
    }
}

#[test]
fn a_comparison_has_its_operands_and_its_place() {
    let text = stdout(&run("cmp-text", b"b", "", &["compare"]), 0);
    let path = splicefuzz_e2e::program("compare");
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines[0], "verdict    completed with exit code 0");
    assert!(lines[1].ends_with(" (1 byte)"), "{text}");
    assert_eq!(lines[2], format!("target     {}", path.display()));
    assert!(lines[3].starts_with("sandbox    "), "{text}");
    assert!(lines[4].starts_with("compared   "), "{text}");
    assert_eq!(lines[5], "dropped    0");
    assert_eq!(lines[6], "kind        size  operands, place");
    assert_eq!((lines.len() - 7) % 2, 0, "{text}");
    for (line, at) in [
        (r#"memory         5  "ab\x00cd" "ab\x00cX""#, "bytes"),
        (r#"text           -  "Content-Length" "Host""#, "bytes"),
        (r#"text           8  "Content-" "Content-""#, "bytes"),
        (r#"text-case      7  "Content" "CONTEXT""#, "bytes"),
    ] {
        let index = lines.iter().position(|found| *found == line);
        let place = lines[index.unwrap_or_else(|| panic!("{line}\n{text}")) + 1];
        let words: Vec<&str> = place.split_whitespace().collect();
        assert!(words[0].starts_with(&format!("{}+0x", path.display())));
        if has_symbolizer() {
            assert_eq!(words[1], at, "{text}");
            assert!(words[2].contains("compare.c:"), "{text}");
        }
    }
    // The first byte of the input, and one of the cases.
    assert!(
        lines.contains(&"case           1  constant 0x62 0x62"),
        "{text}"
    );
    let more = format!("\"{}\"..", "x".repeat(32));
    assert!(text.contains(&more), "{text}");
}

#[test]
fn the_json_output_has_the_fields_of_the_document() {
    let options = "--format json --no-symbolize";
    let mut report = parse(&stdout(&run("cmp-json", b"b", options, &["compare"]), 0));
    take_sandbox(&mut report);
    let list = report["comparisons"].take();
    let list = list.as_array().unwrap();
    let find = |kind: &str, second: &str| {
        let mut list = list.iter();
        let same = |line: &&Value| line["kind"] == kind && line["second"]["bytes"] == second;
        list.find(same).unwrap().clone()
    };
    let path = splicefuzz_e2e::program("compare");
    let side = |bytes: &str, number: Value, cut: bool| json!({"bytes": bytes, "number": number, "cut": cut});
    let line = |found: &Value,
                kind: &str,
                size: Value,
                constant: bool,
                ignores_case: bool,
                sides: [Value; 2]| {
        let offset = found["offset"].as_str().unwrap();
        assert!(offset.starts_with("0x"));
        let [first, second] = sides;
        json!({
            "kind": kind,
            "size": size,
            "first_is_constant": constant,
            "ignores_case": ignores_case,
            "first": first,
            "second": second,
            "module": path.to_str().unwrap(),
            "offset": offset,
            "function": null,
            "file": null,
            "line": null,
            "column": null,
        })
    };
    let found = find("text", "content-length");
    let sides = [
        side("Content-Length", Value::Null, false),
        side("content-length", Value::Null, false),
    ];
    assert_eq!(found, line(&found, "text", Value::Null, false, true, sides));
    let long = "x".repeat(32);
    let found = find("memory", &long);
    let sides = [(); 2].map(|()| side(&long, Value::Null, true));
    assert_eq!(
        found,
        line(&found, "memory", json!(63), false, false, sides)
    );
    let found = list
        .iter()
        .find(|line| line["kind"] == "case" && line["first"]["number"] == "0x62");
    let found = found.unwrap();
    let sides = [(); 2].map(|()| side("b", json!("0x62"), false));
    assert_eq!(*found, line(found, "case", json!(1), true, false, sides));

    report["input"]["path"].take();
    let places = report["sites"].take();
    assert!((1..=list.len() as u64).contains(&places.as_u64().unwrap()));
    assert!(report["repeated"].take().is_u64());
    assert_eq!(
        report,
        json!({
            "schema": "splicefuzz.comparisons/1",
            "verdict": {"kind": "completed", "exit_code": 0},
            "finding": false,
            "input": {"path": null, "size": 1},
            "limits": {
                "file_size": 1_073_741_824,
                "memory": {"kind": "address_space", "bytes": 2_147_483_648_u64},
                "oom_is_bug": false,
            },
            "sandbox": null,
            "target": path.to_str().unwrap(),
            "cleanup_complete": true,
            "symbolizer": {"status": "disabled", "path": null},
            "refused": null,
            "sites": null,
            "repeated": null,
            "dropped": {
                "full_site": 0,
                "full_sites": 0,
                "full_log": 0,
                "unplaced": 0,
                "contended": 0,
                "malformed": 0,
            },
            "comparisons": null,
            "warnings": [],
        })
    );
}

#[test]
fn the_exit_code_is_the_one_of_the_edges() {
    let text = stdout(&run("cmp-crash", b"x", "--no-symbolize", &["compare"]), 1);
    assert!(text.starts_with("verdict    crashed with SIGABRT (signal 6)\n"));
    assert!(text.contains("\"before-the-crash\" \"crash\""), "{text}");
    let line = complaint(&run("cmp-without", b"", "", &["coverage"]), 3);
    assert!(
        line.ends_with(
            "was not built with `splicefuzz cc --cmp`, so it does not tell what it compares"
        ),
        "{line}"
    );
    let line = complaint(&run("cmp-plain", b"", "", &["echo-input"]), 3);
    assert!(
        line.contains("it was not built with `splicefuzz cc`"),
        "{line}"
    );
}

#[test]
fn what_a_hostile_target_writes_is_shown_without_its_effects() {
    // `stdout` fails if there is anything that is not printable.
    let filled = run("cmp-filled", b"f", "--no-symbolize", &["hostile-log"]);
    let text = stdout(&filled, 0);
    assert!(text.contains(r#""\x1b[31m" "\x0d\x0a\xff\"""#), "{text}");
    for (letter, warning) in [
        (
            "g",
            "records of the comparison log make no sense, and are left out",
        ),
        (
            "h",
            "the comparison log cannot be used: it does not start as a log does",
        ),
        (
            "z",
            "the comparison log cannot be used: the target wrote none",
        ),
    ] {
        for format in ["text", "json"] {
            let options = format!("--no-symbolize --format {format}");
            let name = format!("cmp-hostile-{letter}");
            let output = run(&name, letter.as_bytes(), &options, &["hostile-log"]);
            let text = stdout(&output, 0);
            assert_eq!(format == "json", text.contains(warning), "{text}");
            let errors = String::from_utf8(output.stderr).unwrap();
            assert_eq!(errors.lines().count(), 1, "{errors}");
            assert!(errors.trim_end().ends_with(warning), "{errors}");
        }
    }
}

#[test]
fn a_library_that_comes_late_is_a_warning() {
    let library = splicefuzz_e2e::program("libcompare-library.so");
    let bytes = format!("d{}", library.display());
    let output = run(
        "cmp-late",
        bytes.as_bytes(),
        "--no-symbolize",
        &["compare-late"],
    );
    assert!(stdout(&output, 0).contains("\ndropped    3\n"));
    let errors = String::from_utf8(output.stderr).unwrap();
    assert!(
        errors.contains("3 comparisons are in libraries that were loaded after the start"),
        "{errors}"
    );
}

#[test]
fn a_name_in_the_debug_information_cannot_control_the_terminal() {
    if !has_symbolizer() {
        return;
    }
    for format in ["text", "json"] {
        let options = format!("--format {format}");
        let output = run("cmp-names", b"", &options, &["hostile-names-cmp", "0"]);
        let text = stdout(&output, 0).replace(r"\\", r"\");
        assert!(
            text.contains(r"/src/\x1b[31m\x0d\xe2\x80\xae/evil.c"),
            "{text}"
        );
    }
}

#[test]
fn a_campaign_that_does_not_use_the_comparisons_is_the_one_of_a_target_without_them() {
    // They call no function that is replaced, so the edges are the same ones.
    for (without, with, executors) in [
        (
            "planted-coverage",
            "planted-cmp",
            &["forkexec", "forkserver"][..],
        ),
        (
            "planted-harness",
            "planted-harness-cmp",
            &["forkexec", "forkserver", "persistent"],
        ),
    ] {
        for executor in executors {
            let campaign = |program: &str| {
                let place = Place::new(&format!("cmp-campaign-{program}-{executor}"), &SEEDS);
                let mut command = place.guided(&format!(
                    "--deterministic --quiet --seed 9 --budget 600x --max-findings 20 \
                     --max-len 48 --trim --format json --executor {executor}"
                ));
                if without == "planted-coverage" {
                    on(&mut command, program);
                } else {
                    command.arg("--").arg(splicefuzz_e2e::program(program));
                }
                let summary = parse(&stdout(&finish(start(&mut command)), 1));
                let said = ["findings", "coverage", "executions"].map(|name| summary[name].clone());
                assert!(said.iter().all(|value| !value.is_null()), "{summary}");
                // The name of the target is in the parameters, and may differ.
                let name = splicefuzz_e2e::program(program);
                let mut tree = place.tree();
                let parameters = tree.get_mut(Path::new("splicefuzz/parameters")).unwrap();
                let text = String::from_utf8(std::mem::take(parameters)).unwrap();
                assert!(text.contains(name.to_str().unwrap()), "{text}");
                *parameters = text.replace(name.to_str().unwrap(), "TARGET").into();
                (said, tree)
            };
            assert_eq!(campaign(without), campaign(with), "{with} {executor}");
        }
    }
}
