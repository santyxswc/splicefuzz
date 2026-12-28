/*
 * @file showmap.rs
 * @brief What `splicefuzz showmap` lists, and how it ends.
 * @author Santiago Caicedo
 * @date 2026-12-26
 * @since 0.3.0
 * @copyright Apache-2.0
 */

//! @brief What `splicefuzz showmap` lists, and how it ends.

use std::process::{Command, Output};

use serde_json::{Value, json};

use crate::support::{complaint, has_symbolizer, input, parse, splicefuzz, stdout, take_sandbox};

/// @brief The start of `splicefuzz showmap`, with a long deadline and no core
/// dump.
///
/// @return The command, without input and target.
fn showmap() -> Command {
    let mut command = splicefuzz();
    command.args(["showmap", "--no-core", "--timeout", "120s"]);
    command
}

/// @brief Runs a test program on an input.
///
/// @param test Name of the test, for the input.
///
/// @param bytes The input.
///
/// @param options More options.
///
/// @param program The test program.
///
/// @return What `splicefuzz` did.
fn run(test: &str, bytes: &[u8], options: &[&str], program: &str) -> Output {
    let mut command = showmap();
    command.args(options).arg(input(test, bytes)).arg("--");
    command.arg(splicefuzz_e2e::program(program));
    command.output().unwrap()
}

/// @brief Takes the functions out of a JSON output.
///
/// @param report The object.
///
/// @return The name of each position, in order. One without a name is empty.
fn functions(report: &Value) -> Vec<&str> {
    let positions = report["positions"].as_array().unwrap();
    let name = |position: &'_ Value| position["function"].as_str().map(str::len);
    assert!(positions.iter().all(|position| name(position) != Some(0)));
    positions
        .iter()
        .map(|position| position["function"].as_str().unwrap_or_default())
        .collect()
}

#[test]
fn two_runs_list_the_same_edges_wherever_the_program_is_loaded() {
    // A program and a library, which are loaded at other addresses each time.
    for format in ["text", "json"] {
        let [first, second] = ["first", "second"].map(|_| {
            let options = ["--format", format];
            let output = run("showmap-same", b"9", &options, "coverage-split");
            assert_eq!(output.stderr, b"");
            stdout(&output, 0)
        });
        assert_eq!(first, second);
        assert!(first.contains("/libcoverage-library.so"), "{first}");
        assert!(first.contains("/coverage-split"), "{first}");
        if has_symbolizer() {
            assert!(first.contains("library_branch"), "{first}");
            assert!(first.contains("coverage-library.c"), "{first}");
        }
    }
}

#[test]
fn an_edge_has_its_count_its_place_and_its_line() {
    let output = run("showmap-text", b"l\x07", &[], "coverage");
    let text = stdout(&output, 0);
    let path = splicefuzz_e2e::program("coverage");
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines[0], "verdict    completed with exit code 0");
    assert!(lines[1].ends_with(" (2 bytes)"), "{text}");
    assert_eq!(lines[2], format!("target     {}", path.display()));
    let reached = lines.len() - 6;
    assert!(lines[3].starts_with("sandbox    "), "{text}");
    assert!(
        lines[4].starts_with(&format!("reached    {reached} of ")),
        "{text}"
    );
    assert_eq!(lines[5], "position  count  place");
    let visit = lines[6..]
        .iter()
        .find(|line| line.split_whitespace().nth(1) == Some("7") && line.contains(" visit "));
    if has_symbolizer() {
        let words: Vec<&str> = visit.unwrap().split_whitespace().collect();
        assert!(
            words[2].starts_with(&format!("{}+0x", path.display())),
            "{text}"
        );
        assert!(words[4].contains("coverage.c:"), "{text}");
    }
    let positions: Vec<usize> = lines[6..]
        .iter()
        .map(|line| line.split_whitespace().next().unwrap().parse().unwrap())
        .collect();
    assert!(positions.is_sorted(), "{positions:?}");
}

#[test]
fn the_json_output_has_the_fields_of_the_document() {
    let output = run(
        "showmap-json",
        b"a",
        &["--format", "json", "--no-symbolize"],
        "coverage",
    );
    let mut report = parse(&stdout(&output, 0));
    take_sandbox(&mut report);
    let positions = report["positions"].take();
    let first = &positions[0];
    let path = splicefuzz_e2e::program("coverage");
    assert_eq!(first["module"], path.to_str().unwrap());
    assert!(first["offset"].as_str().unwrap().starts_with("0x"));
    assert_eq!(
        *first,
        json!({
            "position": first["position"],
            "count": 1,
            "module": first["module"],
            "offset": first["offset"],
            "function_start": first["function_start"],
            "function": null,
            "file": null,
            "line": null,
            "column": null,
        })
    );
    let input = report["input"]["path"].take();
    assert!(input.as_str().unwrap().ends_with("/showmap-json"));
    let guards = report["guards"]["announced"].take();
    assert!(guards.as_u64().unwrap() > 2);
    assert_eq!(
        report,
        json!({
            "schema": "splicefuzz.showmap/1",
            "verdict": {"kind": "completed", "exit_code": 1},
            "finding": false,
            "input": {"path": null, "size": 1},
            "limits": {
                "file_size": 1_073_741_824,
                "memory": {"kind": "address_space", "bytes": 2_147_483_648_u64},
                "oom_is_bug": false,
            },
            "sandbox": null,
            "target": path.to_str().unwrap(),
            "guards": {"announced": null, "late": 0, "all_placed": true},
            "cleanup_complete": true,
            "symbolizer": {"status": "disabled", "path": null},
            "positions": null,
            "warnings": [],
        })
    );
}

#[test]
fn the_exit_code_says_how_the_target_ended() {
    let crash = run("showmap-crash", b"c", &["--no-symbolize"], "coverage");
    let text = stdout(&crash, 1);
    assert!(
        text.starts_with("verdict    crashed with SIGSEGV (signal 11)\n"),
        "{text}"
    );
    assert!(text.lines().count() > 5, "the edges are there too: {text}");
    let mut hang = splicefuzz();
    hang.args(["showmap", "--no-core", "--timeout", "1s"]);
    hang.arg(input("showmap-hang", b"h")).arg("--");
    hang.arg(splicefuzz_e2e::program("coverage"));
    let hang = hang.output().unwrap();
    assert!(stdout(&hang, 1).starts_with("verdict    timed out"));
    // Any code of the target is one of a target that ended.
    let output = run("showmap-code", b"b", &["--no-symbolize"], "coverage");
    assert!(stdout(&output, 0).starts_with("verdict    completed with exit code 2\n"));

    let line = complaint(&run("showmap-plain", b"", &[], "echo-input"), 3);
    assert!(
        line.contains("it was not built with `splicefuzz cc`"),
        "{line}"
    );
    assert!(!line.contains("--blind"), "{line}");
    let line = complaint(
        &run("showmap-edges", b"", &["--max-edges", "2"], "coverage"),
        3,
    );
    assert!(line.ends_with("and the maximum is 2"), "{line}");
    let line = complaint(
        &run("showmap-long", b"123", &["--max-len", "2"], "coverage"),
        2,
    );
    assert!(line.contains("cannot use the input"), "{line}");
}

#[test]
fn guards_without_a_position_are_one_line_and_a_warning() {
    let library = splicefuzz_e2e::program("libcoverage-library.so");
    let mut command = showmap();
    command.arg(input("showmap-late", b"")).arg("--");
    command
        .arg(splicefuzz_e2e::program("coverage-late"))
        .arg(library);
    let output = command.output().unwrap();
    let text = stdout(&output, 0);
    assert!(
        text.contains("\n       0     21  guards without a position\n"),
        "{text}"
    );
    let errors = String::from_utf8(output.stderr).unwrap();
    assert!(
        errors.starts_with("splicefuzz: warning: the target loaded"),
        "{errors}"
    );
    assert_eq!(errors.lines().count(), 1, "{errors}");
}

#[test]
fn without_a_symbolizer_it_says_so_once_and_lists_the_offsets() {
    let output = showmap()
        .env("SPLICEFUZZ_SYMBOLIZER", "/no/such/symbolizer")
        .arg(input("showmap-no-symbolizer", b"a"))
        .arg("--")
        .arg(splicefuzz_e2e::program("coverage"))
        .output()
        .unwrap();
    let text = stdout(&output, 0);
    assert!(
        text.contains("/coverage+0x") && !text.contains("coverage.c"),
        "{text}"
    );
    let errors = String::from_utf8(output.stderr).unwrap();
    assert_eq!(errors.lines().count(), 1, "{errors}");
    assert!(errors.contains("no symbolizer was found"), "{errors}");

    let output = run("showmap-disabled", b"a", &["--no-symbolize"], "coverage");
    assert_eq!(
        stdout(&output, 0).lines().skip(5).collect::<Vec<_>>(),
        text.lines().skip(5).collect::<Vec<_>>()
    );
    assert_eq!(output.stderr, b"");
}

#[test]
fn a_symbolizer_that_fails_leaves_the_offsets_and_a_warning() {
    let output = showmap()
        .env(
            "SPLICEFUZZ_SYMBOLIZER",
            splicefuzz_e2e::program("symbolizer-fails"),
        )
        .arg(input("showmap-fails", b"9"))
        .arg("--")
        .arg(splicefuzz_e2e::program("coverage-split"))
        .output()
        .unwrap();
    assert!(stdout(&output, 0).contains("/coverage-split+0x"));
    // One for the program and one for its library.
    let errors = String::from_utf8(output.stderr).unwrap();
    assert_eq!(errors.lines().count(), 2, "{errors}");
    assert!(
        errors
            .lines()
            .all(|line| line.ends_with(": the symbolizer failed")),
        "{errors}"
    );
}

#[test]
fn the_symbolizer_gets_none_of_the_variables_of_the_user() {
    // It gives its environment as the name of every function.
    let output = showmap()
        .env(
            "SPLICEFUZZ_SYMBOLIZER",
            splicefuzz_e2e::program("symbolizer-environment"),
        )
        .env("DEBUGINFOD_URLS", "http://127.0.0.1:9/")
        .env("SECRET", "of-the-user")
        .args(["--format", "json", "--env", "OF_THE_TARGET=1"])
        .arg(input("showmap-environment", b"a"))
        .arg("--")
        .arg(splicefuzz_e2e::program("coverage"))
        .output()
        .unwrap();
    let report = parse(&stdout(&output, 0));
    let functions = functions(&report);
    assert_ne!(functions, [""; 0]);
    for name in functions {
        assert!(name.starts_with('['), "{name}");
        for variable in ["DEBUGINFOD", "SECRET", "OF_THE_TARGET", "SPLICEFUZZ"] {
            assert!(!name.contains(variable), "{name}");
        }
    }
}

#[test]
fn a_name_in_the_debug_information_cannot_control_the_terminal() {
    if !has_symbolizer() {
        return;
    }
    for format in ["text", "json"] {
        let mut command = showmap();
        command.args(["--format", format]);
        command.arg(input("showmap-names", b"")).arg("--");
        command
            .arg(splicefuzz_e2e::program("hostile-names"))
            .arg("0");
        // `stdout` fails if there is anything that is not printable.
        let text = stdout(&command.output().unwrap(), 0);
        let text = text.replace(r"\\", r"\");
        assert!(
            text.contains(r"/src/\x1b[31m\x0d\xe2\x80\xae/evil.c"),
            "{text}"
        );
    }
}
