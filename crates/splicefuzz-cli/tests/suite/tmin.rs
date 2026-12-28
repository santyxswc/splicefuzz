/*
 * @file tmin.rs
 * @brief What `splicefuzz tmin` keeps, what it says and how it ends.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.7.0
 * @copyright Apache-2.0
 */

//! @brief What `splicefuzz tmin` keeps, what it says and how it ends.

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;
use std::process::{Command, Output};

use serde_json::{Value, json};
use splicefuzz_contract::marked;
use splicefuzz_e2e::program;

use crate::campaign::{finish, start};
use crate::support::{complaint, parse, splicefuzz, stdout, take_sandbox, vacant};

/// @brief An input and the place for the smaller one.
struct Reduction {
    /// @brief The input.
    input: PathBuf,
    /// @brief The smaller one. It does not exist yet.
    small: PathBuf,
}

impl Reduction {
    /// @brief Writes an input.
    ///
    /// @param test A name that is unique among the tests.
    ///
    /// @param bytes The input.
    ///
    /// @return The files.
    fn new(test: &str, bytes: &[u8]) -> Self {
        let root = vacant(test);
        fs::create_dir(&root).unwrap();
        fs::write(root.join("input"), bytes).unwrap();
        Self {
            input: root.join("input"),
            small: root.join("small"),
        }
    }

    /// @brief The start of `splicefuzz tmin`.
    ///
    /// @param options More options, separated by spaces.
    ///
    /// @return The command, without the target.
    fn tmin(&self, options: &str) -> Command {
        let mut command = splicefuzz();
        command
            .arg("tmin")
            .arg(&self.input)
            .arg("-o")
            .arg(&self.small);
        if !options.contains("--timeout") {
            command.args(["--timeout", "120s"]);
        }
        command.args(options.split_whitespace());
        command
    }

    /// @brief Makes the input smaller, with a test program that reads its standard input.
    ///
    /// @param options More options, separated by spaces.
    ///
    /// @param name The test program.
    ///
    /// @return What the program did. The result is removed first.
    fn run(&self, options: &str, name: &str) -> Output {
        let _ = fs::remove_file(&self.small);
        let mut command = self.tmin(options);
        command.arg("--").arg(program(name));
        finish(start(&mut command))
    }

    /// @brief Reads the result.
    ///
    /// @return Its bytes.
    fn result(&self) -> Vec<u8> {
        fs::read(&self.small).unwrap()
    }
}

#[test]
fn the_summary_says_what_was_kept_and_what_it_took() {
    let reduction = Reduction::new("tmin-text", b"3abcdef");
    let output = reduction.run("", "bug-heap-write");
    let text = stdout(&output, 0);
    assert_eq!(output.stderr, b"");
    assert_eq!(reduction.result(), b"30000");
    let mode = fs::metadata(&reduction.small).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines[0], "size       5 of 7 bytes");
    assert!(lines[1].starts_with("kept       signature "), "{text}");
    assert!(lines[1].ends_with(" (3-functions): heap-buffer-overflow write in fill"));
    assert_eq!(lines[2], "verdict    crashed with SIGABRT (signal 6)");
    assert!(lines[3].starts_with("ran        3 executions of the input and "));
    assert_eq!(lines[4], "stopped    at a fixed point");
    assert!(lines[7].starts_with("sandbox    "), "{text}");
    assert_eq!(lines.len(), 9);
}

#[test]
fn the_object_and_the_same_result_twice() {
    let reduction = Reduction::new("tmin-json", b"the usual size, and too much text");
    let first = stdout(&reduction.run("--format json", "bug-heap-write"), 0);
    let bytes = reduction.result();
    let second = stdout(&reduction.run("--format json", "bug-heap-write"), 0);
    assert_eq!((&first, &bytes), (&second, &reduction.result()));
    let mut object = parse(&first);
    take_sandbox(&mut object);
    let expected = json!({
        "schema": "splicefuzz.tmin/1",
        "input": { "path": reduction.input, "size": 33 },
        "output": { "path": reduction.small, "size": bytes.len() },
        "limits": {
                "file_size": 1_073_741_824,
                "memory": {"kind": "single_allocation", "bytes": 2_147_483_648_u64},
                "oom_is_bug": false,
            },
            "sandbox": null,
            "target": program("bug-heap-write"),
        "verdict": { "kind": "crashed", "signal": 6, "signal_name": "SIGABRT" },
        "kept": {
            "what": "signature",
            "signature": object["kept"]["signature"],
            "policy": "3-functions",
            "kind": "heap-buffer-overflow write",
            "frames": ["fill", "main"],
        },
        "checks": 3,
        "candidates": object["candidates"],
        "accepted": object["accepted"],
        "others": object["others"],
        "budget": 10000,
        "fixed_point": true,
        "cleanup_complete": true,
        "warnings": [],
    });
    assert_eq!(object, expected);
}

#[test]
fn a_budget_of_zero_and_of_one() {
    let reduction = Reduction::new("tmin-budget", b"k and more");
    for budget in ["0", "1"] {
        let options = format!("--format json --budget {budget}");
        let output = reduction.run(&options, "hostile-triage");
        let object = parse(&stdout(&output, 0));
        // The empty input is the first one, and it does not crash.
        assert_eq!(reduction.result(), b"k and more");
        assert_eq!(object["candidates"].to_string(), budget);
        assert_eq!(object["fixed_point"], false);
        assert!(warnings(&object).contains(&format!("the budget of {budget} executions ended")));
    }
}

/// @brief Joins the warnings of an object.
///
/// @param object The object.
///
/// @return The sentences.
fn warnings(object: &Value) -> String {
    object["warnings"].to_string()
}

#[test]
fn a_signal_alone_is_a_weak_signature_and_it_is_said() {
    let reduction = Reduction::new("tmin-weak", b"k and more");
    let output = reduction.run("--no-symbolize", "hostile-triage");
    let text = stdout(&output, 0);
    assert_eq!(reduction.result(), b"k");
    assert!(text.contains("(3-functions): signal 11\n"), "{text}");
    let errors = String::from_utf8(output.stderr).unwrap();
    assert!(
        errors.contains("so all that is kept is \"signal 11\""),
        "{errors}"
    );
    // An input that is minimal already.
    let reduction = Reduction::new("tmin-minimal", b"k");
    let text = stdout(&reduction.run("", "hostile-triage"), 0);
    assert!(text.starts_with("size       1 of 1 byte\n"), "{text}");
    assert_eq!(reduction.result(), b"k");
}

#[test]
fn a_hang_stops_at_its_own_budget() {
    let reduction = Reduction::new("tmin-hang", b"h and more");
    let output = reduction.run("--format json --timeout 300ms", "hostile-triage");
    let object = parse(&stdout(&output, 0));
    assert_eq!(object["budget"], 200);
    assert_eq!(object["kept"]["kind"], "timeout");
    assert_eq!(reduction.result(), b"h");
}

#[test]
fn an_input_that_cannot_be_judged_is_refused() {
    let reduction = Reduction::new("tmin-refused", b"u");
    let state = vacant("tmin-refused-state");
    fs::create_dir(&state).unwrap();
    let mut command = reduction.tmin("--env");
    command.arg(format!("STATE={}/file", state.display()));
    command.arg("--sandbox-write").arg(&state);
    command.arg("--").arg(program("hostile-triage"));
    let line = complaint(&finish(start(&mut command)), 2);
    assert!(
        line.contains("run 2 of ") && line.contains("by chance"),
        "{line}"
    );

    let reduction = Reduction::new("tmin-completes", b"ok");
    let line = complaint(&reduction.run("", "hostile-triage"), 2);
    assert!(line.ends_with("ask for --keep edges"), "{line}");
    let line = complaint(&reduction.run("--keep edges", "hostile-triage"), 3);
    assert!(line.contains("splicefuzz cc"), "{line}");
    let line = complaint(&reduction.run("--max-len 1", "hostile-triage"), 2);
    assert!(line.ends_with("it has more than 1 bytes"), "{line}");
    assert!(!reduction.small.exists());

    let crash = Reduction::new("tmin-edges-crash", b"c");
    let line = complaint(&crash.run("--keep edges", "coverage"), 2);
    assert!(line.ends_with("ask for --keep signature"), "{line}");
}

#[test]
fn nothing_is_written_over() {
    let reduction = Reduction::new("tmin-exists", b"k and more");
    let run = |command: &mut Command| {
        command.arg("--").arg(program("hostile-triage"));
        finish(start(command))
    };
    fs::write(&reduction.small, "mine").unwrap();
    let line = complaint(&run(&mut reduction.tmin("")), 2);
    assert!(line.ends_with("the name already exists"), "{line}");
    assert_eq!(reduction.result(), b"mine");
    let nowhere = Reduction {
        input: reduction.input.clone(),
        small: reduction.input.with_file_name("none").join("small"),
    };
    complaint(&run(&mut nowhere.tmin("")), 4);
}

#[test]
fn the_edges_of_a_roadblock_stay() {
    // Four letters of the word, and the rest is another path only if it is long.
    let reduction = Reduction::new("tmin-edges", b"BOOxxxxxxxxxxxxxxxxxxxxxx");
    let output = reduction.run("--keep edges --format json", "magic-bytes");
    let object = parse(&stdout(&output, 0));
    assert_eq!(object["kept"]["what"], "edges");
    assert_eq!(object["kept"]["unstable"], 0);
    assert_eq!(object["fixed_point"], true);
    let small = reduction.result();
    assert!(small.len() < 10, "{small:?}");
    // The truth comes from another command.
    let map = |path: &PathBuf| {
        let mut command = splicefuzz();
        command.args(["showmap", "--format", "json", "--timeout", "120s"]);
        command.arg(path).arg("--").arg(program("magic-bytes"));
        let object = parse(&stdout(&finish(start(&mut command)), 0));
        let edges = object["positions"].as_array().unwrap().clone();
        let edge = |edge: &Value| edge["position"].clone();
        edges.iter().map(edge).collect::<Vec<Value>>()
    };
    let edges = map(&reduction.input);
    assert_eq!(edges, map(&reduction.small));
    assert_eq!(object["kept"]["edges"], edges.len());
}

#[test]
fn no_process_of_the_target_is_left() {
    let reduction = Reduction::new("tmin-leaves", b"c and more");
    let mark = "-mark-tmin-leaves";
    let mut command = reduction.tmin("--format json");
    command.arg("--").arg(program("hostile-triage")).arg(mark);
    let object = parse(&stdout(&finish(start(&mut command)), 0));
    assert_eq!(object["cleanup_complete"], true);
    assert_eq!(reduction.result(), b"c");
    assert_eq!(marked(mark), [0; 0]);
}
