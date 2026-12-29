/*
 * @file cmin.rs
 * @brief What `splicefuzz cmin` keeps, what it says and how it ends.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.5.0
 * @copyright Apache-2.0
 */

//! @brief What `splicefuzz cmin` keeps, what it says and how it ends.

use std::ffi::{OsStr, OsString};
use std::fs;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::symlink;
use std::path::PathBuf;
use std::process::{Command, Output};

use serde_json::json;
use splicefuzz_contract::marked;

use crate::campaign::{finish, start};
use crate::support::{complaint, parse, splicefuzz, stdout, take_sandbox, vacant};

/// @brief A corpus and the place for the reduced one.
struct Corpus {
    /// @brief The corpus.
    all: PathBuf,
    /// @brief The reduced one. It does not exist yet.
    few: PathBuf,
}

impl Corpus {
    /// @brief Writes a corpus.
    ///
    /// @param test A name that is unique among the tests.
    ///
    /// @param files The name and the bytes of each file. They are created from the last
    /// to the first.
    ///
    /// @return The directories.
    fn new(test: &str, files: &[(&[u8], &[u8])]) -> Self {
        let root = vacant(test);
        let corpus = Self {
            all: root.join("all"),
            few: root.join("few"),
        };
        fs::create_dir_all(&corpus.all).unwrap();
        for (name, bytes) in files.iter().rev() {
            fs::write(corpus.all.join(OsStr::from_bytes(name)), bytes).unwrap();
        }
        corpus
    }

    /// @brief The start of `splicefuzz cmin`.
    ///
    /// @param options More options, separated by spaces.
    ///
    /// @return The command, without the target.
    fn cmin(&self, options: &str) -> Command {
        let mut command = splicefuzz();
        command.arg("cmin").arg("-i").arg(&self.all);
        command.arg("-o").arg(&self.few);
        command.args(options.split_whitespace());
        if !options.contains("--timeout") {
            command.args(["--timeout", "120s"]);
        }
        command
    }

    /// @brief Reduces the corpus with a test program that reads its standard input.
    ///
    /// @param options The options, separated by spaces.
    ///
    /// @param program The test program.
    ///
    /// @return What the program did.
    fn run(&self, options: &str, program: &str) -> Output {
        let mut command = self.cmin(options);
        command.arg("--").arg(splicefuzz_e2e::program(program));
        finish(start(&mut command))
    }

    /// @brief Lists the reduced corpus.
    ///
    /// @return The name and the bytes of each file, in order.
    fn kept(&self) -> Vec<(String, Vec<u8>)> {
        let entries = fs::read_dir(&self.few).unwrap().map(Result::unwrap);
        let mut files: Vec<_> = entries
            .map(|entry| {
                let name = entry.file_name().into_string().unwrap();
                (name, fs::read(entry.path()).unwrap())
            })
            .collect();
        files.sort();
        files
    }
}

/// @brief Files that take three paths, two of them more than once.
const FILES: [(&[u8], &[u8]); 6] = [
    (b"1", b"another one"),
    (b"2", b"another"),
    (b"3", b"a"),
    (b"4", b"b, and more"),
    (b"5", b"b"),
    (b"6", b"x"),
];

#[test]
fn the_smallest_file_of_each_path_is_kept() {
    let corpus = Corpus::new("cmin-text", &FILES);
    let output = corpus.run("", "coverage");
    let text = stdout(&output, 0);
    assert_eq!(output.stderr, b"");
    let kept = corpus.kept();
    let names: Vec<&str> = kept.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(names, ["3", "5", "6"]);
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines[0], "kept       3 of 6 files (3 of 32 bytes)");
    assert!(
        lines[1].starts_with("reached    ") && lines[1].ends_with(", the same as the whole corpus"),
        "{text}"
    );
    assert_eq!(lines[2], "findings   0 files: 0 crashed and 0 timed out");
    assert_eq!(lines[3], "ran        12 executions");
    assert!(lines[4].starts_with("target     /") && lines[4].ends_with("/coverage"));
    assert!(lines[5].starts_with("sandbox    "), "{text}");
    assert!(lines[6].starts_with("output     /") && lines[6].ends_with("/cmin-text/few"));
    assert_eq!(lines.len(), 7);
}

#[test]
fn the_result_does_not_depend_on_how_the_files_are_listed() {
    let mut reports = Vec::new();
    let mut backwards = FILES;
    backwards.reverse();
    for (test, files) in [("cmin-one", FILES), ("cmin-other", backwards)] {
        let corpus = Corpus::new(test, &files);
        let text = stdout(&corpus.run("--format json", "coverage"), 0);
        reports.push((text.replace(test, ""), corpus.kept()));
    }
    assert_eq!(reports[0], reports[1]);
}

#[test]
fn the_json_output_has_the_fields_of_the_document() {
    let corpus = Corpus::new(
        "cmin-json",
        &[
            (b"\x1b[31m", b"a"),
            (b"crash", b"c"),
            (b"hang", b"h"),
            (b"id:000001,sig:06", b"b"),
            (b"longer", b"b+"),
        ],
    );
    symlink("/etc/passwd", corpus.all.join("link")).unwrap();
    // Far more than a file needs, and `hang` spends it once.
    let output = corpus.run("--timeout 2s --format json", "coverage");
    let mut report = parse(&stdout(&output, 1));
    take_sandbox(&mut report);
    for (field, inner) in [
        ("input", "path"),
        ("output", "path"),
        ("guards", "announced"),
    ] {
        assert_ne!(report[field][inner].take(), json!(null), "{field}");
    }
    assert!(report["positions"].take().as_u64().unwrap() > 1);
    assert!(report["pairs"].take().as_u64().unwrap() > 1);
    let program = splicefuzz_e2e::program("coverage");
    let skipped = "it is a symbolic link, which is not followed";
    assert_eq!(
        report,
        json!({
            "schema": "splicefuzz.cmin/1",
            "input": {"path": null, "files": 5, "size": 6},
            "output": {"path": null, "files": 2, "size": 2},
            "limits": {
                "file_size": 1_073_741_824,
                "memory": {"kind": "address_space", "bytes": 2_147_483_648_u64},
                "oom_is_bug": false,
            },
            "sandbox": null,
            "target": program.to_str().unwrap(),
            "guards": {"announced": null, "late": 0, "all_placed": true},
            "buckets": "classic",
            "positions": null,
            "pairs": null,
            "executions": 8,
            "kept": [
                {"name": "renamed-000000", "from": r"\x1b[31m", "size": 1},
                {"name": "id:000001,sig:06", "from": "id:000001,sig:06", "size": 1},
            ],
            "not_completed": [
                {"name": "crash", "verdict": {"kind": "crashed", "signal": 11, "signal_name": "SIGSEGV"}},
                {"name": "hang", "verdict": {"kind": "timed_out"}},
            ],
            "unstable": [],
            "skipped": [{"name": "link", "reason": skipped}],
            "cleanup_complete": true,
            "warnings": [format!("the file link is not used: {skipped}")],
        })
    );
    assert_eq!(
        corpus.kept(),
        [
            ("id:000001,sig:06".to_owned(), b"b".to_vec()),
            ("renamed-000000".to_owned(), b"a".to_vec())
        ]
    );
}

#[test]
fn files_that_do_not_complete_are_named_and_the_others_are_reduced() {
    let corpus = Corpus::new(
        "cmin-findings",
        &[(b"a", b"a"), (b"b c", b"b"), (b"c", b"c"), (b"h", b"h")],
    );
    let text = stdout(&corpus.run("--timeout 2s --no-check", "coverage"), 1);
    for lines in [
        "findings   2 files: 1 crashed and 1 timed out\n  c: SIGSEGV (signal 11)\n  h: timed out\n",
        "renamed    1 file\n  renamed-000000: from b c\n",
        "ran        4 executions\n",
    ] {
        assert!(text.contains(lines), "{text}");
    }
    assert_eq!(corpus.kept().len(), 2);
}

#[test]
fn nothing_is_kept_if_no_file_completes() {
    let corpus = Corpus::new("cmin-none", &[(b"a", b"c"), (b"b", b"c")]);
    let output = corpus.run("", "coverage");
    assert!(stdout(&output, 1).starts_with("kept       0 of 2 files (0 of 2 bytes)\n"));
    let errors = String::from_utf8(output.stderr).unwrap();
    assert_eq!(
        errors,
        "splicefuzz: warning: no file is kept: none completed and reached something\n"
    );
    assert_eq!(corpus.kept(), []);
}

#[test]
fn a_file_that_does_not_reach_the_same_each_time_is_named() {
    let corpus = Corpus::new("cmin-unstable", &[(b"same", b"xx"), (b"other", b"u")]);
    let state = vacant("cmin-unstable-state");
    fs::create_dir(&state).unwrap();
    let mut variable = OsString::from("STATE=");
    variable.push(state.join("file"));
    for (options, warning) in [
        (
            "",
            "splicefuzz: warning: the file other does not reach the same each time\n",
        ),
        ("--no-check", ""),
    ] {
        let _ = fs::remove_dir_all(&corpus.few);
        let mut command = corpus.cmin(options);
        command.arg("--env").arg(&variable);
        command.arg("--sandbox-write").arg(&state);
        command.arg("--").arg(splicefuzz_e2e::program("alternates"));
        let output = finish(start(&mut command));
        stdout(&output, 0);
        assert_eq!(String::from_utf8(output.stderr).unwrap(), warning);
        assert_eq!(corpus.kept().len(), 2);
    }
}

#[test]
fn traps_in_the_corpus_are_not_read() {
    let corpus = Corpus::new("cmin-traps", &[(b"good", b"a"), (b"long", b"b1234")]);
    for number in 0..12 {
        symlink("/dev/zero", corpus.all.join(format!("z{number:02}"))).unwrap();
    }
    fs::create_dir(corpus.all.join("directory")).unwrap();
    let status = Command::new("mkfifo").arg(corpus.all.join("fifo")).status();
    assert!(status.unwrap().success());
    let output = corpus.run("--max-len 4", "coverage");
    assert!(stdout(&output, 0).starts_with("kept       1 of 1 file (1 of 1 byte)\n"));
    let errors = String::from_utf8(output.stderr).unwrap();
    let lines: Vec<&str> = errors.lines().collect();
    assert_eq!(lines.len(), 11, "{errors}");
    assert!(lines[2].ends_with("the file long is not used: it has more than 4 bytes"));
    assert_eq!(lines[10], "splicefuzz: warning: 5 more files are not used");
}

#[test]
fn what_cannot_be_used_is_refused_and_nothing_is_written() {
    let corpus = Corpus::new("cmin-refused", &FILES);
    let line = complaint(&corpus.run("", "echo-input"), 3);
    assert!(line.contains("splicefuzz cc"), "{line}");
    let line = complaint(&corpus.run("--max-edges 2", "coverage"), 3);
    assert!(line.ends_with("and the maximum is 2"), "{line}");
    let line = complaint(&corpus.run("--max-len 257MiB", "coverage"), 2);
    assert!(line.contains("--max-len"), "{line}");
    let mut command = corpus.cmin("");
    command.args(["--", "sh", "--file=@@"]);
    assert!(complaint(&finish(start(&mut command)), 2).contains("@@"));
    assert!(!corpus.few.exists());

    fs::create_dir(&corpus.few).unwrap();
    fs::write(corpus.few.join("mine"), "x").unwrap();
    let line = complaint(&corpus.run("", "coverage"), 2);
    assert!(line.contains("/cmin-refused/few"), "{line}");
    assert_eq!(corpus.kept(), [("mine".to_owned(), b"x".to_vec())]);

    let empty = Corpus::new("cmin-empty", &[]);
    let line = complaint(&empty.run("", "coverage"), 2);
    assert!(line.contains("it is empty"), "{line}");
    assert!(!empty.few.exists());
    fs::remove_dir(&empty.all).unwrap();
    let line = complaint(&empty.run("", "coverage"), 2);
    assert!(line.contains("/cmin-empty/all"), "{line}");
}

#[test]
fn a_file_is_whole_or_has_no_name_if_the_program_is_killed_while_it_writes() {
    // One file for each path, and large, so that writing them takes a while.
    let large = |first: u8| vec![first; 24 << 20];
    let files = [large(b'a'), large(b'b'), large(b'x')];
    let named: [(&[u8], &[u8]); 3] = [(b"1", &files[0]), (b"2", &files[1]), (b"3", &files[2])];
    let corpus = Corpus::new("cmin-killed", &named);
    let mut command = corpus.cmin("--max-len 24MiB --no-check");
    command.arg("--").arg(splicefuzz_e2e::program("coverage"));
    let mut child = start(&mut command);
    let entries = || fs::read_dir(&corpus.few).map_or(0, Iterator::count);
    while entries() == 0 && child.try_wait().unwrap().is_none() {
        std::thread::yield_now();
    }
    // Where it is by now depends on the machine. What is checked does not.
    child.kill().unwrap();
    finish(child);
    for (name, bytes) in corpus.kept() {
        if let Ok(number) = name.parse::<usize>() {
            assert!(bytes == files[number - 1], "{name} was cut");
        } else {
            // What was cut has a name that no corpus uses.
            assert!(name.starts_with('.'), "{name}");
        }
    }
    // It is not taken for a reduced corpus, nor written over.
    let line = complaint(&corpus.run("--max-len 24MiB", "coverage"), 2);
    assert!(line.contains("not empty"), "{line}");
    fs::remove_dir_all(corpus.all.parent().unwrap()).unwrap();
}

#[test]
fn no_process_that_a_target_leaves_survives() {
    let corpus = Corpus::new("cmin-leaves", &[(b"1", b"a"), (b"2", b"b")]);
    let mark = "-mark-cmin-leaves";
    let mut command = corpus.cmin("--format json");
    command.arg("--");
    command.arg(splicefuzz_e2e::program("new-session-coverage"));
    command.args(["exit", mark]);
    let report = parse(&stdout(&finish(start(&mut command)), 0));
    assert_eq!(report["cleanup_complete"], true);
    assert_eq!(marked(mark), [0; 0]);
}

#[test]
fn a_target_can_read_the_input_from_a_file() {
    let corpus = Corpus::new("cmin-file", &FILES);
    let mut command = corpus.cmin("--buckets v5 --format json");
    command.arg("--");
    command.arg(splicefuzz_e2e::program("planted-coverage"));
    command.arg("@@");
    let report = parse(&stdout(&finish(start(&mut command)), 0));
    // It ends with 99 if there is no file, and all of them take the same path.
    assert_eq!(report["buckets"], "v5");
    assert_eq!(report["kept"][0]["name"], "3");
    assert_eq!(report["output"]["files"], 1);
}
