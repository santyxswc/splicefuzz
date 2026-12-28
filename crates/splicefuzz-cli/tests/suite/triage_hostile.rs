/*
 * @file triage_hostile.rs
 * @brief What a target and a directory can do to a triage, and what they cannot.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.7.0
 * @copyright Apache-2.0
 */

//! @brief What a target and a directory can do to a triage, and what they cannot.

use std::fs;
use std::os::unix::fs::symlink;
use std::process::Command;
use std::time::{Duration, Instant};

use splicefuzz_contract::marked;
use splicefuzz_e2e::program;

use crate::campaign::{finish, start};
use crate::support::{complaint, harmless, stdout};
use crate::triage::{Found, validate};

/// @brief The name of a crash.
const FIRST: &str = "crashes/id:000000,sig:06";

/// @brief Checks every file of a report but the ones with raw bytes.
///
/// @param found The findings.
fn check(found: &Found) {
    for file in ["report.md", "report.json", "report.sarif"] {
        harmless(found.read(file).as_bytes());
    }
    assert_eq!(
        validate(&found.read("report.sarif")),
        (Some(0), String::new())
    );
    for group in fs::read_dir(found.report.join("groups")).unwrap() {
        let group = group.unwrap();
        // The digits, and nothing of the target.
        let name = group.file_name().into_string().unwrap();
        assert!(name.len() == 16 && name.bytes().all(|byte| byte.is_ascii_hexdigit()));
        harmless(&fs::read(group.path().join("README.md")).unwrap());
    }
}

#[test]
fn a_forged_report_stays_text() {
    let found = Found::new("hostile-forged", &[(FIRST, b"f")]);
    let output = found.report("--source-root /src", "hostile-triage");
    let text = stdout(&output, 1);
    check(&found);
    let errors = String::from_utf8(output.stderr).unwrap();
    assert!(errors.contains("1 left more than one report, and only the last one counts"));
    assert_eq!(
        text.lines()
            .filter(|line| line.starts_with("found "))
            .count(),
        1
    );

    let page = found.read("report.md");
    assert_eq!(
        page.lines().filter(|line| line.starts_with("# ")).count(),
        1
    );
    for line in page.lines() {
        let outside: String = line.split('`').step_by(2).collect();
        for markup in ["<b>", "javascript", "![", "</code>"] {
            assert!(!outside.contains(markup), "{line}");
        }
    }
    // The path leaves the directory with the code, so it has no place in SARIF.
    let log = crate::support::parse(&found.read("report.sarif"));
    let result = &log["runs"][0]["results"][0];
    assert!(result["locations"][0]["physicalLocation"].is_null());
    let message = result["message"]["text"].as_str().unwrap();
    assert!(
        !message.contains('[') && !message.contains('{'),
        "{message}"
    );

    // The raw bytes are in the file that is for them.
    let object = found.json();
    let id = object["groups"][0]["id"].as_str().unwrap();
    let raw = fs::read(found.report.join("groups").join(id).join("stderr")).unwrap();
    assert!(raw.windows(4).any(|bytes| bytes == b"\x1b[2J"));
    assert!(
        found
            .read(&format!("groups/{id}/README.md"))
            .contains("has 2 reports")
    );
}

#[test]
fn a_name_of_a_megabyte_does_not_fill_the_report() {
    let found = Found::new("hostile-long", &[(FIRST, b"m")]);
    let text = stdout(&found.report("", "hostile-triage"), 1);
    check(&found);
    assert!(text.len() < 5000, "{}", text.len());
    for file in ["report.md", "report.json", "report.sarif"] {
        assert!(found.read(file).len() < 20_000, "{file}");
    }
}

#[test]
fn a_group_for_every_input_ends_at_the_limit_and_the_rest_is_listed() {
    let inputs: Vec<(String, String)> = (0..9)
        .map(|number| {
            (
                format!("crashes/id:{number:06},sig:06"),
                format!("gf{number}"),
            )
        })
        .collect();
    let inputs: Vec<(&str, &[u8])> = inputs
        .iter()
        .map(|(path, bytes)| (path.as_str(), bytes.as_bytes()))
        .collect();
    let found = Found::new("hostile-groups", &inputs);
    let output = found.report("--max-groups 3 --max-findings 7", "hostile-triage");
    let text = stdout(&output, 1);
    check(&found);
    assert!(
        text.starts_with("found      7 findings in 3 groups\n"),
        "{text}"
    );
    assert!(
        text.contains("\nno group   4 inputs\n  crashes/id:000003,sig:06: "),
        "{text}"
    );
    let errors = String::from_utf8(output.stderr).unwrap();
    assert_eq!(
        errors,
        "splicefuzz: warning: inputs: 2 more are over the limit, and were not looked at\n"
    );
    let object = found.json();
    assert_eq!(object["groups"].as_array().unwrap().len(), 3);
    assert_eq!(object["ungrouped"].as_array().unwrap().len(), 4);
    assert_eq!(object["omitted"], 2);
    assert_eq!(
        fs::read_dir(found.report.join("groups")).unwrap().count(),
        3
    );
}

#[test]
fn a_target_that_writes_without_end_is_ended() {
    let found = Found::new(
        "hostile-prints",
        &[(FIRST, b"p"), ("hangs/id:000000", b"p")],
    );
    let start = Instant::now();
    let output = found.report("--timeout 500ms", "hostile-triage");
    let text = stdout(&output, 1);
    // Far more than two deadlines, for a machine that is busy.
    assert!(start.elapsed() < Duration::from_secs(60));
    check(&found);
    assert!(text.contains("not again  1 input\n  crashes/id:000000,sig:06: timed out"));
    assert!(text.contains(" hang: timeout (1 input, "), "{text}");
    let errors = String::from_utf8(output.stderr).unwrap();
    assert!(
        errors.contains("2 wrote almost as much as is kept"),
        "{errors}"
    );
    let object = found.json();
    let id = object["groups"][0]["id"].as_str().unwrap();
    let raw = fs::metadata(found.report.join("groups").join(id).join("stderr")).unwrap();
    assert!(raw.len() <= 1 << 20);
}

#[test]
fn no_process_of_the_target_is_left() {
    let found = Found::new(
        "hostile-leaves",
        &[(FIRST, b"c"), ("hangs/id:000000", b"h")],
    );
    let mark = "-mark-triage-leaves";
    let mut command = found.triage("--timeout 3s");
    command.arg("--").arg(program("hostile-triage")).arg(mark);
    let text = stdout(&finish(start(&mut command)), 1);
    assert!(
        text.starts_with("found      2 findings in 2 groups\n"),
        "{text}"
    );
    assert_eq!(marked(mark), [0; 0]);
}

#[test]
fn a_report_without_a_crash_is_not_a_clean_result() {
    let found = Found::new("hostile-quiet", &[(FIRST, b"q")]);
    let output = found.report("", "hostile-triage");
    let text = stdout(&output, 4);
    check(&found);
    assert!(
        text.starts_with("found      0 findings in 0 groups\n"),
        "{text}"
    );
    let errors = String::from_utf8(output.stderr).unwrap();
    assert!(
        errors.contains("they do not show that there is no bug"),
        "{errors}"
    );
    assert_eq!(found.json()["not_reproduced"][0]["contradictory"], true);
}

#[test]
fn a_report_of_a_child_or_of_another_signal_is_not_believed_in_silence() {
    let found = Found::new("hostile-child", &[(FIRST, b"")]);
    let output = found.run("", "child-report");
    stdout(&output, 1);
    let errors = String::from_utf8(output.stderr).unwrap();
    assert!(
        errors.contains("1 left a report of another process"),
        "{errors}"
    );
    // The report says one thing and the signal another: the signal counts.
    let found = Found::new("hostile-signal", &[(FIRST, b"s")]);
    let text = stdout(&found.run("", "hostile-triage"), 1);
    assert!(text.contains(": signal 11 ("), "{text}");
}

#[test]
fn a_directory_that_is_a_trap_gives_no_input() {
    let found = Found::new(
        "hostile-directory",
        &[
            (FIRST, b"k"),
            ("crashes/id:000001,sig:06", b"k and too long"),
        ],
    );
    let crashes = found.out.join("crashes");
    symlink("/dev/zero", crashes.join("id:000002,sig:06")).unwrap();
    symlink("/etc/passwd", crashes.join("id:000003,sig:06")).unwrap();
    fs::create_dir(crashes.join("id:000004,sig:06")).unwrap();
    let fifo = crashes.join("id:000005,sig:06");
    assert!(Command::new("mkfifo").arg(fifo).status().unwrap().success());
    fs::write(crashes.join("\x1b[2J`|"), "k").unwrap();
    let output = found.report("--max-len 4", "hostile-triage");
    let text = stdout(&output, 1);
    check(&found);
    assert!(
        text.starts_with("found      1 finding in 1 group\n"),
        "{text}"
    );
    assert!(text.contains("\nnot run    6 inputs\n"), "{text}");
    for line in [
        "  crashes/id:000001,sig:06: it has more than 4 bytes\n",
        "  crashes/id:000002,sig:06: it is a symbolic link, which is not followed\n",
        "  crashes/id:000005,sig:06: it is not a regular file\n",
        "  crashes/\\x1b[2J`|: its name is not the one of a saved input\n",
    ] {
        assert!(text.contains(line), "{line}\n{text}");
    }

    // A whole directory of findings that is a link.
    fs::rename(&crashes, found.out.join("elsewhere")).unwrap();
    symlink("elsewhere", &crashes).unwrap();
    let line = complaint(&found.run("", "hostile-triage"), 2);
    assert!(line.contains("symbolic link"), "{line}");
}

#[test]
fn a_directory_with_more_names_than_the_limit_is_refused() {
    let found = Found::new("hostile-many", &[(FIRST, b"k")]);
    for number in 0..=65_536 {
        fs::File::create(found.out.join(format!("hangs/x{number}"))).unwrap();
    }
    let line = complaint(&found.report("", "hostile-triage"), 2);
    assert!(line.ends_with("it has more than 65536 entries"), "{line}");
    assert!(!found.report.exists());
    fs::remove_dir_all(found.out.parent().unwrap()).unwrap();
}

#[test]
fn a_report_that_cannot_be_written_is_a_failure() {
    let found = Found::new("hostile-write", &[(FIRST, b"k")]);
    // The target removes the directory of the groups while it is used.
    // In a sandbox it does not see it.
    let mut command = found.triage("--sandbox off --report");
    command.arg(&found.report).args(["--", "sh", "-c"]);
    command.arg("rmdir \"$0/groups\"; kill -SEGV $$");
    command.arg(&found.report);
    let line = complaint(&finish(start(&mut command)), 4);
    assert!(line.starts_with("splicefuzz: the report is not complete: cannot write groups/"));
}
