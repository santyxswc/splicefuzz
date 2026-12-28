/*
 * @file fuzz_refusals.rs
 * @brief Campaigns that are refused, and failures of the system.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

//! @brief Campaigns that are refused, and failures of the system.

use std::ffi::OsStr;
use std::fs;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::symlink;
use std::process::Command;

use crate::campaign::{Place, SEEDS, finish, on, start};
use crate::support::{binary, complaint, splicefuzz, stdout};

/// @brief Runs a campaign that is refused.
///
/// @param place The directories.
///
/// @param code The exit code it must have.
///
/// @return The complaint.
fn refused(place: &Place, code: i32) -> String {
    complaint(&place.run("--budget 10x", "echo-input"), code)
}

#[test]
fn a_directory_without_usable_seeds_is_refused() {
    let mut place = Place::new("no-seeds", &[]);
    let line = refused(&place, 2);
    assert!(line.contains("there is no seed in "), "{line}");
    assert!(line.ends_with("/seeds: it is empty"), "{line}");

    fs::create_dir(place.seeds.join("directory")).unwrap();
    symlink("/etc/passwd", place.seeds.join("link")).unwrap();
    let fifo = Command::new("mkfifo")
        .arg(place.seeds.join("fifo"))
        .status();
    assert!(fifo.unwrap().success());
    let line = refused(&place, 2);
    assert!(
        line.contains("its 3 entries were skipped, the first one, directory, because"),
        "{line}"
    );

    place.seeds = place.seeds.join("missing");
    let line = refused(&place, 2);
    assert!(line.contains("No such file or directory"), "{line}");
    // Nothing is created for a campaign that does not start.
    assert!(!place.out.exists());
}

#[test]
fn a_seed_over_the_limit_is_not_used() {
    let place = Place::new("long-seed", &[("a", b"123456789")]);
    let output = place.run("--budget 10x --max-len 8", "echo-input");
    let line = complaint(&output, 2);
    assert!(
        line.ends_with("a was skipped, because it has more than 8 bytes"),
        "{line}"
    );
}

#[test]
fn seeds_that_are_all_findings_are_refused_and_saved() {
    let place = Place::new("bad-seeds", &[("a", b"\xff"), ("b", b"\x80")]);
    let line = complaint(&place.run("--budget 10x --quiet", "planted-signal"), 2);
    assert!(
        line.contains(
            "no seed is left to mutate: all 2 made the target crash, time out or go over a limit"
        ),
        "{line}"
    );
    assert_eq!(place.saved().len(), 4);
}

#[test]
fn an_output_directory_with_something_in_it_is_refused() {
    let place = Place::new("used-output", &SEEDS);
    fs::create_dir(&place.out).unwrap();
    fs::write(place.out.join("file"), "mine").unwrap();
    let line = refused(&place, 2);
    assert!(line.contains("/out"), "{line}");
    assert!(line.contains("not empty"), "{line}");
    assert_eq!(fs::read_dir(&place.out).unwrap().count(), 1);

    // An empty directory is accepted, and a link to it is not.
    let place = Place::new("linked-output", &SEEDS);
    let real = place.out.with_file_name("real");
    fs::create_dir(&real).unwrap();
    symlink(&real, &place.out).unwrap();
    refused(&place, 2);
    assert_eq!(fs::read_dir(&real).unwrap().count(), 0);
    let place = Place { out: real, ..place };
    stdout(&place.run("--budget 10x", "echo-input"), 0);
    // A campaign is not continued.
    refused(&place, 2);
}

#[test]
fn a_target_that_cannot_be_executed_leaves_nothing() {
    let place = Place::new("no-fuzz-target", &SEEDS);
    for (target, reason) in [
        (
            "no-such-program".into(),
            "there is no program no-such-program in PATH",
        ),
        (
            splicefuzz_e2e::program("missing"),
            "No such file or directory",
        ),
        (
            splicefuzz_e2e::program("not-executable"),
            "Permission denied",
        ),
    ] {
        let mut command = place.fuzz("--budget 10x");
        command.arg("--").arg(target);
        let line = complaint(&finish(start(&mut command)), 3);
        assert!(line.contains(reason), "{line}");
        assert!(!place.out.exists());
    }
    // Only the system can tell that a file is not a program, when it runs it.
    let mut command = place.fuzz("--budget 10x --quiet");
    on(&mut command, "not-a-program");
    let line = complaint(&finish(start(&mut command)), 3);
    assert!(line.contains("Exec format error"), "{line}");
}

#[test]
fn a_value_that_is_not_valid_names_its_option() {
    let place = Place::new("fuzz-values", &SEEDS);
    for (option, value) in [
        ("--budget", "1000"),
        ("--budget", "0x"),
        ("--budget", "-5x"),
        ("--budget", "5d"),
        ("--budget", "99999999999999999999x"),
        ("--budget", "18446744073709551615h"),
        ("--seed", "-1"),
        ("--seed", "0x"),
        ("--seed", "seven"),
        ("--seed", "18446744073709551616"),
        ("--max-findings", "0"),
        ("--max-findings", "many"),
        ("--max-len", "257MiB"),
        ("--timeout", "0"),
        ("--env", "NAME"),
        ("--format", "xml"),
        ("--max-edges", "0"),
        ("--max-edges", "4294967296"),
    ] {
        let mut command = splicefuzz();
        command.arg("fuzz").arg(format!("{option}={value}"));
        command
            .arg("-i")
            .arg(&place.seeds)
            .arg("-o")
            .arg(&place.out);
        let output = on(&mut command, "echo-input").output().unwrap();
        let line = complaint(&output, 2);
        assert!(line.contains(option), "{line}");
        assert!(line.contains(&format!("'{value}'")), "{line}");
    }
    assert!(!place.out.exists());
}

#[test]
fn a_deterministic_campaign_has_no_time_for_a_budget() {
    let place = Place::new("fuzz-contradiction", &SEEDS);
    let line = complaint(&place.run("--deterministic --budget 30m", "echo-input"), 2);
    assert_eq!(
        line,
        "splicefuzz: a deterministic campaign needs a budget in executions, such as 1000000x, \
         and not a time"
    );
    assert!(!place.out.exists());
}

#[test]
fn options_of_the_sanitizer_and_placeholders_are_checked_first() {
    let place = Place::new("fuzz-options", &SEEDS);
    let output = place.run(
        "--budget 10x --env ASAN_OPTIONS=halt_on_error=0",
        "echo-input",
    );
    assert!(complaint(&output, 2).contains("halt_on_error=1"));
    let mut command = place.fuzz("--budget 10x");
    on(&mut command, "echo-input").arg("--file=@@");
    let line = complaint(&finish(start(&mut command)), 2);
    assert!(line.contains("--file=@@ has @@ inside"), "{line}");
    assert!(!place.out.exists());
}

#[test]
fn a_directory_that_cannot_be_written_is_a_failure_of_the_system() {
    // No file may have more than 2 MiB, so this seed does not fit. A smaller
    // limit would also stop the file that a build for coverage writes.
    let place = Place::new("fuzz-full", &[("a", &vec![b'a'; 3 << 20])]);
    let mut command = Command::new("/bin/bash");
    command.args(["-c", "trap '' XFSZ; ulimit -f 2048; exec \"$0\" \"$@\""]);
    command.arg(binary());
    command.args(place.fuzz("--budget 10x --max-len 4MiB").get_args());
    let line = complaint(&finish(start(on(&mut command, "echo-input"))), 4);
    assert!(line.contains("queue/id:000000"), "{line}");
    assert!(line.contains("File too large"), "{line}");
}

#[test]
fn a_log_that_cannot_be_written_does_not_end_the_campaign() {
    // No file may have more than 1025 KiB, which is a little more than what is
    // kept of the standard error. Only the log needs more: it names all
    // the seeds that are not used, with five bytes for each one of a name.
    let place = Place::new("fuzz-log-full", &SEEDS);
    for number in 0..900 {
        let mut name = format!("{number:03}").into_bytes();
        name.resize(250, 0xff);
        fs::create_dir(place.seeds.join(OsStr::from_bytes(&name))).unwrap();
    }
    let mut command = Command::new("/bin/bash");
    command.args(["-c", "trap '' XFSZ; ulimit -f 1025; exec \"$0\" \"$@\""]);
    command.arg(binary());
    let options = "--seed 1 --budget 100x --quiet";
    command.args(place.fuzz(options).get_args());
    let output = finish(start(on(&mut command, "planted-signal")));
    let text = stdout(&output, 4);
    assert!(text.contains("ran        100 executions in "), "{text}");
    let errors = String::from_utf8(output.stderr).unwrap();
    assert!(
        errors.contains("\nsplicefuzz: warning: the log is not complete, because"),
        "{errors}"
    );
    let log = fs::read(place.out.join("events.jsonl")).unwrap();
    assert_eq!(log.len(), 1025 << 10);
    // The findings are saved all the same.
    assert!(place.saved().len() > SEEDS.len());
    assert!(
        place
            .events()
            .iter()
            .all(|event| event["event"] != "finished")
    );
}
