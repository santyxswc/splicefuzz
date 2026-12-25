/*
 * @file refusals.rs
 * @brief Arguments, inputs and targets that are refused, and failures of the system.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

//! @brief Arguments, inputs and targets that are refused, and failures of the system.

use std::os::unix::fs::symlink;
use std::process::Command;

use crate::support::{complaint, input, repro, run, splicefuzz, stdout, vacant};

/// @brief Runs a program that exits with 0 on an input that is refused.
///
/// @param path The input.
///
/// @param options Options of `repro`.
///
/// @return The complaint.
fn refused(path: &std::path::Path, options: &[&str]) -> String {
    let output = repro()
        .args(options)
        .arg(path)
        .arg("--")
        .arg(splicefuzz_e2e::program("exit-code"))
        .output()
        .unwrap();
    complaint(&output, 2)
}

#[test]
fn only_a_regular_file_is_an_input() {
    let line = refused(&vacant("missing"), &[]);
    assert!(line.contains("No such file or directory"), "{line}");

    let directory = vacant("directory");
    std::fs::create_dir(&directory).unwrap();
    let line = refused(&directory, &[]);
    assert!(line.ends_with("it is not a regular file"), "{line}");

    // Opening it in the usual way would wait for a writer, without end.
    let fifo = vacant("fifo");
    let made = Command::new("mkfifo").arg(&fifo).status().unwrap();
    assert!(made.success());
    let line = refused(&fifo, &[]);
    assert!(line.ends_with("it is not a regular file"), "{line}");

    let symbolic = vacant("symbolic");
    symlink(input("linked", b""), &symbolic).unwrap();
    let line = refused(&symbolic, &[]);
    assert!(
        line.ends_with("it is a symbolic link, which is not followed"),
        "{line}"
    );
}

#[test]
fn an_input_over_the_limit_is_refused() {
    let path = input("large", &[0; 1025]);
    let line = refused(&path, &["--max-len", "1KiB"]);
    assert!(line.ends_with("it has more than 1024 bytes"), "{line}");
    let output = repro()
        .args(["--max-len", "1025"])
        .arg(path)
        .arg("--")
        .arg(splicefuzz_e2e::program("exit-code"))
        .output()
        .unwrap();
    stdout(&output, 0);

    let line = refused(&input("larger", &vec![0; (1 << 20) + 1]), &[]);
    assert!(line.ends_with("it has more than 1048576 bytes"), "{line}");
}

#[test]
fn a_value_that_is_not_valid_names_its_option() {
    let path = input("values", b"");
    for (option, value) in [
        ("--timeout", "5m"),
        ("--timeout", "0"),
        ("--timeout", "1.5s"),
        ("--timeout", ""),
        ("--max-len", "1MB"),
        ("--max-len", "0KiB"),
        ("--max-len", "99999999999GiB"),
        ("--env", "NAME"),
        ("--env", "=value"),
        ("--format", "xml"),
    ] {
        // Not through `repro`, which has a `--timeout` of its own.
        let output = splicefuzz()
            .args(["repro", option, value])
            .arg(&path)
            .args(["--", "true"])
            .output()
            .unwrap();
        let line = complaint(&output, 2);
        assert!(line.contains(option), "{line}");
        assert!(
            line.contains(&format!("'{value}'")) || value.is_empty(),
            "{line}"
        );
    }
}

#[test]
fn arguments_that_are_missing_or_unknown_are_refused() {
    for arguments in [
        &["repro"][..],
        &["repro", "input"],
        &["repro", "--", "true"],
        &["repro", "input", "true"],
        &["repro", "--unknown", "input", "--", "true"],
        &["fuzz"],
        &["doctor", "extra"],
    ] {
        let line = complaint(&splicefuzz().args(arguments).output().unwrap(), 2);
        assert!(line.ends_with("(see splicefuzz --help)"), "{line}");
    }
    let output = splicefuzz().output().unwrap();
    assert_eq!(stdout(&output, 2), "");
    assert!(String::from_utf8(output.stderr).unwrap().contains("Usage:"));
}

#[test]
fn a_name_in_an_error_cannot_control_the_terminal() {
    let name = "\x1b[31m\r\u{202e}";
    // The argument parser and the library write their own errors.
    let output = splicefuzz().args(["repro", name, name]).output().unwrap();
    assert!(complaint(&output, 2).contains(r"\x1b[31m\x0d\xe2\x80\xae"));
    let output = repro().args([name, "--", "true"]).output().unwrap();
    assert!(complaint(&output, 2).contains(r"\x1b[31m\x0d\xe2\x80\xae"));
}

#[test]
fn options_that_contradict_the_sanitizer_are_refused() {
    let output = run(
        "conflict",
        &["--env", "ASAN_OPTIONS=halt_on_error=0"],
        "exit-code",
        &[],
    );
    assert_eq!(
        complaint(&output, 2),
        "splicefuzz: ASAN_OPTIONS sets halt_on_error=0, and the fuzzer needs halt_on_error=1"
    );
}

#[test]
fn a_placeholder_inside_an_argument_is_refused() {
    let output = run("placeholder", &[], "echo-input", &["--file=@@"]);
    let line = complaint(&output, 2);
    assert!(line.contains("--file=@@ has @@ inside"), "{line}");
}

#[test]
fn a_target_that_cannot_be_executed_is_another_class() {
    let path = input("no-target", b"");
    let missing = splicefuzz_e2e::program("missing");
    let not_executable = splicefuzz_e2e::program("not-executable");
    let not_a_program = splicefuzz_e2e::program("not-a-program");
    for (target, reason) in [
        (
            "no-such-program",
            "there is no program no-such-program in PATH",
        ),
        ("", "there is no program  in PATH"),
        (missing.to_str().unwrap(), "No such file or directory"),
        (not_executable.to_str().unwrap(), "Permission denied"),
        (not_a_program.to_str().unwrap(), "Exec format error"),
        ("/", "Permission denied"),
    ] {
        let output = repro().arg(&path).args(["--", target]).output().unwrap();
        let line = complaint(&output, 3);
        assert!(line.contains(reason), "{target}: {line}");
    }
}

#[test]
fn a_process_that_cannot_be_created_is_a_failure_of_the_system() {
    // The user of the tests already has more than one process.
    let output = Command::new("/bin/bash")
        .args(["-c", "ulimit -u 1; exec \"$0\" \"$@\""])
        .arg(env!("CARGO_BIN_EXE_splicefuzz"))
        .args(["repro", "--no-core"])
        .arg(input("no-process", b""))
        .arg("--")
        .arg(splicefuzz_e2e::program("exit-code"))
        .output()
        .unwrap();
    let line = complaint(&output, 4);
    assert!(line.contains("the process could not be created"), "{line}");
}
