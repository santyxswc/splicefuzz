/*
 * @file output.rs
 * @brief Help, colour, and an output that cannot be written.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

//! @brief Help, colour, and an output that cannot be written.

use std::fs::OpenOptions;
use std::io::pipe;
use std::process::Command;

use crate::support::{binary, input, repro, splicefuzz, stdout};

#[test]
fn the_help_has_the_exit_codes_and_every_option() {
    for arguments in [
        &["--help"][..],
        &["repro", "--help"],
        &["doctor", "--help"],
        &["fuzz", "--help"],
        &["showmap", "--help"],
        &["lineage", "--help"],
        &["help", "repro"],
    ] {
        let text = stdout(&splicefuzz().args(arguments).output().unwrap(), 0);
        for code in 0..=4 {
            assert!(text.contains(&format!("\n  {code}  ")), "{text}");
        }
        // The tags of the source code are not for the user.
        assert!(!text.contains("@brief"), "{text}");
    }
    for command in ["repro", "showmap"] {
        let text = stdout(&splicefuzz().args([command, "-h"]).output().unwrap(), 0);
        for option in [
            "--timeout",
            "--max-len",
            "--env",
            "--no-symbolize",
            "--no-core",
            "--format",
        ] {
            assert!(text.contains(option), "{command} {option}");
        }
        assert_eq!(text.contains("--max-edges"), command == "showmap");
    }
    let text = stdout(&splicefuzz().args(["fuzz", "-h"]).output().unwrap(), 0);
    for option in [
        "-i, --input",
        "-o, --output",
        "--seed",
        "--budget",
        "--deterministic",
        "--max-findings",
        "--blind",
        "--max-edges",
        "--buckets",
        "--quiet",
        "--timeout",
        "--max-len",
        "--env",
        "--format",
    ] {
        assert!(text.contains(option), "{option}");
    }
    let text = stdout(&splicefuzz().arg("--version").output().unwrap(), 0);
    assert_eq!(text, format!("splicefuzz {}\n", env!("CARGO_PKG_VERSION")));
}

/// @brief Runs a crash with a terminal as the standard output.
///
/// @param no_color Value of `NO_COLOR`.
///
/// @return What the terminal received.
fn on_a_terminal(no_color: &str) -> Vec<u8> {
    let path = input(&format!("terminal-{no_color}"), b"");
    let command = format!(
        "'{}' repro --no-core '{}' -- '{}'",
        binary().display(),
        path.display(),
        splicefuzz_e2e::program("hostile-report").display()
    );
    // `script` gives the command a terminal and copies what it receives.
    let output = Command::new("script")
        .args(["--quiet", "--return", "--command", &command, "/dev/null"])
        .env("NO_COLOR", no_color)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    output.stdout
}

#[test]
fn colour_is_only_for_a_terminal_and_only_that_of_the_program() {
    let red = b"\x1b[31mcrashed with SIGABRT (signal 6)\x1b[0m";
    let coloured = on_a_terminal("");
    assert!(coloured.windows(red.len()).any(|bytes| bytes == red));
    // Two sequences, those of the verdict, separate three parts. The target
    // wrote more than ten.
    assert_eq!(coloured.split(|byte| *byte == 0x1b).count(), 3);
    assert!(!on_a_terminal("1").contains(&0x1b));
}

#[test]
fn an_output_that_cannot_be_written_is_a_failure() {
    for arguments in [&["doctor"][..], &["doctor", "--format", "json"]] {
        let full = OpenOptions::new().write(true).open("/dev/full").unwrap();
        let output = splicefuzz().args(arguments).stdout(full).output().unwrap();
        let text = String::from_utf8(output.stderr.clone()).unwrap();
        assert_eq!(output.status.code(), Some(4), "{text}");
        assert!(
            text.starts_with("splicefuzz: cannot write the output: "),
            "{text}"
        );
    }
}

#[test]
fn a_reader_that_leaves_does_not_change_the_exit_code() {
    let (reader, writer) = pipe().unwrap();
    drop(reader);
    let output = repro()
        .arg(input("closed", b""))
        .arg("--")
        .arg(splicefuzz_e2e::program("heap-overflow"))
        .stdout(writer)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(output.stderr, b"");
}
