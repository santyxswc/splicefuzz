/*
 * @file environment.rs
 * @brief What the target inherits, and what it does not.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

//! @brief What the target inherits, and what it does not.

use std::ffi::OsString;

use splicefuzz_exec::{Arg, CoreDumps, SanitizerPolicy, Settings, TargetCommand};

use crate::support::{command, completed, patient, run, text};

const ASAN: &str = "ASAN_OPTIONS=abort_on_error=1:halt_on_error=1:detect_leaks=0:\
                    allocator_may_return_null=1:symbolize=0";
const UBSAN: &str = "UBSAN_OPTIONS=abort_on_error=1:halt_on_error=1:\
                     print_stacktrace=1:symbolize=0";

/// @brief Describes the helper that runs a test program from its own process.
///
/// @param shell Shell command that prepares the process and then executes
/// `"$0" "$@"`, which is the helper.
///
/// @param name The test program.
///
/// @return The command.
fn runner(shell: &str, name: &str) -> TargetCommand {
    let words = [
        OsString::from("-c"),
        shell.into(),
        env!("CARGO_BIN_EXE_runner").into(),
        "120000".into(),
        splicefuzz_e2e::program(name).into(),
    ];
    TargetCommand {
        program: "/bin/bash".into(),
        args: words.into_iter().map(Arg::Literal).collect(),
    }
}

/// @brief The settings to run the helper: it gets variables and limits that a
/// target would not.
///
/// @param env The variables of the helper.
///
/// @return The settings.
fn outer(env: &[(&str, &str)]) -> Settings {
    let mut env: Vec<(OsString, OsString)> = env
        .iter()
        .map(|(name, value)| (name.into(), value.into()))
        .collect();
    // Under coverage, it says where the helper writes its counters.
    if let Some(file) = std::env::var_os("LLVM_PROFILE_FILE") {
        env.push(("LLVM_PROFILE_FILE".into(), file));
    }
    Settings {
        env,
        core_dumps: CoreDumps::Allow,
        sanitizers: SanitizerPolicy::Untouched,
        ..patient()
    }
}

#[test]
fn the_environment_is_only_what_was_given() {
    let settings = Settings {
        env: vec![("NAME".into(), "value with = and spaces".into())],
        ..patient()
    };
    let (verdict, executor) = run(command("environment", &[]), settings, b"");
    assert_eq!(verdict, completed(0));
    let text = text(&executor);
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines, [ASAN, "NAME=value with = and spaces", UBSAN]);

    let settings = Settings {
        sanitizers: SanitizerPolicy::Untouched,
        ..patient()
    };
    let (_, executor) = run(command("environment", &[]), settings, b"");
    assert_eq!(crate::support::text(&executor), "");
}

#[test]
fn the_secrets_of_the_fuzzer_do_not_reach_the_target() {
    let secrets = [
        ("GITHUB_TOKEN", "ghp_example"),
        ("AWS_SECRET_ACCESS_KEY", "example"),
        ("ASAN_OPTIONS", "abort_on_error=0"),
        ("LD_LIBRARY_PATH", "/nonexistent"),
    ];
    // The shell shows that the process that runs the target has them.
    let shell = "echo \"has $GITHUB_TOKEN\" >&2; exec \"$0\" \"$@\"";
    let (verdict, executor) = run(runner(shell, "environment"), outer(&secrets), b"");
    let text = text(&executor);
    assert_eq!(verdict, completed(0), "{text}");
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(
        lines,
        ["has ghp_example", ASAN, UBSAN, "Completed { exit_code: 0 }"]
    );
}

#[test]
fn a_target_cannot_dump_core_or_gain_privileges_and_ends_with_the_fuzzer() {
    let (verdict, executor) = run(command("limits", &[]), patient(), b"");
    assert_eq!(verdict, completed(0));
    assert_eq!(text(&executor), "core 1 1\nno_new_privs 1\npdeathsig 9\n");
}

#[test]
fn core_dumps_follow_the_limits_of_the_fuzzer_if_they_are_allowed() {
    let (_, executor) = run(runner("exec \"$0\" \"$@\"", "limits"), outer(&[]), b"");
    assert!(text(&executor).starts_with("core 1 1\n"));

    let settings = Settings {
        core_dumps: CoreDumps::Allow,
        ..patient()
    };
    let (_, executor) = run(command("limits", &[]), settings, b"");
    let own = std::fs::read_to_string("/proc/self/limits").unwrap();
    let own = own
        .lines()
        .find_map(|line| line.strip_prefix("Max core file size"))
        .unwrap();
    let own: Vec<String> = own
        .split_whitespace()
        .take(2)
        .map(|limit| limit.replace("unlimited", "-1"))
        .collect();
    let expected = format!("core {}\n", own.join(" "));
    assert!(
        text(&executor).starts_with(&expected),
        "{}",
        text(&executor)
    );
}

#[test]
fn a_hard_limit_of_zero_stays_and_is_not_an_error() {
    // This is what `ulimit -c 0` leaves in many login shells.
    let shell = "ulimit -c 0; exec \"$0\" \"$@\"";
    let (_, executor) = run(runner(shell, "limits"), outer(&[]), b"");
    assert_eq!(
        text(&executor),
        "core 0 0\nno_new_privs 1\npdeathsig 9\nCompleted { exit_code: 0 }\n"
    );
}

#[test]
fn a_process_that_cannot_be_created_is_an_error() {
    // The user of the tests already has more than one process.
    let shell = "ulimit -u 1; exec \"$0\" \"$@\"";
    let (verdict, executor) = run(runner(shell, "exit-code"), outer(&[]), b"");
    let text = text(&executor);
    assert_eq!(verdict, completed(2), "{text}");
    assert!(text.contains("the process could not be created"), "{text}");
}
