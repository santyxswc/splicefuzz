/*
 * @file input.rs
 * @brief How the input reaches the target.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

//! @brief How the input reaches the target.

use splicefuzz_engine::Executor as _;
use splicefuzz_exec::{Arg, Settings, TargetCommand};

use crate::support::{command, completed, patient, run};

/// @brief Describes a test program that takes the path of its input.
///
/// @param name The program.
///
/// @return The command.
fn with_path(name: &str) -> TargetCommand {
    TargetCommand {
        args: vec![Arg::InputPath],
        ..command(name, &[])
    }
}

/// @brief Inputs of several sizes. The last one has every byte value.
///
/// @return An empty input, a small one and one of 1 MiB.
fn inputs() -> [Vec<u8>; 3] {
    let all = (0..=u8::MAX).cycle().take(1 << 20).collect();
    [Vec::new(), b"small\n".to_vec(), all]
}

#[test]
fn the_input_arrives_intact() {
    for command in [command("echo-input", &[]), with_path("echo-input")] {
        for input in inputs() {
            let (verdict, executor) = run(command.clone(), patient(), &input);
            let code = u8::try_from(input.len() % 256).unwrap();
            assert_eq!(verdict, completed(code));
            assert!(executor.diagnostics() == input, "{} bytes", input.len());
        }
    }
}

#[test]
fn the_target_cannot_change_the_input() {
    // The standard input is a file too, and has a path.
    for command in [
        with_path("modify-input"),
        command("modify-input", &["/proc/self/fd/0"]),
    ] {
        for input in inputs() {
            let (verdict, _) = run(command.clone(), patient(), &input);
            assert_eq!(verdict, completed(0), "{} bytes", input.len());
        }
    }
}

#[test]
fn the_standard_input_is_empty_if_the_input_has_a_path() {
    let command = TargetCommand {
        args: vec![Arg::Literal("/dev/stdin".into()), Arg::InputPath],
        ..command("echo-input", &[])
    };
    let (verdict, executor) = run(command, Settings { ..patient() }, b"input");
    assert_eq!(verdict, completed(0));
    assert_eq!(executor.diagnostics(), b"");
}
