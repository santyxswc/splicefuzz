/*
 * @file tool.rs
 * @brief Tests of the programs that the user trusts.
 * @author Santiago Caicedo
 * @date 2026-12-26
 * @since 0.3.0
 * @copyright Apache-2.0
 */

//! @brief Tests of the programs that the user trusts.

use std::process::{Child, Command};

use splicefuzz_os::tool::{exit_code, wait};

use crate::support::alone;

/// @brief Starts a shell script with the standard library.
///
/// @param script The script.
///
/// @return The process.
fn start(script: &str) -> Child {
    Command::new("/bin/sh")
        .args(["-c", script])
        .spawn()
        .unwrap()
}

#[test]
fn the_exit_code_is_the_one_that_a_shell_gives() {
    // A sweep of another test would take these children for orphans.
    let _alone = alone();
    for (script, code) in [("exit 0", 0), ("exit 7", 7), ("kill -KILL $$", 137)] {
        let status = wait(&mut start(script), || false).unwrap();
        assert_eq!(exit_code(status), code, "{script}");
    }
}

#[test]
fn a_request_to_stop_reaches_the_program() {
    let _alone = alone();
    // The program would never end by itself.
    let status = wait(&mut start("exec sleep 1000"), || true).unwrap();
    assert_eq!(exit_code(status), 128 + 15);
}
