/*
 * @file main.rs
 * @brief Starts a target below as many layers of Landlock as the kernel takes.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.8.0
 * @copyright Apache-2.0
 */

//! @brief Starts a target below as many layers of Landlock as the kernel takes.
//!
//! This test starts processes without the supervisor. It is alone in its program
//! because a sweep in the same process, of a test in another thread, would kill them.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use splicefuzz_e2e::{landlock, program};

/// @brief Creates an empty directory.
///
/// @param name A name that is unique among the tests.
///
/// @return Its path.
fn directory(name: &str) -> PathBuf {
    let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("landlock-{name}"));
    let _ = fs::remove_dir_all(&path);
    fs::create_dir_all(&path).unwrap();
    path.canonicalize().unwrap()
}

#[test]
fn rules_that_cannot_be_applied_stop_the_run() {
    if landlock().is_none() {
        return;
    }
    let run = |layers: &str, temporary: &Path| {
        let output = Command::new(program("landlocked"))
            .args([layers, env!("CARGO_BIN_EXE_runner"), "landlock", "60000"])
            .arg(program("exit-code"))
            .arg("7")
            .env("TMPDIR", temporary)
            .output()
            .unwrap();
        (
            output.status.code(),
            String::from_utf8(output.stderr).unwrap(),
        )
    };
    let temporary = directory("applied");
    // The kernel takes 16 layers, and the one of the target is one of them.
    let (code, text) = run("15", &temporary);
    assert_eq!(code, Some(0), "{text}");
    assert!(text.contains("exit_code: 7"), "{text}");
    let (code, text) = run("16", &temporary);
    assert_eq!(code, Some(2), "{text}");
    let step = "cannot apply the rules of Landlock: Argument list too long";
    assert!(text.contains(step), "{text}");
    // Its temporary directory is gone all the same.
    assert_eq!(fs::read_dir(&temporary).unwrap().count(), 0);
    let missing = temporary.join("missing");
    let (code, text) = run("0", &missing);
    assert_eq!(code, Some(2), "{text}");
    assert!(
        text.contains("cannot create a temporary directory for the target"),
        "{text}"
    );
    assert!(text.contains(missing.to_str().unwrap()), "{text}");
}
