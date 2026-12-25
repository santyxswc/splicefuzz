/*
 * @file main.rs
 * @brief Kills the fuzzer and looks for the target.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

//! @brief Kills the fuzzer and looks for the target.
//!
//! This test starts a process without the supervisor. It is alone in its
//! program because a sweep in the same process would kill that one, and with it
//! the difference between a target that the kernel ended and one that the sweep
//! ended.

use std::io::{BufRead as _, BufReader, Read as _};
use std::os::unix::net::UnixListener;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;

use splicefuzz_e2e::program;

const LONG: Duration = Duration::from_secs(120);

#[test]
fn the_target_ends_when_the_fuzzer_is_killed() {
    let path = std::env::temp_dir().join(format!("splicefuzz-{}", std::process::id()));
    let listener = UnixListener::bind(&path).unwrap();
    // The target would hang for an hour.
    let mut fuzzer = Command::new(env!("CARGO_BIN_EXE_runner"))
        .arg("3600000")
        .arg(program("connect"))
        .arg(&path)
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();

    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = sender.send(listener.accept());
    });
    let (connection, _) = receiver.recv_timeout(LONG).unwrap().unwrap();
    connection.set_read_timeout(Some(LONG)).unwrap();
    let mut connection = BufReader::new(connection);
    let mut pid = String::new();
    connection.read_line(&mut pid).unwrap();
    // The number is the one of the target, which is alive and is not the
    // fuzzer.
    let status = std::fs::read_to_string(format!("/proc/{}/status", pid.trim())).unwrap();
    assert!(
        status.contains(&format!("PPid:\t{}\n", fuzzer.id())),
        "{status}"
    );

    // `kill` sends SIGKILL, so the fuzzer cannot clean up.
    fuzzer.kill().unwrap();
    fuzzer.wait().unwrap();

    // The target never closes the connection. It is closed when the target
    // ends, and until then this waits.
    let mut rest = Vec::new();
    connection.read_to_end(&mut rest).unwrap();
    assert_eq!(rest, b"");
    std::fs::remove_file(path).unwrap();
}
