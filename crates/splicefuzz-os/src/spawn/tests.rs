/*
 * @file tests.rs
 * @brief Tests of the paths that no target can cause.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

//! @brief Tests of the paths that no target can cause.

use std::fs::File;

use super::*;

/// @brief Starts a process that sleeps for longer than any test.
fn sleeper() -> Running {
    Supervisor::install()
        .unwrap()
        .spawn(Launch {
            program: "/bin/sleep".into(),
            args: vec!["1000".into()],
            env: Vec::new(),
            stdin: None,
            stdout: None,
            stderr: File::create("/dev/null").unwrap().into(),
            inherit: Vec::new(),
            core_dumps: CoreDumps::Suppress,
            limits: Limits::default(),
        })
        .unwrap()
}

#[test]
fn a_process_that_does_not_end_is_reported_and_left_to_the_sweep() {
    // No target can survive a SIGKILL, so here it is not sent.
    let mut running = sleeper();
    let error = running.reap(Duration::ZERO).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    assert!(!registry().contains(&running.pid));

    // The sweep of another test in this process can be the one that finds it,
    // so what is checked is the end and not the count.
    let sweep = Supervisor::install().unwrap().reap_orphans().unwrap();
    assert!(sweep.complete);
    assert!(await_end(&running.pidfd, Duration::ZERO).unwrap());
    assert!(rustix::process::waitid(WaitId::Pid(running.pid), WaitIdOptions::EXITED).is_err());
}

#[test]
fn a_target_that_is_dropped_is_killed_and_reaped() {
    let running = sleeper();
    let pid = running.pid;
    drop(running);
    assert!(!registry().contains(&pid));
    assert!(rustix::process::waitid(WaitId::Pid(pid), WaitIdOptions::EXITED).is_err());
}
