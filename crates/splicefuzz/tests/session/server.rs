/*
 * @file server.rs
 * @brief What happens when the forkserver or a child dies.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.4.0
 * @copyright Apache-2.0
 */

//! @brief What happens when the forkserver or a child dies.

use splicefuzz_exec::{End, Outcome, SessionError};

use crate::support::*;

#[test]
fn a_forkserver_that_is_killed_between_two_inputs_is_noticed() {
    let command = command("harness", &[]);
    let mut single = forking(&command);
    single.run(b"", LONG).unwrap();
    kill(single.server_pid().unwrap());
    let error = single.run(b"", LONG).unwrap_err();
    assert!(
        matches!(error, SessionError::ServerEnded(end) if end == killed(9)),
        "{error}"
    );
    assert_eq!(
        error.to_string(),
        "the main process of the target ended by itself (signal 9)"
    );

    let mut many = persistent(&command);
    many.run(b"", LONG).unwrap();
    let child = many.claimed_pid().unwrap();
    kill(many.server_pid().unwrap());
    // The kernel kills the child with its parent, and it can have answered
    // before that.
    let mut answers = 0;
    let error = loop {
        match many.run(b"", LONG) {
            Ok(run) => assert_eq!(run.outcome, Outcome::Done),
            Err(error) => break error,
        }
        answers += 1;
        assert!(answers < 1000);
    };
    assert!(matches!(error, SessionError::ServerEnded(end) if end == killed(9)));
    assert!(!exists(child) && !many.is_alive());

    // Another session has nothing to do with it.
    let mut again = persistent(&command);
    assert_eq!(again.run(b"", LONG).unwrap().outcome, Outcome::Done);
    again.close().unwrap();
}

#[test]
fn a_child_can_kill_the_forkserver_during_an_input() {
    let command = command("harness", &[]);
    let mut single = forking(&command);
    let error = single.run(b"k", LONG).unwrap_err();
    assert!(matches!(error, SessionError::ServerEnded(end) if end == killed(9)));
    let mut many = persistent(&command);
    let child = many.claimed_pid().unwrap();
    let error = many.run(b"k", LONG).unwrap_err();
    assert!(matches!(error, SessionError::ServerEnded(end) if end == killed(9)));
    assert!(!exists(child));
    assert!(matches!(many.run(b"", LONG), Err(SessionError::Over)));
}

#[test]
fn a_child_that_dies_after_its_answer_takes_no_input_with_it() {
    let mut session = persistent(&command("harness", &[]));
    session.run(b"", LONG).unwrap();
    // It writes the answer itself, and then it aborts.
    let run = session.run(b"d", LONG).unwrap();
    assert_eq!(run.outcome, Outcome::Done);
    // Whether its end is seen before the next input is sent depends on who is
    // faster, so the test waits until the child is gone.
    let child = session.claimed_pid().unwrap();
    let start = std::time::Instant::now();
    while exists(child) {
        assert!(start.elapsed() < LONG);
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    // The forkserver has reaped it, and its report comes right after.
    std::thread::sleep(SHORT);
    let run = session.run(b"", LONG).unwrap();
    assert_eq!(run.outcome, Outcome::EndedBefore(killed(6)));
    session.spawn().unwrap();
    assert_eq!(session.run(b"", LONG).unwrap().outcome, Outcome::Done);
    session.close().unwrap();
}

#[test]
fn a_session_that_is_dropped_leaves_no_process() {
    let command = command("harness", &[]);
    let session = persistent(&command);
    let pids = [
        session.server_pid().unwrap(),
        session.claimed_pid().unwrap(),
    ];
    assert!(pids.into_iter().all(exists));
    drop(session);
    assert!(!pids.into_iter().any(exists));

    let session = persistent(&command);
    let pids = [
        session.server_pid().unwrap(),
        session.claimed_pid().unwrap(),
    ];
    session.close().unwrap();
    assert!(!pids.into_iter().any(exists));
}

#[test]
fn a_child_that_is_told_to_end_exits_with_zero() {
    let mut session = persistent(&command("harness", &[]));
    for _ in 0..3 {
        assert_eq!(session.retire().unwrap(), End::Code(0));
        assert!(matches!(session.retire(), Err(SessionError::Misuse(_))));
        session.spawn().unwrap();
    }
}

/// @brief Tells whether a process runs. One that nobody has reaped does not.
///
/// @param pid Its number.
///
/// @return Whether it does.
fn runs(pid: u32) -> bool {
    std::fs::read_to_string(format!("/proc/{pid}/stat"))
        .is_ok_and(|text| !text.rsplit(')').next().unwrap().starts_with(" Z"))
}

#[test]
fn the_kernel_ends_the_children_when_nobody_else_can() {
    // The end of the thread that started the target is for the kernel the same
    // as the end of the fuzzer. Nothing else here kills either process.
    let pids = std::thread::spawn(|| {
        let mut session = persistent(&command("harness", &[]));
        session.run(b"", LONG).unwrap();
        let pids = [
            session.server_pid().unwrap(),
            session.claimed_pid().unwrap(),
        ];
        assert!(pids.into_iter().all(runs));
        std::mem::forget(session);
        pids
    })
    .join()
    .unwrap();
    let start = std::time::Instant::now();
    while pids.into_iter().any(runs) {
        assert!(start.elapsed() < LONG);
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
}
