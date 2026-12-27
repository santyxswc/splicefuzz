/*
 * @file hostile.rs
 * @brief Forkservers that break the protocol, each in its way.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.4.0
 * @copyright Apache-2.0
 */

//! @brief Forkservers that break the protocol, each in its way.

use std::process;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

use splicefuzz_exec::{
    Launched, MessageError, Outcome, Persisting, Refusal, Session, SessionError, SessionSettings,
    Violation, Wait,
};

use crate::support::*;

/// @brief The guards that `hostile-channel` announces.
const GUARDS: u32 = 7;

/// @brief No attack may take longer than this, whatever it does. It is far more
/// than the deadlines of the session.
const LIMIT: Duration = Duration::from_secs(60);

/// @brief Starts the hostile program.
///
/// @param args The attack, and its argument.
///
/// @param startup Deadline of what is not an input.
///
/// @return The target.
fn start(args: &[&str], startup: Duration) -> Launched {
    let settings = SessionSettings {
        startup,
        ..settings()
    };
    Launched::start(&command("hostile-channel", args), GUARDS, settings).unwrap()
}

/// @brief Greets an attacker that does it only later.
///
/// @param args The attack, and its argument.
///
/// @return A session without a child.
fn session(args: &[&str]) -> Session<Persisting> {
    start(args, LONG).greet().unwrap().persistent().unwrap()
}

/// @brief Runs a test with a limit of its own. If it takes longer, this process
/// ends, and the kernel ends the attacker with it.
///
/// @param attack The attack.
///
/// @param test What to do.
///
/// @return What the test gives.
fn limited<T>(attack: &'static str, test: impl FnOnce() -> T) -> T {
    let (finished, watched) = mpsc::channel::<()>();
    let watchdog = thread::spawn(move || {
        if watched.recv_timeout(LIMIT) == Err(RecvTimeoutError::Timeout) {
            eprintln!("the attack `{attack}` blocked the fuzzer");
            process::abort();
        }
    });
    let result = test();
    drop(finished);
    watchdog.join().unwrap();
    result
}

/// @brief Gives the violation in an error.
///
/// @param error The error.
///
/// @return The violation.
fn violation(error: SessionError) -> Violation {
    match error {
        SessionError::Violation(violation) => violation,
        error => panic!("{error:?}"),
    }
}

#[test]
fn a_hello_that_does_not_come_has_a_deadline() {
    for attack in ["silent", "closes"] {
        let error = limited(attack, || start(&[attack], SHORT).greet().unwrap_err());
        assert!(matches!(error, SessionError::NoAnswer(Wait::Hello)));
        assert_eq!(error.to_string(), "the target did not say hello in time");
    }
    let error = limited("half", || start(&["half"], SHORT).greet().unwrap_err());
    assert!(matches!(error, SessionError::Truncated { len: 20 }));
    let error = limited("exits", || start(&["exits"], LONG).greet().unwrap_err());
    assert_eq!(
        error.to_string(),
        "the main process of the target ended by itself (exit code 5)"
    );
}

#[test]
fn a_hello_that_is_wrong_is_refused_with_its_reason() {
    for (attack, expected) in [
        ("magic", Violation::Message(MessageError::NoMagic)),
        ("flood", Violation::Message(MessageError::NoMagic)),
        (
            "version",
            Violation::Message(MessageError::Version { found: 3 }),
        ),
        (
            "capabilities",
            Violation::Message(MessageError::Field { kind: 16, at: 32 }),
        ),
        (
            "reserved",
            Violation::Message(MessageError::Field { kind: 16, at: 36 }),
        ),
        (
            "guards",
            Violation::OtherGuards {
                found: 8,
                expected: 7,
            },
        ),
        (
            "first",
            Violation::Unexpected {
                report: "ended",
                during: "the hello was expected",
            },
        ),
    ] {
        let error = limited(attack, || start(&[attack], LONG).greet().unwrap_err());
        assert_eq!(violation(error), expected, "{attack}");
    }
}

#[test]
fn a_child_that_does_not_come_has_a_deadline() {
    // A process that should not have the pipe takes the command.
    let error = limited("wrong-reader", || {
        let greeted = start(&["wrong-reader"], Duration::from_secs(2));
        let mut session = greeted.greet().unwrap().persistent().unwrap();
        session.spawn().unwrap_err()
    });
    assert!(matches!(error, SessionError::NoAnswer(Wait::Child)));
}

#[test]
fn an_answer_about_the_creation_of_a_child_is_checked() {
    for (attack, expected) in [
        // It sends back the command that it got.
        ("echo", Violation::Message(MessageError::Kind { kind: 2 })),
        ("refuses", Violation::Refused(Refusal::Fork)),
    ] {
        let mut session = session(&[attack]);
        let error = limited(attack, || session.spawn().unwrap_err());
        assert_eq!(violation(error), expected, "{attack}");
        assert!(!session.is_alive());
    }
}

#[test]
fn an_answer_about_another_child_or_input_is_refused() {
    for (attack, expected) in [
        (
            "generation",
            Violation::Generation {
                found: 2,
                expected: 1,
            },
        ),
        ("stopped", Violation::Status { status: 0x137f }),
        (
            "iteration",
            Violation::Iteration {
                found: 2,
                expected: 1,
            },
        ),
    ] {
        let mut session = session(&[attack]);
        session.spawn().unwrap();
        let error = limited(attack, || session.run(b"x", LONG).unwrap_err());
        assert_eq!(violation(error), expected, "{attack}");
        assert!(matches!(session.run(b"x", LONG), Err(SessionError::Over)));
    }
}

#[test]
fn an_answer_before_its_question_is_never_taken_for_one() {
    // `done` for an input that was not given yet. Depending on who is faster it
    // is found before the input is sent, or it is the answer that was due: then
    // the target lies about its own input, and that is all.
    let mut early = session(&["early-done"]);
    early.spawn().unwrap();
    thread::sleep(SHORT);
    let error = limited("early-done", || early.run(b"x", LONG).unwrap_err());
    let expected = Violation::Unexpected {
        report: "done",
        during: "the child had no input",
    };
    assert_eq!(violation(error), expected);

    // The second of two answers never counts for the next input, whether it is
    // found before that one is sent or after.
    let mut twice = session(&["two-done"]);
    twice.spawn().unwrap();
    let error = limited("two-done", || {
        assert_eq!(twice.run(b"x", LONG).unwrap().outcome, Outcome::Done);
        twice.run(b"x", LONG).unwrap_err()
    });
    let late = Violation::Iteration {
        found: 1,
        expected: 2,
    };
    let found = violation(error);
    assert!(found == expected || found == late, "{found:?}");

    let greeted = start(&["two-ended"], LONG).greet().unwrap();
    let mut ended = greeted.forking().unwrap();
    let error = limited("two-ended", || {
        assert_eq!(ended.run(b"x", LONG).unwrap().outcome, exited(0));
        ended.run(b"x", LONG).unwrap_err()
    });
    let found = violation(error);
    let while_idle = "there was no child";
    let while_starting = "a child was being created";
    assert!(
        [while_idle, while_starting].iter().any(|during| {
            let report = "ended";
            found == Violation::Unexpected { report, during }
        }),
        "{found:?}"
    );
}

#[test]
fn half_an_answer_is_no_answer() {
    let mut session = session(&["half-end"]);
    session.spawn().unwrap();
    let error = limited("half-end", || {
        // The bytes come before the input is sent, or while it runs.
        session.run(b"x", SHORT).unwrap_err()
    });
    assert!(matches!(error, SessionError::Truncated { len: 4 }));
}

#[test]
fn a_target_that_does_not_read_blocks_nobody() {
    let mut session = session(&["fills"]);
    let start = Instant::now();
    while !errors(&session).contains("full") {
        assert!(start.elapsed() < LIMIT);
        thread::sleep(Duration::from_millis(1));
    }
    let error = limited("fills", || session.spawn().unwrap_err());
    assert!(matches!(error, SessionError::ControlFull));
    assert!(!session.is_alive());
}

#[test]
fn a_child_that_is_said_to_have_ended_is_ended_with_the_session() {
    let greeted = start(&["alive"], LONG).greet().unwrap();
    let mut session = greeted.forking().unwrap();
    assert_eq!(session.run(b"x", LONG).unwrap().outcome, exited(0));
    let alive: u32 = errors(&session).trim().parse().unwrap();
    // It is a child of the forkserver, in a session of its own. Nobody can know.
    assert!(exists(alive));
    limited("alive", || drop(session));
    assert!(!exists(alive));
}

#[test]
fn a_process_that_writes_after_the_end_reaches_no_other_session() {
    let mut first = session(&["leaves-writer"]);
    let error = limited("leaves-writer", || first.spawn().unwrap_err());
    // It wrote before the forkserver ended, or after.
    assert!(
        matches!(
            error,
            SessionError::ServerEnded(_) | SessionError::Violation(_)
        ),
        "{error}"
    );
    let sweep = first.last_sweep().unwrap();
    assert!(sweep.complete);
    let mut second = persistent(&command("harness", &[]));
    for _ in 0..50 {
        assert_eq!(second.run(b"", LONG).unwrap().outcome, Outcome::Done);
    }
    second.close().unwrap();
}

#[test]
fn no_signal_goes_to_the_process_that_the_target_names() {
    // A process of this test that the target has no relation with, this
    // process, its parent, the first one of the system, and numbers that kill
    // takes for a group or for everybody.
    let mut bystander = persistent(&command("harness", &[]));
    let victim = bystander.server_pid().unwrap();
    let own = process::id();
    let parent = std::os::unix::process::parent_id();
    for pid in [victim, own, parent, 1, 0, u32::MAX, 1 << 31] {
        let claimed = pid.cast_signed().to_string();
        let mut session = session(&["claims", &claimed]);
        session.spawn().unwrap();
        assert_eq!(session.claimed_pid(), Some(pid));
        // The deadline is when a fuzzer that believed it would kill it.
        let run = limited("claims", || {
            let greeted = start(&["claims", &claimed], LONG).greet().unwrap();
            let mut single = greeted.forking().unwrap();
            single.run(b"x", SHORT).unwrap()
        });
        assert_eq!(run.outcome, Outcome::TimedOut);
        // A signal would have come by now: it is sent before `run` returns.
        assert_eq!(bystander.run(b"", LONG).unwrap().outcome, Outcome::Done);
        drop(session);
        assert_eq!(bystander.run(b"", LONG).unwrap().outcome, Outcome::Done);
    }
    assert_eq!(bystander.server_pid(), Some(victim));
    bystander.close().unwrap();
}
