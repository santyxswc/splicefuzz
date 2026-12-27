/*
 * @file modes.rs
 * @brief What honest programs do in both modes.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.4.0
 * @copyright Apache-2.0
 */

//! @brief What honest programs do in both modes.

use splicefuzz_exec::{Launched, Misuse, Outcome, SWEEP_INTERVAL, Session, SessionError};

use crate::support::*;

/// @brief Inputs of `session-main` that end by themselves, with the exit code.
const MAIN_INPUTS: [(&[u8], u8); 6] = [
    (b"", 0),
    (b"l\x03", 0),
    (b"l\xff", 0),
    (b"e\x07", 7),
    (b"?", 2),
    (b"l\x01", 0),
];

/// @brief Inputs of `harness` that end by themselves and leave the next one
/// alone.
const HARNESS_INPUTS: [&[u8]; 8] = [
    b"", b"l\x03", b"l\xff", b"?", b"m", b"r\x7f", b"r\x85", b"l\x03",
];

#[test]
fn a_program_with_its_own_main_counts_the_same_as_in_a_new_process() {
    for name in [
        "session-main",
        "session-main-asan",
        "session-main-static",
        "session-main-cxx",
        "session-main-checked",
    ] {
        // The input comes from the standard input or from a path.
        for args in [&[][..], &["@@"]] {
            let command = command(name, args);
            let mut executor = fork_exec(&command);
            let mut session = forking(&command);
            for (input, code) in MAIN_INPUTS {
                let run = session.run(input, LONG).unwrap();
                assert_eq!(run.outcome, exited(code), "{name} {input:?}");
                assert_eq!(
                    counts(&mut session),
                    reference(&mut executor, input),
                    "{name} {input:?}"
                );
                // The constructors ran once, before the child existed.
                let expected = format!("other together {}\n", input.len());
                assert_eq!(errors(&session), expected, "{name}");
            }
            session.close().unwrap();
        }
    }
}

#[test]
fn a_harness_counts_the_same_in_every_mode() {
    for name in [
        "harness",
        "harness-asan",
        "harness-ubsan",
        "harness-checked",
    ] {
        let command = command(name, &[]);
        let mut executor = fork_exec(&command);
        let mut single = forking(&command);
        let mut many = persistent(&command);
        // The second round is on a child that has run all of them.
        for input in HARNESS_INPUTS.into_iter().chain(HARNESS_INPUTS) {
            let expected = reference(&mut executor, input);
            assert!(expected.iter().any(|count| *count != 0));
            let run = single.run(input, LONG).unwrap();
            assert_eq!(run.outcome, exited(0), "{name} {input:?}");
            assert_eq!(counts(&mut single), expected, "{name} {input:?}");
            let run = many.run(input, LONG).unwrap();
            assert_eq!(run.outcome, Outcome::Done, "{name} {input:?}");
            assert_eq!(counts(&mut many), expected, "{name} {input:?}");
        }
        single.close().unwrap();
        many.close().unwrap();
    }
}

#[test]
fn counts_that_nobody_took_do_not_reach_the_next_input() {
    let command = command("harness", &[]);
    let mut session = persistent(&command);
    let mut executor = fork_exec(&command);
    session.run(b"l\x09", LONG).unwrap();
    session.run(b"?", LONG).unwrap();
    assert_eq!(counts(&mut session), reference(&mut executor, b"?"));
    // Taken twice, they are there only once.
    assert!(counts(&mut session).iter().all(|count| *count == 0));
}

#[test]
fn a_program_finds_neither_the_variables_nor_the_pipes() {
    let mut session = forking(&command("session-main", &[]));
    assert_eq!(session.run(b"v", LONG).unwrap().outcome, exited(0));
}

#[test]
fn a_crash_ends_a_child_and_not_the_session() {
    let command = command("harness", &[]);
    let mut single = forking(&command);
    let crash = Outcome::Ended(killed(6));
    for _ in 0..3 {
        assert_eq!(single.run(b"a", LONG).unwrap().outcome, crash);
        assert_eq!(single.run(b"e\x04", LONG).unwrap().outcome, exited(4));
        assert_eq!(single.run(b"", LONG).unwrap().outcome, exited(0));
    }
    let mut many = persistent(&command);
    for _ in 0..3 {
        assert_eq!(many.run(b"", LONG).unwrap().outcome, Outcome::Done);
        assert_eq!(many.run(b"a", LONG).unwrap().outcome, crash);
        // There is no child now, and the session says so without ending.
        let error = many.run(b"", LONG).unwrap_err();
        assert!(matches!(
            error,
            SessionError::Misuse(Misuse::OutOfTurn { .. })
        ));
        many.spawn().unwrap();
        assert!(matches!(many.spawn(), Err(SessionError::Misuse(_))));
        assert_eq!(many.run(b"e\x04", LONG).unwrap().outcome, exited(4));
        many.spawn().unwrap();
    }
    many.close().unwrap();
}

#[test]
fn the_sanitizers_find_the_same_in_both_modes() {
    for (name, input, words) in [
        // One byte after the end of the private copy, and after an empty one.
        ("harness-asan", &b"b"[..], "heap-buffer-overflow"),
        ("harness-asan", b"b23456789", "heap-buffer-overflow"),
        ("harness-ubsan", b"o\x02", "signed integer overflow"),
    ] {
        let command = command(name, &[]);
        let crash = Outcome::Ended(killed(6));
        let mut single = forking(&command);
        assert_eq!(single.run(b"", LONG).unwrap().outcome, exited(0));
        assert_eq!(single.run(input, LONG).unwrap().outcome, crash);
        assert!(errors(&single).contains(words), "{}", errors(&single));
        // The report is gone before the next input.
        single.run(b"", LONG).unwrap();
        assert_eq!(errors(&single), "");

        let mut many = persistent(&command);
        assert_eq!(many.run(b"", LONG).unwrap().outcome, Outcome::Done);
        assert_eq!(many.run(input, LONG).unwrap().outcome, crash);
        assert!(errors(&many).contains(words), "{}", errors(&many));
        many.spawn().unwrap();
        many.run(b"", LONG).unwrap();
        assert_eq!(errors(&many), "");
    }
}

#[test]
fn only_a_persistent_child_remembers() {
    let command = command("harness", &[]);
    let mut single = forking(&command);
    for _ in 0..3 {
        assert_eq!(single.run(b"s", LONG).unwrap().outcome, exited(0));
    }
    let mut many = persistent(&command);
    assert_eq!(many.run(b"s", LONG).unwrap().outcome, Outcome::Done);
    let crash = Outcome::Ended(killed(6));
    assert_eq!(many.run(b"s", LONG).unwrap().outcome, crash);
    // A new child has the state of the start, and `p` counts its inputs.
    many.spawn().unwrap();
    assert_eq!(many.run(b"s", LONG).unwrap().outcome, Outcome::Done);
    many.run(b"pabc", LONG).unwrap();
    assert_eq!(errors(&many), "run 2: abc\n");
    assert_eq!(many.retire().unwrap(), splicefuzz_exec::End::Code(0));
    many.spawn().unwrap();
    many.run(b"pd", LONG).unwrap();
    assert_eq!(errors(&many), "run 1: d\n");
}

#[test]
fn an_input_that_does_not_end_ends_the_session() {
    let command = command("harness", &[]);
    let mut single = forking(&command);
    let mut many = persistent(&command);
    let server = many.server_pid().unwrap();
    let child = many.claimed_pid().unwrap();
    assert!(exists(server) && exists(child));
    assert_eq!(single.run(b"h", SHORT).unwrap().outcome, Outcome::TimedOut);
    let run = many.run(b"h", SHORT).unwrap();
    assert_eq!(run.outcome, Outcome::TimedOut);
    assert!(run.elapsed >= SHORT);
    // What it reached is still there, and none of its processes.
    let expected = {
        let mut other = persistent(&command);
        other.run(b"h", SHORT).unwrap();
        counts(&mut other)
    };
    assert_eq!(counts(&mut many), expected);
    assert!(!exists(server) && !exists(child));
    assert!(!many.is_alive() && many.server_pid().is_none());
    assert!(matches!(many.run(b"", LONG), Err(SessionError::Over)));
    assert!(matches!(many.spawn(), Err(SessionError::Over)));
    assert!(matches!(many.retire(), Err(SessionError::Over)));
    assert!(matches!(single.run(b"", LONG), Err(SessionError::Over)));
    assert!(matches!(single.close(), Err(SessionError::Over)));
}

#[test]
fn an_input_can_have_every_length_up_to_the_capacity() {
    let command = command("harness", &[]);
    let mut single = forking(&command);
    let mut many = persistent(&command);
    let full = vec![b'?'; 4096];
    assert_eq!(single.run(&full, LONG).unwrap().outcome, exited(0));
    assert_eq!(many.run(&full, LONG).unwrap().outcome, Outcome::Done);
    let long = vec![b'?'; 4097];
    for error in [
        single.run(&long, LONG).unwrap_err(),
        many.run(&long, LONG).unwrap_err(),
    ] {
        assert_eq!(
            error.to_string(),
            "the input has 4097 bytes, and there is room for 4096"
        );
    }
    // It was not run, and nothing is out of step.
    assert_eq!(single.run(b"", LONG).unwrap().outcome, exited(0));
    assert_eq!(many.run(b"", LONG).unwrap().outcome, Outcome::Done);
    // Another program reads a file, which has no capacity.
    let mut main = forking(&crate::support::command("session-main", &[]));
    let run = main.run(&vec![b'?'; 1 << 16], LONG).unwrap();
    assert_eq!(run.outcome, exited(2));
}

#[test]
fn a_program_without_the_driver_has_no_persistent_mode() {
    let greeted = launch(&command("session-main", &[])).greet().unwrap();
    assert!(!greeted.has_driver());
    let error = greeted.persistent().unwrap_err();
    assert!(matches!(error, SessionError::Misuse(Misuse::NoDriver)));
    let greeted = launch(&command("harness", &[])).greet().unwrap();
    assert!(greeted.has_driver());
}

#[test]
fn a_program_without_the_runtime_is_no_session() {
    let started = Launched::start(&command("exit-code", &[]), 5, settings()).unwrap();
    let error = started.greet().unwrap_err();
    assert!(matches!(error, SessionError::ServerEnded(_)), "{error}");
    let absent = Launched::start(&command("no-such-program", &[]), 5, settings());
    assert!(matches!(absent, Err(SessionError::Start(_))));
    let mut reserved = settings();
    reserved.env = vec![("SPLICEFUZZ_STATUS_FD".into(), "1".into())];
    let error = Launched::start(&command("harness", &[]), 5, reserved).unwrap_err();
    assert_eq!(
        error.to_string(),
        "the variable SPLICEFUZZ_STATUS_FD is only for splicefuzz"
    );
}

/// @brief Reads which process the last input left.
///
/// @param session The session.
///
/// @return Its PID.
fn left<M>(session: &Session<M>) -> u32 {
    errors(session).trim().parse().unwrap()
}

// These do not count what was found: a search of another test of this process
// can find it first.

#[test]
fn what_a_persistent_child_leaves_is_ended_every_so_many_inputs() {
    let mut session = persistent(&command("harness", &[]));
    session.run(b"n", LONG).unwrap();
    let process = left(&session);
    for _ in 1..SWEEP_INTERVAL {
        assert_eq!(session.last_sweep(), None);
        session.run(b"", LONG).unwrap();
    }
    assert!(session.last_sweep().unwrap().complete);
    assert!(!exists(process));
    // And when the child ends.
    session.run(b"n", LONG).unwrap();
    let process = left(&session);
    session.retire().unwrap();
    assert!(!exists(process));
}

#[test]
fn what_a_child_for_one_input_leaves_is_ended_at_once() {
    let mut session = forking(&command("harness", &[]));
    assert_eq!(session.run(b"n", LONG).unwrap().outcome, exited(0));
    assert!(session.last_sweep().unwrap().complete);
    assert!(!exists(left(&session)));
}

#[test]
fn a_program_that_ignores_its_children_is_waited_for_all_the_same() {
    let command = command("session-main", &[]);
    let guards = fork_exec(&command).guards().unwrap().guards;
    let mut ignoring = settings();
    ignoring.env = vec![("IGNORE_CHILDREN".into(), "1".into())];
    let started = Launched::start(&command, guards, ignoring).unwrap();
    let mut session = started.greet().unwrap().forking().unwrap();
    for _ in 0..3 {
        assert_eq!(session.run(b"e\x07", LONG).unwrap().outcome, exited(7));
        // In the child the signal is what the program made of it.
        assert_eq!(session.run(b"i", LONG).unwrap().outcome, exited(30));
    }
    let mut session = forking(&command);
    assert_eq!(session.run(b"i", LONG).unwrap().outcome, exited(31));
}

#[test]
fn a_harness_that_forks_answers_once() {
    let mut session = persistent(&command("harness", &[]));
    for _ in 0..5 {
        assert_eq!(session.run(b"f", LONG).unwrap().outcome, Outcome::Done);
    }
    assert_eq!(session.run(b"", LONG).unwrap().outcome, Outcome::Done);
    session.close().unwrap();
}
