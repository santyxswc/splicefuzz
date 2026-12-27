/*
 * @file executors.rs
 * @brief The executors of a target that stays alive, one input at a time.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.4.0
 * @copyright Apache-2.0
 */

//! @brief The executors of a target that stays alive, one input at a time.
//!
//! What they have in common with [`ForkExec`] is in the battery of the contract.

use std::num::NonZeroU32;
use std::thread::sleep;
use std::time::Duration;

use splicefuzz_core::coverage::{Buckets, Classified, Trace};
use splicefuzz_core::{Signal, Verdict};
use splicefuzz_e2e::program;
use splicefuzz_engine::{Execution, Executor, Standing};
use splicefuzz_exec::{
    Arg, Confirming, CoverageMode, ForkExec, Forkserver, Persistent, Retrying, SessionError,
    SessionSettings, Settings, TargetCommand,
};

/// @brief A deadline that no input here reaches, unless it hangs.
const LONG: Duration = Duration::from_secs(120);

/// @brief The end of an input that completes.
const DONE: Verdict = Verdict::Completed { exit_code: 0 };

/// @brief Names a target.
///
/// @param name The test program.
///
/// @param args Its arguments.
///
/// @return The command.
fn command(name: &str, args: &[&str]) -> TargetCommand {
    TargetCommand {
        program: program(name),
        args: args.iter().map(|arg| Arg::Literal(arg.into())).collect(),
    }
}

/// @brief Creates an executor with a new process for each input.
///
/// @param command The target.
///
/// @return The executor. Its target has answered.
fn clean(command: &TargetCommand) -> ForkExec {
    let settings = Settings {
        timeout: LONG,
        coverage: CoverageMode::Guards { maximum: 1 << 20 },
        ..Settings::default()
    };
    ForkExec::new(command.clone(), settings).unwrap()
}

/// @brief Creates the executor with a child for each input.
///
/// @param command The target.
///
/// @return The executor.
fn forkserver(command: &TargetCommand) -> Forkserver {
    let guards = clean(command).guards().unwrap().guards;
    Forkserver::new(command.clone(), guards, LONG, SessionSettings::default())
}

/// @brief Creates the executor with a child for many inputs.
///
/// @param command The target.
///
/// @param iterations How many.
///
/// @return The executor.
fn persistent(command: &TargetCommand, iterations: u32) -> Persistent {
    let guards = clean(command).guards().unwrap().guards;
    let iterations = NonZeroU32::new(iterations).unwrap();
    let settings = SessionSettings::default();
    Persistent::new(command.clone(), guards, LONG, iterations, settings)
}

/// @brief Runs an input.
///
/// @param executor The executor.
///
/// @param input The input.
///
/// @return The execution, and what it reached.
fn run<X: Executor>(executor: &mut X, input: &[u8]) -> (Execution, Trace<Classified>)
where
    X::Error: std::fmt::Debug,
{
    let mut trace = Trace::new();
    let execution = executor.run(input, &mut trace).unwrap();
    assert_eq!(trace.len(), executor.map_len());
    (execution, trace.classify(&Buckets::Classic))
}

/// @brief Names a signal.
///
/// @param number Its number.
///
/// @return The signal.
fn signal(number: u8) -> Signal {
    Signal::new(number).unwrap()
}

#[test]
fn an_input_has_the_same_trace_in_every_executor() {
    let inputs: [&[u8]; 6] = [b"", b"=", b"==a=b===", b"nothing", &[b'='; 300], b"\x80=="];
    let harness = command("planted-harness", &[]);
    let expected: Vec<_> = inputs.map(|input| run(&mut clean(&harness), input)).into();
    let check = |found: (Execution, Trace<Classified>), index: usize| {
        let (execution, trace) = &expected[index];
        assert_eq!(found.0.verdict, execution.verdict, "{index}");
        assert_eq!(&found.1, trace, "{index}");
    };
    // In both directions, and over the end of more than one child.
    let order: Vec<usize> = (0..6).chain((0..6).rev()).collect();
    let (mut forking, mut many) = (forkserver(&harness), persistent(&harness, 5));
    for index in order {
        check(run(&mut forking, inputs[index]), index);
        check(run(&mut many, inputs[index]), index);
    }

    // The same for a program with a main of its own.
    let own = command("magic-bytes", &[]);
    let mut forking = forkserver(&own);
    for input in [&b""[..], b"AAAAAAAA", b"F", b"FUZ"] {
        let (execution, trace) = run(&mut clean(&own), input);
        let (found, same) = run(&mut forking, input);
        assert_eq!(found.verdict, execution.verdict);
        assert_eq!(same, trace);
    }
}

#[test]
fn a_crash_of_an_earlier_input_comes_with_the_inputs_before_it() {
    // It aborts only if the process has seen the same input before.
    let harness = command("harness", &[]);
    let fast = Retrying::new(persistent(&harness, 1000));
    let mut executor = Confirming::new(fast, clean(&harness), LONG, None);
    let before: Vec<Vec<u8>> = (0..12_u8).map(|number| vec![b'x', number]).collect();
    assert_eq!(run(&mut executor, b"s").0.standing, Standing::Firm);
    for input in &before {
        assert_eq!(run(&mut executor, input).0.verdict, DONE);
    }
    assert_eq!(executor.tally().confirmations, 0);
    let (execution, _) = run(&mut executor, b"s");
    assert_eq!(execution.verdict, DONE);
    let standing = Standing::NotReproduced { signal: signal(6) };
    assert_eq!(execution.standing, standing);
    assert_eq!(executor.evidence().earlier, &before[4..]);
    assert_eq!(executor.tally().confirmations, 1);
    // The next child knows nothing of it.
    assert_eq!(run(&mut executor, b"s").0.standing, Standing::Firm);
    let (execution, _) = run(&mut executor, b"s");
    assert_eq!(execution.standing, standing);
    assert_eq!(executor.evidence().earlier, [b"s".to_vec()]);

    // One that a new process has too is an ordinary crash, with its own report.
    let (execution, _) = run(&mut executor, b"a");
    assert_eq!(execution.standing, Standing::Firm);
    let verdict = Verdict::Crashed { signal: signal(6) };
    assert_eq!(execution.verdict, verdict);
    assert_eq!(executor.tally().suspicious, 0);
}

#[test]
fn a_child_that_dies_after_its_answer_does_not_blame_the_next_input() {
    // The third input of each child is answered, and then its end comes.
    let target = command("hostile-channel", &["dies-late"]);
    let mut executor = persistent(&target, 1000);
    let late = Standing::NotReproduced { signal: signal(11) };
    for input in [&b"one"[..], b"two", b"three"] {
        assert_eq!(run(&mut executor, input).0.standing, Standing::Firm);
    }
    // It was written in the same moment as the answer.
    sleep(Duration::from_millis(200));
    let (execution, _) = run(&mut executor, b"four");
    assert_eq!((execution.verdict, execution.standing), (DONE, late));
    let earlier = [b"one".to_vec(), b"two".to_vec(), b"three".to_vec()];
    assert_eq!(executor.evidence().earlier, earlier);

    // The same through the decorators, whose verdict is of a new process.
    let fast = Retrying::new(persistent(&target, 1000));
    let mut executor = Confirming::new(fast, clean(&target), LONG, None);
    for input in [&b"one"[..], b"two", b"three"] {
        run(&mut executor, input);
    }
    sleep(Duration::from_millis(200));
    let (execution, _) = run(&mut executor, b"four");
    let verdict = Verdict::Completed { exit_code: 97 };
    assert_eq!((execution.verdict, execution.standing), (verdict, late));
    assert_eq!(executor.evidence().earlier, earlier);
}

#[test]
fn a_child_that_dies_when_it_is_told_to_end_blames_its_last_input() {
    let target = command("hostile-channel", &["dies-retired"]);
    let mut executor = persistent(&target, 3);
    for _ in 0..2 {
        assert_eq!(run(&mut executor, b"one").0.verdict, DONE);
        assert_eq!(run(&mut executor, b"two").0.verdict, DONE);
        let (execution, _) = run(&mut executor, b"three");
        let verdict = Verdict::Crashed { signal: signal(6) };
        assert_eq!(execution.verdict, verdict);
        let earlier = [b"one".to_vec(), b"two".to_vec()];
        assert_eq!(executor.evidence().earlier, earlier);
        assert_eq!(executor.claimed_pid(), None);
    }
}

#[test]
fn a_child_lives_for_as_many_inputs_as_it_may() {
    let harness = command("harness", &[]);
    let mut executor = persistent(&harness, 3);
    let mut numbers = Vec::new();
    for _ in 0..7 {
        run(&mut executor, b"p");
        // It says which input of its process this one is.
        numbers.push(String::from_utf8(executor.diagnostics().to_vec()).unwrap());
    }
    let expected = [1, 2, 3, 1, 2, 3, 1].map(|number| format!("run {number}: \n"));
    assert_eq!(numbers, expected);
}

#[test]
fn an_input_that_ends_the_forkserver_is_no_verdict() {
    let harness = command("harness", &[]);
    let mut bare = forkserver(&harness);
    let error = bare.run(b"k", &mut Trace::new()).unwrap_err();
    assert!(matches!(error, SessionError::ServerEnded(_)), "{error:?}");
    // The next input starts another one.
    assert_eq!(run(&mut bare, b"x").0.verdict, DONE);

    // A new process that gets this input waits for ever.
    let ms = Duration::from_millis;
    let fast = Retrying::new(persistent(&harness, 1000));
    let mut executor = Confirming::new(fast, clean(&harness), LONG, Some(LONG));
    executor.set_timeout(LONG);
    assert_eq!(run(&mut executor, b"x").0.verdict, DONE);
    let mut executor = Confirming::new(
        Retrying::new(persistent(&harness, 1000)),
        clean(&harness),
        ms(100),
        Some(ms(200)),
    );
    let (execution, _) = run(&mut executor, b"k");
    let expected = (Verdict::TimedOut, Standing::Firm);
    assert_eq!((execution.verdict, execution.standing), expected);
    assert_eq!(executor.tally().suspicious, 1);
    assert!(execution.elapsed >= ms(200));
    executor.stop();
    assert!(!executor.tally().left_behind);
    assert_eq!(executor.fast().executor().server_pid(), None);
}

#[test]
fn a_target_that_never_says_hello_is_given_up() {
    let target = command("hostile-channel", &["magic"]);
    for error in [
        Retrying::new(forkserver(&target))
            .run(b"", &mut Trace::new())
            .unwrap_err(),
        Retrying::new(persistent(&target, 9))
            .run(b"", &mut Trace::new())
            .unwrap_err(),
    ] {
        let SessionError::Restarts { attempts, source } = error else {
            panic!("{error:?}");
        };
        assert_eq!(attempts, 3);
        assert!(matches!(*source, SessionError::Violation(_)), "{source:?}");
    }
}
