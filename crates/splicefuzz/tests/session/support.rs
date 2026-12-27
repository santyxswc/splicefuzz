/*
 * @file support.rs
 * @brief Starts sessions, and looks at what they leave.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.4.0
 * @copyright Apache-2.0
 */

//! @brief Starts sessions, and looks at what they leave.

use std::path::Path;
use std::time::Duration;

use splicefuzz_core::Signal;
use splicefuzz_core::coverage::Trace;
use splicefuzz_e2e::program;
use splicefuzz_engine::Executor as _;
use splicefuzz_exec::{
    Arg, CoverageMode, End, ForkExec, Forking, Launched, Outcome, Persisting, Session,
    SessionSettings, Settings, TargetCommand,
};

/// @brief Deadline of what has to happen, also on a loaded machine.
pub const LONG: Duration = Duration::from_secs(120);

/// @brief Deadline of what never happens.
pub const SHORT: Duration = Duration::from_millis(300);

/// @brief Names a program of `testing/programs`.
///
/// @param name Its name.
///
/// @param args Its arguments. `@@` is the path of the input.
///
/// @return The command.
pub fn command(name: &str, args: &[&str]) -> TargetCommand {
    let arg = |text: &&str| match *text {
        "@@" => Arg::InputPath,
        text => Arg::Literal(text.into()),
    };
    TargetCommand {
        program: program(name),
        args: args.iter().map(arg).collect(),
    }
}

/// @brief Gives settings with a long deadline for everything but inputs.
///
/// @return The settings.
pub fn settings() -> SessionSettings {
    SessionSettings {
        startup: LONG,
        input_capacity: 4096,
        capture_capacity: 1 << 16,
        ..SessionSettings::default()
    }
}

/// @brief Prepares an executor that starts a process for each input, to compare
/// with it.
///
/// @param command The target.
///
/// @return The executor.
pub fn fork_exec(command: &TargetCommand) -> ForkExec {
    let settings = Settings {
        timeout: LONG,
        coverage: CoverageMode::Guards { maximum: 1 << 20 },
        ..Settings::default()
    };
    ForkExec::new(command.clone(), settings).unwrap()
}

/// @brief Starts a target and gives it its number of guards.
///
/// @param command The target.
///
/// @return The target, which has not said hello.
pub fn launch(command: &TargetCommand) -> Launched {
    let guards = fork_exec(command).guards().unwrap().guards;
    Launched::start(command, guards, settings()).unwrap()
}

/// @brief Starts a session with a child for each input.
///
/// @param command The target.
///
/// @return The session.
pub fn forking(command: &TargetCommand) -> Session<Forking> {
    launch(command).greet().unwrap().forking().unwrap()
}

/// @brief Starts a session with a persistent child.
///
/// @param command The target.
///
/// @return The session, with a child.
pub fn persistent(command: &TargetCommand) -> Session<Persisting> {
    let mut session = launch(command).greet().unwrap().persistent().unwrap();
    session.spawn().unwrap();
    session
}

/// @brief Gives the counts of the last input.
///
/// @param session The session.
///
/// @return The counts.
pub fn counts<M>(session: &mut Session<M>) -> Vec<u8> {
    let mut trace = Trace::new();
    session.collect(&mut trace).unwrap();
    trace.counts().to_vec()
}

/// @brief Gives the counts of an input in a process of its own.
///
/// @param executor The executor.
///
/// @param input The input.
///
/// @return The counts.
pub fn reference(executor: &mut ForkExec, input: &[u8]) -> Vec<u8> {
    let mut trace = Trace::new();
    executor.run(input, &mut trace).unwrap();
    trace.counts().to_vec()
}

/// @brief Reads the standard error of the last input as text.
///
/// @param session The session.
///
/// @return The text.
pub fn errors<M>(session: &Session<M>) -> String {
    String::from_utf8(session.diagnostics().unwrap()).unwrap()
}

/// @brief The outcome of a child that exited.
///
/// @param code Its exit code.
///
/// @return The outcome.
pub fn exited(code: u8) -> Outcome {
    Outcome::Ended(End::Code(code))
}

/// @brief The end of a child that a signal ended.
///
/// @param number The number of the signal.
///
/// @return The end.
pub fn killed(number: u8) -> End {
    End::Signal(Signal::new(number).unwrap())
}

/// @brief Tells whether a process exists, also if nobody has reaped it.
///
/// @param pid Its number.
///
/// @return Whether it does.
pub fn exists(pid: u32) -> bool {
    Path::new(&format!("/proc/{pid}")).exists()
}

/// @brief Kills a process like somebody from outside.
///
/// The caller owns it: it is a target that this test started.
///
/// @param pid The process.
pub fn kill(pid: u32) {
    assert!(pid > 1);
    // The shell is started like a target, because this process adopts every
    // child that it does not know.
    let shell = TargetCommand {
        program: "/bin/sh".into(),
        args: vec![
            Arg::Literal("-c".into()),
            Arg::Literal(format!("kill -KILL {pid}").into()),
        ],
    };
    let settings = Settings {
        timeout: LONG,
        ..Settings::default()
    };
    let mut executor = ForkExec::new(shell, settings).unwrap();
    let ended = executor.run(b"", &mut Trace::new()).unwrap();
    assert_eq!(
        ended.verdict,
        splicefuzz_core::Verdict::Completed { exit_code: 0 }
    );
}
