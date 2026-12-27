/*
 * @file support.rs
 * @brief Shortens the use of the executor.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

//! @brief Shortens the use of the executor.

use std::path::Path;
use std::time::Duration;

use splicefuzz_core::coverage::Trace;
use splicefuzz_core::{Signal, Verdict};
use splicefuzz_e2e::program;
use splicefuzz_engine::Executor as _;
use splicefuzz_exec::{Arg, CoverageMode, ExecError, ForkExec, Settings, TargetCommand};

/// @brief Deadline of a target that has to end by itself. It is far more than
/// it needs, also on a loaded machine.
pub const LONG: Duration = Duration::from_secs(120);

/// @brief Exited with this code.
///
/// @param exit_code The code.
///
/// @return The verdict.
pub fn completed(exit_code: u8) -> Verdict {
    Verdict::Completed { exit_code }
}

/// @brief Ended by this signal.
///
/// @param signal Number of the signal.
///
/// @return The verdict.
pub fn crashed(signal: u8) -> Verdict {
    let signal = Signal::new(signal).unwrap();
    Verdict::Crashed { signal }
}

/// @brief Describes a test program with literal arguments.
///
/// @param name The program.
///
/// @param args Its arguments.
///
/// @return The command.
pub fn command(name: &str, args: &[&str]) -> TargetCommand {
    TargetCommand {
        program: program(name),
        args: args.iter().map(|arg| Arg::Literal(arg.into())).collect(),
    }
}

/// @brief The default settings with a long deadline.
///
/// @return The settings.
pub fn patient() -> Settings {
    Settings {
        timeout: LONG,
        ..Settings::default()
    }
}

/// @brief Most guards that the tests accept.
pub const MAXIMUM: u32 = 1 << 20;

/// @brief Creates an executor that asks the target what an input reaches.
///
/// @param command The command.
///
/// @param settings How to run it, apart from the coverage.
///
/// @return The executor, after the greeting.
///
/// @retval `Err(_)` The target did not answer as it should.
pub fn with_coverage(command: TargetCommand, settings: Settings) -> Result<ForkExec, ExecError> {
    let coverage = CoverageMode::Guards { maximum: MAXIMUM };
    ForkExec::new(
        command,
        Settings {
            coverage,
            ..settings
        },
    )
}

/// @brief Runs an input and gives what it reached.
///
/// @param executor The executor.
///
/// @param input The input.
///
/// @return The verdict, and the count of each position.
pub fn observe(executor: &mut ForkExec, input: &[u8]) -> (Verdict, Vec<u8>) {
    let mut trace = Trace::new();
    let verdict = executor.run(input, &mut trace).unwrap().verdict;
    assert_eq!(trace.len(), executor.map_len());
    (verdict, trace.counts().to_vec())
}

/// @brief Runs a command once.
///
/// @param command The command.
///
/// @param settings How to run it.
///
/// @param input The input.
///
/// @return The verdict, and the executor with what it knows about the run.
pub fn run(command: TargetCommand, settings: Settings, input: &[u8]) -> (Verdict, ForkExec) {
    let mut executor = ForkExec::new(command, settings).unwrap();
    let execution = executor.run(input, &mut Trace::new()).unwrap();
    (execution.verdict, executor)
}

/// @brief Reads the diagnostics as text.
///
/// @param executor The executor after a run.
///
/// @return The text.
pub fn text(executor: &ForkExec) -> String {
    String::from_utf8(executor.diagnostics().to_vec()).unwrap()
}

/// @brief Tells whether a process is still there, also as a zombie.
///
/// @param pid The PID, as the target printed it.
///
/// @return Whether it is there.
pub fn exists(pid: &str) -> bool {
    Path::new("/proc").join(pid).exists()
}

/// @brief Runs a program that prints its PIDs and hangs, until they are there.
///
/// How long the program needs to print them depends on the load of the machine,
/// so the deadline grows until it is enough.
///
/// @param command The command.
///
/// @param count How many PIDs it prints.
///
/// @return The verdict and the executor of the run that printed them all.
pub fn run_until_printed(command: &TargetCommand, count: usize) -> (Verdict, ForkExec) {
    let mut timeout = Duration::from_millis(500);
    loop {
        let settings = Settings {
            timeout,
            ..Settings::default()
        };
        let (verdict, executor) = run(command.clone(), settings, b"");
        if text(&executor).split_whitespace().count() == count {
            return (verdict, executor);
        }
        assert!(timeout < LONG, "it never printed {count} PIDs");
        timeout *= 2;
    }
}
