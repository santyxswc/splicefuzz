/*
 * @file main.rs
 * @brief The battery on every executor that has a target.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

//! @brief The battery on every executor that has a target.
//!
//! The deliberately wrong executor with processes is in `leaky_executor`. It is
//! another program because the sweep of these executors would kill its processes.

use std::num::NonZeroU32;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use splicefuzz_contract::{Limits, Processes, Program, Subject, check};
use splicefuzz_e2e::program;
use splicefuzz_engine::Executor;
use splicefuzz_exec::{
    Arg, Confirming, CoverageMode, ExecError, ForkExec, Forkserver, Mortal, Persistent, Retrying,
    SessionError, SessionSettings, Settings, TargetCommand,
};

/// @brief How many subjects there were in this process.
static COUNT: AtomicU32 = AtomicU32::new(0);

/// @brief The limits of every executor here: the longest input of a campaign by
/// default, and the size of the capture.
const LIMITS: Limits = Limits {
    input: 1 << 20,
    diagnostics: 1 << 16,
};

/// @brief Inputs of a persistent child. The battery needs several of them.
const ITERATIONS: NonZeroU32 = NonZeroU32::new(7).unwrap();

/// @brief Creates the executors of one kind.
///
/// @tparam B Creates one for a target.
struct Real<B> {
    /// @brief The start of its clock.
    start: Instant,
    /// @brief The argument that its processes have.
    mark: String,
    /// @brief The program of the contract.
    name: &'static str,
    /// @brief The arguments after the mark.
    args: Vec<Arg>,
    /// @brief Creates an executor with a deadline.
    build: B,
}

/// @brief An executor, and which of its processes stay alive.
trait Resident: Executor {
    /// @brief Lists them.
    ///
    /// @return Their PIDs.
    fn residents(&self) -> Vec<u32> {
        Vec::new()
    }
}

impl Resident for ForkExec {}

impl Resident for Forkserver {
    fn residents(&self) -> Vec<u32> {
        self.server_pid().into_iter().collect()
    }
}

impl Resident for Persistent {
    fn residents(&self) -> Vec<u32> {
        let both = [self.server_pid(), self.claimed_pid()];
        both.into_iter().flatten().collect()
    }
}

impl<X: Mortal + Resident> Resident for Confirming<Retrying<X>, ForkExec> {
    fn residents(&self) -> Vec<u32> {
        self.fast().executor().residents()
    }
}

impl<B> Real<B> {
    /// @brief Creates a subject with a mark of its own.
    ///
    /// @param name The program of the contract.
    ///
    /// @param args The arguments of the target after the mark.
    ///
    /// @param build Creates an executor.
    ///
    /// @return The subject.
    fn new(name: &'static str, args: Vec<Arg>, build: B) -> Self {
        let number = COUNT.fetch_add(1, Ordering::Relaxed);
        Self {
            start: Instant::now(),
            mark: format!("contract-{}-{number}", std::process::id()),
            name,
            args,
            build,
        }
    }
}

impl<X, B> Subject for Real<B>
where
    X: Resident,
    B: Fn(TargetCommand, Duration) -> Result<X, X::Error>,
{
    type Executor = X;

    /// @brief Creates an executor.
    ///
    /// @param wanted What it runs.
    ///
    /// @param deadline How long an execution may take.
    ///
    /// @return The executor.
    ///
    /// @retval `Err(_)` This process cannot supervise others, or there is no
    /// target to greet.
    fn executor(&self, wanted: Program, deadline: Duration) -> Result<X, X::Error> {
        let mut args = vec![Arg::Literal(self.mark.clone().into())];
        args.extend_from_slice(&self.args);
        let program = program(match wanted {
            Program::Contract => self.name,
            Program::Missing => "missing",
        });
        (self.build)(TargetCommand { program, args }, deadline)
    }

    /// @brief Gives the limits.
    ///
    /// @return [`LIMITS`].
    fn limits(&self) -> Limits {
        LIMITS
    }

    /// @brief Tells how its processes are marked.
    ///
    /// @return The mark.
    fn processes(&self) -> Processes {
        Processes::Marked(self.mark.clone())
    }

    /// @brief Tells which ones stay alive.
    ///
    /// @param executor The executor.
    ///
    /// @return Their PIDs.
    fn residents(&self, executor: &X) -> Vec<u32> {
        executor.residents()
    }

    /// @brief Reads the clock.
    ///
    /// @return The time since the subject was created.
    fn now(&self) -> Duration {
        self.start.elapsed()
    }
}

/// @brief Creates an executor with a process for each input.
///
/// @param command The target.
///
/// @param timeout The deadline.
///
/// @param coverage Whether the target says what an input reaches.
///
/// @return The executor.
///
/// @retval `Err(_)` There is no target to greet.
fn fork_exec(
    command: TargetCommand,
    timeout: Duration,
    coverage: CoverageMode,
) -> Result<ForkExec, ExecError> {
    let settings = Settings {
        timeout,
        capture_capacity: LIMITS.diagnostics as u64,
        coverage,
        ..Settings::default()
    };
    ForkExec::new(command, settings)
}

/// @brief The target says what an input reaches.
const COVERAGE: CoverageMode = CoverageMode::Guards { maximum: 1000 };

/// @brief Asks a target how many guards it has.
///
/// @param command The target.
///
/// @return The number.
///
/// @retval `Err(_)` There is no answer.
fn guards(command: &TargetCommand) -> Result<u32, SessionError> {
    // A driver would take the mark for a file, but it answers before its main.
    let asked = fork_exec(command.clone(), Duration::from_secs(120), COVERAGE)?;
    Ok(asked.guards().unwrap().guards)
}

/// @brief The settings of a target that stays alive.
///
/// @return The settings.
fn settings() -> SessionSettings {
    SessionSettings {
        startup: Duration::from_secs(120),
        input_capacity: u32::try_from(LIMITS.input).unwrap(),
        capture_capacity: LIMITS.diagnostics as u64,
        ..SessionSettings::default()
    }
}

/// @brief Creates an executor with a child for each input.
///
/// @param command The target.
///
/// @param timeout The deadline.
///
/// @return The executor.
///
/// @retval `Err(_)` There is no target to greet.
fn forkserver(command: TargetCommand, timeout: Duration) -> Result<Forkserver, SessionError> {
    let guards = guards(&command)?;
    Ok(Forkserver::new(command, guards, timeout, settings()))
}

/// @brief Creates an executor with a child for many inputs.
///
/// @param command The target.
///
/// @param timeout The deadline.
///
/// @return The executor.
///
/// @retval `Err(_)` There is no target to greet.
fn persistent(command: TargetCommand, timeout: Duration) -> Result<Persistent, SessionError> {
    let guards = guards(&command)?;
    let settings = settings();
    Ok(Persistent::new(
        command, guards, timeout, ITERATIONS, settings,
    ))
}

/// @brief Runs the battery without coverage. It has to run every case that is
/// not about it.
///
/// @param args The arguments of the target after the mark.
fn keeps_the_contract(args: Vec<Arg>) {
    let build = |command, deadline| fork_exec(command, deadline, CoverageMode::Off);
    let report = check(&Real::new("contract", args, build));
    println!("{report}");
    report.assert_kept();
    assert_eq!(report.ran(), 39);
    assert_eq!(
        report.skipped(),
        [
            "forgets the counts",
            "starts again after a hang",
            "repeats an input"
        ]
    );
}

#[test]
fn a_process_for_each_input_keeps_the_contract_with_standard_input() {
    keeps_the_contract(Vec::new());
}

#[test]
fn a_process_for_each_input_keeps_the_contract_with_a_path() {
    keeps_the_contract(vec![Arg::InputPath]);
}

/// @brief Runs the battery on an instrumented target. It has to run every case.
///
/// @param subject The subject.
fn keeps_the_contract_with_coverage(subject: &impl Subject) {
    let report = check(subject);
    println!("{report}");
    report.assert_kept();
    assert_eq!(report.ran(), 42);
    assert_eq!(report.skipped(), [""; 0]);
}

#[test]
fn the_counts_keep_the_contract() {
    let build = |command, deadline| fork_exec(command, deadline, COVERAGE);
    for args in [Vec::new(), vec![Arg::InputPath]] {
        keeps_the_contract_with_coverage(&Real::new("contract-coverage", args, build));
    }
}

#[test]
fn a_child_for_each_input_keeps_the_contract_with_standard_input() {
    keeps_the_contract_with_coverage(&Real::new("contract-coverage", Vec::new(), forkserver));
}

#[test]
fn a_child_for_each_input_keeps_the_contract_with_a_path() {
    let args = vec![Arg::InputPath];
    keeps_the_contract_with_coverage(&Real::new("contract-coverage", args, forkserver));
}

#[test]
fn a_child_for_each_input_keeps_the_contract_with_a_harness() {
    keeps_the_contract_with_coverage(&Real::new("contract-harness", Vec::new(), forkserver));
}

#[test]
fn a_child_for_many_inputs_keeps_the_contract() {
    keeps_the_contract_with_coverage(&Real::new("contract-harness", Vec::new(), persistent));
}

/// @brief Puts the decorators of a campaign around an executor.
///
/// @param executor The executor.
///
/// @param clean The target for new processes.
///
/// @param timeout The deadline, also for the second time that an input hangs: a
/// longer one would be later than the contract allows.
///
/// @return The executor.
///
/// @retval `Err(_)` There is no target to greet.
fn confirming<X: Mortal>(
    executor: X,
    clean: TargetCommand,
    timeout: Duration,
) -> Result<Confirming<Retrying<X>, ForkExec>, SessionError> {
    let clean = fork_exec(clean, timeout, COVERAGE)?;
    let fast = Retrying::new(executor);
    Ok(Confirming::new(fast, clean, timeout, Some(timeout)))
}

#[test]
fn a_new_process_that_confirms_changes_no_answer() {
    keeps_the_contract_with_coverage(&Real::new(
        "contract-coverage",
        Vec::new(),
        |command: TargetCommand, timeout| {
            confirming(forkserver(command.clone(), timeout)?, command, timeout)
        },
    ));
}

#[test]
fn a_new_process_that_confirms_a_harness_changes_no_answer() {
    let build = |command: TargetCommand, timeout| {
        // Without the mark, which the driver would take for a file.
        let clean = TargetCommand {
            args: Vec::new(),
            ..command.clone()
        };
        confirming(persistent(command, timeout)?, clean, timeout)
    };
    keeps_the_contract_with_coverage(&Real::new("contract-harness", Vec::new(), build));
}
