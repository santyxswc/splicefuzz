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

mod auxiliary;
mod landlock;
mod namespaces;

use std::num::NonZeroU32;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use splicefuzz_contract::{Limits, Processes, Program, Subject, check, comparisons};
use splicefuzz_core::comparison::Dropped;
use splicefuzz_e2e::program;
use splicefuzz_engine::{ComparisonLog, Executor};
use splicefuzz_exec::{
    Arg, Confirming, CoverageMode, ExecError, ForkExec, Forkserver, Mortal, Persistent,
    ResourceLimits, Retrying, SessionError, SessionSettings, Settings, TargetCommand, TargetGuards,
};

/// @brief How many subjects there were in this process.
static COUNT: AtomicU32 = AtomicU32::new(0);

/// @brief The limits of every executor here: the longest input of a campaign by
/// default, and the size of the capture.
const LIMITS: Limits = Limits {
    input: 1 << 20,
    diagnostics: 1 << 16,
    file_size: Some((1 << 16) + 1),
};

/// @brief The limits of the target.
///
/// @return They have the size of a file of [`LIMITS`], which is as small as it can be.
fn limited() -> ResourceLimits {
    ResourceLimits {
        file_size: LIMITS.file_size,
        ..ResourceLimits::default()
    }
}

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

/// @brief Lists the children of a process.
///
/// @param parent The process.
///
/// @return Their PIDs.
fn children(parent: u32) -> Vec<u32> {
    let text = std::fs::read_to_string(format!("/proc/{parent}/task/{parent}/children"));
    let text = text.unwrap_or_default();
    let words = text.split_whitespace();
    words.map(|pid| pid.parse().unwrap()).collect()
}

/// @brief Finds the processes that a target may have between two inputs.
///
/// @param server The process that the executor started.
///
/// @param claimed The process that the target says its child is.
///
/// @return Their PIDs as this process sees them. If the first one is a launcher, the
/// target is two processes below it, and its numbers are the ones of its namespace.
fn residents(server: Option<u32>, claimed: Option<u32>) -> Vec<u32> {
    let is_launcher = |pid: u32| {
        let arguments = std::fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
        arguments
            .split(|byte| *byte == 0)
            .any(|argument| argument == b"__splicefuzz-launcher")
    };
    let targets = match server {
        Some(server) if is_launcher(server) => {
            children(server).into_iter().flat_map(children).collect()
        }
        server => Vec::from_iter(server),
    };
    let is_claimed = |pid: &u32| {
        let text = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default();
        let line = text.lines().find_map(|line| line.strip_prefix("NSpid:"));
        let own = line.and_then(|line| line.split_whitespace().last()?.parse().ok());
        own.is_some() && own == claimed
    };
    let below = targets
        .iter()
        .copied()
        .flat_map(children)
        .filter(is_claimed);
    let below: Vec<u32> = below.collect();
    [targets, below].concat()
}

impl Resident for Forkserver {
    fn residents(&self) -> Vec<u32> {
        residents(self.server_pid(), None)
    }
}

impl Resident for Persistent {
    fn residents(&self) -> Vec<u32> {
        residents(self.server_pid(), self.claimed_pid())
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

/// @brief Describes how the battery starts a process for each input.
///
/// @param timeout The deadline.
///
/// @param coverage How the target is instrumented.
///
/// @return The settings.
fn process(timeout: Duration, coverage: CoverageMode) -> Settings {
    Settings {
        timeout,
        capture_capacity: LIMITS.diagnostics as u64,
        coverage,
        limits: limited(),
        ..Settings::default()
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
    ForkExec::new(command, process(timeout, coverage))
}

/// @brief The target says what an input reaches.
const COVERAGE: CoverageMode = CoverageMode::Guards { maximum: 1000 };

/// @brief Asks a target how many guards it has, and whether it has the comparison
/// log.
///
/// @param command The target.
///
/// @return What it says.
///
/// @retval `Err(_)` There is no answer.
fn guards(command: &TargetCommand) -> Result<TargetGuards, SessionError> {
    // A driver would take the mark for a file, but it answers before its main.
    let asked = fork_exec(command.clone(), Duration::from_secs(120), COVERAGE)?;
    Ok(asked.guards().unwrap())
}

/// @brief The settings of a target that stays alive.
///
/// @param known What it said about itself.
///
/// @return The settings.
fn settings(known: TargetGuards) -> SessionSettings {
    SessionSettings {
        startup: Duration::from_secs(120),
        input_capacity: u32::try_from(LIMITS.input).unwrap(),
        capture_capacity: LIMITS.diagnostics as u64,
        has_log: known.has_log,
        limits: limited(),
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
    let known = guards(&command)?;
    Ok(Forkserver::new(
        command,
        known.guards,
        timeout,
        settings(known),
    ))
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
    let known = guards(&command)?;
    let settings = settings(known);
    Ok(Persistent::new(
        command,
        known.guards,
        timeout,
        ITERATIONS,
        settings,
    ))
}

/// @brief Runs the battery without coverage. It has to run every case that is
/// not about it.
///
/// @param args The arguments of the target after the mark.
fn keeps_the_contract(args: Vec<Arg>) {
    let build = |command, deadline| fork_exec(command, deadline, CoverageMode::Off);
    keeps_the_contract_without_coverage(&Real::new("contract", args, build));
}

/// @brief Checks an executor whose target does not say what it reaches.
///
/// @param subject Obtains it.
fn keeps_the_contract_without_coverage(subject: &impl Subject) {
    let report = check(subject);
    println!("{report}");
    report.assert_kept();
    assert_eq!(report.ran(), 41);
    assert_eq!(
        report.skipped(),
        [
            "forgets the counts",
            "starts again after a hang",
            "repeats an input",
            "tells comparisons only if it is asked",
            "forgets the comparisons",
            "repeats the comparisons"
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

/// @brief Runs the battery on an instrumented target. It has to run every case
/// that is not about the comparisons.
///
/// @param subject The subject.
fn keeps_the_contract_with_coverage(subject: &impl Subject) {
    let report = check(subject);
    println!("{report}");
    report.assert_kept();
    assert_eq!(report.ran(), 44);
    assert_eq!(
        report.skipped(),
        [
            "tells comparisons only if it is asked",
            "forgets the comparisons",
            "repeats the comparisons"
        ]
    );
}

/// @brief Runs the battery on a target with the comparison log. It has to run every
/// case.
///
/// @param subject The subject.
fn keeps_the_contract_with_comparisons(subject: &impl Subject) {
    let report = check(subject);
    println!("{report}");
    report.assert_kept();
    assert_eq!(report.ran(), 47);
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
/// @param clean The executor with new processes.
///
/// @param timeout The deadline, also for the second time that an input hangs: a
/// longer one would be later than the contract allows.
///
/// @return The executor.
fn confirming<X: Mortal>(
    executor: X,
    clean: ForkExec,
    timeout: Duration,
) -> Confirming<Retrying<X>, ForkExec> {
    let fast = Retrying::new(executor);
    Confirming::new(fast, clean, timeout, Some(timeout))
}

#[test]
fn a_new_process_that_confirms_changes_no_answer() {
    keeps_the_contract_with_coverage(&Real::new(
        "contract-coverage",
        Vec::new(),
        |command: TargetCommand, timeout| {
            let clean = covered(command.clone(), timeout)?;
            Ok(confirming(forkserver(command, timeout)?, clean, timeout))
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
        let clean = covered(clean, timeout)?;
        Ok(confirming(persistent(command, timeout)?, clean, timeout))
    };
    keeps_the_contract_with_coverage(&Real::new("contract-harness", Vec::new(), build));
}

/// @brief Creates an executor with a process for each input and with coverage.
///
/// @param command The target.
///
/// @param timeout The deadline.
///
/// @return The executor.
///
/// @retval `Err(_)` There is no target to greet.
fn covered(command: TargetCommand, timeout: Duration) -> Result<ForkExec, ExecError> {
    fork_exec(command, timeout, COVERAGE)
}

/// @brief The same, for a harness: without the mark, which the driver would take
/// for a file.
///
/// @param command The target.
///
/// @param timeout The deadline.
///
/// @return The executor.
///
/// @retval `Err(_)` There is no target to greet.
fn covered_harness(command: TargetCommand, timeout: Duration) -> Result<ForkExec, ExecError> {
    let args = Vec::new();
    covered(TargetCommand { args, ..command }, timeout)
}

#[test]
fn a_process_for_each_input_keeps_the_contract_with_comparisons() {
    keeps_the_contract_with_comparisons(&Real::new("contract-cmp", Vec::new(), covered));
}

#[test]
fn a_child_for_each_input_keeps_the_contract_with_comparisons() {
    keeps_the_contract_with_comparisons(&Real::new("contract-cmp", Vec::new(), forkserver));
}

#[test]
fn a_child_for_many_inputs_keeps_the_contract_with_comparisons() {
    keeps_the_contract_with_comparisons(&Real::new("contract-harness-cmp", Vec::new(), persistent));
}

#[test]
fn a_new_process_that_confirms_keeps_the_contract_with_comparisons() {
    let build = |command: TargetCommand, timeout| {
        let clean = TargetCommand {
            args: Vec::new(),
            ..command.clone()
        };
        let clean = covered(clean, timeout)?;
        Ok(confirming(persistent(command, timeout)?, clean, timeout))
    };
    keeps_the_contract_with_comparisons(&Real::new("contract-harness-cmp", Vec::new(), build));
}

#[test]
fn every_executor_tells_the_same_comparisons() {
    let program = comparisons(&Real::new("contract-cmp", Vec::new(), covered));
    let served = comparisons(&Real::new("contract-cmp", Vec::new(), forkserver));
    assert_eq!(program, served);
    let name = "contract-harness-cmp";
    let started = comparisons(&Real::new(name, Vec::new(), covered_harness));
    let forked = comparisons(&Real::new(name, Vec::new(), forkserver));
    let kept = comparisons(&Real::new(name, Vec::new(), persistent));
    assert_eq!(started, forked);
    assert_eq!(started, kept);
    for (input, log) in started {
        let ComparisonLog::Read(found) = log else {
            panic!("{input}: {log:?}");
        };
        assert!(!found.list.is_empty(), "{input}");
        // A loop over the input compares more often than a place keeps.
        let only = Dropped {
            full_site: found.dropped.full_site,
            ..Dropped::default()
        };
        assert_eq!(found.dropped, only, "{input}");
    }
}
