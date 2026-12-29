/*
 * @file namespaces.rs
 * @brief The battery on every executor whose target is in a sandbox.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.8.0
 * @copyright Apache-2.0
 */

//! @brief The battery on every executor whose target is in a sandbox.
//!
//! These tests need a place that allows namespaces, and are skipped where nobody
//! promises one with `SPLICEFUZZ_TEST_NAMESPACES=available`. The rows are the ones that
//! the same executors keep without a sandbox: exit codes, signals, deadlines, limits
//! and what is left behind.

use std::num::NonZeroU32;
use std::time::Duration;

use splicefuzz_core::Verdict;
use splicefuzz_core::coverage::Trace;
use splicefuzz_e2e::{namespaces_are_promised as promised, program};
use splicefuzz_engine::Executor as _;
use splicefuzz_exec::{
    CoverageMode, ExecError, ForkExec, Forkserver, Layer, Layers, Persistent, Sandbox,
    SessionError, SessionSettings, Settings, TargetCommand, TargetGuards,
};

use crate::{
    COVERAGE, ITERATIONS, Real, confirming, keeps_the_contract_with_comparisons,
    keeps_the_contract_with_coverage, process, settings,
};

/// @brief Describes a sandbox with every layer.
///
/// @return The sandbox. Its launcher is the program `runner`.
pub fn sandbox() -> Sandbox {
    let layers = Layer::ALL.into_iter().fold(Layers::default(), Layers::with);
    let launcher = env!("CARGO_BIN_EXE_runner").into();
    Sandbox::new(launcher, layers, 64 << 20, Some(64))
}

/// @brief Prepares a new process for each input.
///
/// @param sandbox Where the target runs.
///
/// @param command The target.
///
/// @param timeout The deadline.
///
/// @return The executor.
///
/// @retval `Err(_)` It could not be prepared.
pub fn covered(
    sandbox: &Sandbox,
    command: TargetCommand,
    timeout: Duration,
) -> Result<ForkExec, ExecError> {
    let settings = Settings {
        sandbox: Some(sandbox.clone()),
        ..process(timeout, COVERAGE)
    };
    ForkExec::new(command, settings)
}

/// @brief Asks a target for its guards, and describes how to keep it alive.
///
/// @param sandbox Where the target runs.
///
/// @param command The target.
///
/// @param restart How many inputs a launcher lasts.
///
/// @return The guards and the settings.
///
/// @retval `Err(_)` The target did not answer.
pub fn known(
    sandbox: &Sandbox,
    command: &TargetCommand,
    restart: Option<NonZeroU32>,
) -> Result<(TargetGuards, SessionSettings), SessionError> {
    let asked = covered(sandbox, command.clone(), Duration::from_secs(120))?;
    let known = asked.guards().unwrap();
    let settings = SessionSettings {
        sandbox: Some(sandbox.clone()),
        restart,
        ..settings(known)
    };
    Ok((known, settings))
}

/// @brief Prepares a child for each input.
///
/// @param sandbox Where the target runs.
///
/// @param command The target.
///
/// @param timeout The deadline.
///
/// @return The executor.
///
/// @retval `Err(_)` The target did not say how many guards it has.
pub fn forkserver(
    sandbox: &Sandbox,
    command: TargetCommand,
    timeout: Duration,
) -> Result<Forkserver, SessionError> {
    let (known, settings) = known(sandbox, &command, None)?;
    Ok(Forkserver::new(command, known.guards, timeout, settings))
}

/// @brief Checks the contract with a new process for each input.
///
/// @param sandbox Where the target runs.
pub fn a_process_for_each_input(sandbox: &Sandbox) {
    let build = |command, timeout| covered(sandbox, command, timeout);
    keeps_the_contract_with_comparisons(&Real::new("contract-cmp", Vec::new(), build));
}

/// @brief Checks the contract with a child for each input.
///
/// @param sandbox Where the target runs.
pub fn a_child_for_each_input(sandbox: &Sandbox) {
    let build = |command, timeout| forkserver(sandbox, command, timeout);
    keeps_the_contract_with_comparisons(&Real::new("contract-cmp", Vec::new(), build));
}

/// @brief Checks the contract with a child for many inputs.
///
/// @param sandbox Where the target runs.
pub fn a_child_for_many_inputs(sandbox: &Sandbox) {
    let build = |command: TargetCommand, timeout| {
        let (known, settings) = known(sandbox, &command, None)?;
        let guards = known.guards;
        Ok::<_, SessionError>(Persistent::new(
            command, guards, timeout, ITERATIONS, settings,
        ))
    };
    let name = "contract-harness-cmp";
    keeps_the_contract_with_comparisons(&Real::new(name, Vec::new(), build));
}

/// @brief Checks the contract with a new process that confirms what a child said.
///
/// @param sandbox Where the target runs.
pub fn a_new_process_that_confirms(sandbox: &Sandbox) {
    let build = |command: TargetCommand, timeout| {
        let clean = covered(sandbox, command.clone(), timeout)?;
        let fast = forkserver(sandbox, command, timeout)?;
        Ok(confirming(fast, clean, timeout))
    };
    keeps_the_contract_with_coverage(&Real::new("contract-coverage", Vec::new(), build));
}

/// @brief Checks the contract with a target that has no instrumentation.
///
/// @param sandbox Where the target runs.
pub fn a_target_without_instrumentation(sandbox: &Sandbox) {
    let build = |command, timeout| {
        let settings = Settings {
            sandbox: Some(sandbox.clone()),
            ..process(timeout, CoverageMode::Off)
        };
        ForkExec::new(command, settings)
    };
    crate::keeps_the_contract_without_coverage(&Real::new("contract", Vec::new(), build));
}

/// @brief Counts the launchers that some inputs need.
///
/// @param sandbox Where the target runs.
///
/// @param restart How many inputs one lasts.
///
/// @param is_confined Whether the target is in the sandbox after all.
///
/// @return How many there were for 12 inputs.
pub fn launchers(sandbox: &Sandbox, restart: u32, is_confined: bool) -> usize {
    let command = TargetCommand {
        program: program("contract-harness"),
        args: Vec::new(),
    };
    let (known, mut settings) = known(sandbox, &command, NonZeroU32::new(restart)).unwrap();
    if !is_confined {
        settings.sandbox = None;
    }
    let timeout = Duration::from_secs(120);
    let mut executor = Forkserver::new(command, known.guards, timeout, settings);
    let mut seen = Vec::new();
    for _ in 0..12 {
        let execution = executor.run(b"", &mut Trace::new()).unwrap();
        assert!(matches!(execution.verdict, Verdict::Completed { .. }));
        let server = executor.server_pid().unwrap();
        if !seen.contains(&server) {
            seen.push(server);
        }
    }
    seen.len()
}

#[test]
fn a_process_for_each_input_keeps_the_contract_in_namespaces() {
    if promised() {
        a_process_for_each_input(&sandbox());
    }
}

#[test]
fn a_child_for_each_input_keeps_the_contract_in_namespaces() {
    if promised() {
        a_child_for_each_input(&sandbox());
    }
}

#[test]
fn a_child_for_many_inputs_keeps_the_contract_in_namespaces() {
    if promised() {
        a_child_for_many_inputs(&sandbox());
    }
}

#[test]
fn a_new_process_that_confirms_keeps_the_contract_in_namespaces() {
    if promised() {
        a_new_process_that_confirms(&sandbox());
    }
}

#[test]
fn a_launcher_is_replaced_after_some_inputs_in_namespaces() {
    if promised() {
        assert_eq!(launchers(&sandbox(), 5, true), 3);
        assert_eq!(launchers(&sandbox(), 12, true), 1);
        // The sweep after each input is enough without a launcher.
        assert_eq!(launchers(&sandbox(), 5, false), 1);
    }
}

#[test]
fn a_target_without_instrumentation_ends_the_same_in_namespaces() {
    if promised() {
        a_target_without_instrumentation(&sandbox());
    }
}
