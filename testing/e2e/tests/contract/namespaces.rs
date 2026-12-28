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
fn sandbox() -> Sandbox {
    let layers = Layer::ALL.into_iter().fold(Layers::default(), Layers::with);
    let launcher = env!("CARGO_BIN_EXE_runner").into();
    Sandbox::new(launcher, layers, 64 << 20, Some(64))
}

/// @brief Prepares a new process for each input.
///
/// @param command The target.
///
/// @param timeout The deadline.
///
/// @return The executor.
///
/// @retval `Err(_)` It could not be prepared.
fn covered(command: TargetCommand, timeout: Duration) -> Result<ForkExec, ExecError> {
    let settings = Settings {
        sandbox: Some(sandbox()),
        ..process(timeout, COVERAGE)
    };
    ForkExec::new(command, settings)
}

/// @brief Asks a target for its guards, and describes how to keep it alive.
///
/// @param command The target.
///
/// @param restart How many inputs a launcher lasts.
///
/// @return The guards and the settings.
///
/// @retval `Err(_)` The target did not answer.
fn known(
    command: &TargetCommand,
    restart: Option<NonZeroU32>,
) -> Result<(TargetGuards, SessionSettings), SessionError> {
    let asked = covered(command.clone(), Duration::from_secs(120))?;
    let known = asked.guards().unwrap();
    let settings = SessionSettings {
        sandbox: Some(sandbox()),
        restart,
        ..settings(known)
    };
    Ok((known, settings))
}

/// @brief Prepares a child for each input.
///
/// @param command The target.
///
/// @param timeout The deadline.
///
/// @return The executor.
///
/// @retval `Err(_)` The target did not say how many guards it has.
fn forkserver(command: TargetCommand, timeout: Duration) -> Result<Forkserver, SessionError> {
    let (known, settings) = known(&command, None)?;
    Ok(Forkserver::new(command, known.guards, timeout, settings))
}

/// @brief Prepares a child for many inputs.
///
/// @param command The target.
///
/// @param timeout The deadline.
///
/// @return The executor.
///
/// @retval `Err(_)` The target did not say how many guards it has.
fn persistent(command: TargetCommand, timeout: Duration) -> Result<Persistent, SessionError> {
    let (known, settings) = known(&command, None)?;
    let guards = known.guards;
    Ok(Persistent::new(
        command, guards, timeout, ITERATIONS, settings,
    ))
}

#[test]
fn a_process_for_each_input_keeps_the_contract_in_namespaces() {
    if promised() {
        keeps_the_contract_with_comparisons(&Real::new("contract-cmp", Vec::new(), covered));
    }
}

#[test]
fn a_child_for_each_input_keeps_the_contract_in_namespaces() {
    if promised() {
        keeps_the_contract_with_comparisons(&Real::new("contract-cmp", Vec::new(), forkserver));
    }
}

#[test]
fn a_child_for_many_inputs_keeps_the_contract_in_namespaces() {
    if promised() {
        let name = "contract-harness-cmp";
        keeps_the_contract_with_comparisons(&Real::new(name, Vec::new(), persistent));
    }
}

#[test]
fn a_new_process_that_confirms_keeps_the_contract_in_namespaces() {
    if promised() {
        let build = |command: TargetCommand, timeout| {
            let clean = covered(command.clone(), timeout)?;
            Ok(confirming(forkserver(command, timeout)?, clean, timeout))
        };
        keeps_the_contract_with_coverage(&Real::new("contract-coverage", Vec::new(), build));
    }
}

/// @brief Counts the launchers that some inputs need.
///
/// @param restart How many inputs one lasts.
///
/// @param has_pid_namespace Whether the target is in a PID namespace.
///
/// @return How many there were for 12 inputs.
fn launchers(restart: u32, has_pid_namespace: bool) -> usize {
    let command = TargetCommand {
        program: program("contract-harness"),
        args: Vec::new(),
    };
    let (known, mut settings) = known(&command, NonZeroU32::new(restart)).unwrap();
    if !has_pid_namespace {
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
fn a_launcher_is_replaced_after_some_inputs_in_namespaces() {
    if promised() {
        assert_eq!(launchers(5, true), 3);
        assert_eq!(launchers(12, true), 1);
        // The sweep after each input is enough without a launcher.
        assert_eq!(launchers(5, false), 1);
    }
}

#[test]
fn a_target_without_instrumentation_ends_the_same_in_namespaces() {
    if promised() {
        let build = |command, timeout| {
            let settings = Settings {
                sandbox: Some(sandbox()),
                ..process(timeout, CoverageMode::Off)
            };
            ForkExec::new(command, settings)
        };
        crate::keeps_the_contract_without_coverage(&Real::new("contract", Vec::new(), build));
    }
}
