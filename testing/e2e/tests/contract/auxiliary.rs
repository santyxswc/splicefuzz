/*
 * @file auxiliary.rs
 * @brief The battery on every executor whose target another process starts.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.8.0
 * @copyright Apache-2.0
 */

//! @brief The battery on every executor whose target another process starts.
//!
//! An executor cannot see the difference, so the rows are the ones of `namespaces.rs`.
//! They include a target that hangs, which the auxiliary process has to end in time. The
//! process of this test is not confined here: that lasts, and is tested with the command.

use std::time::Duration;

use splicefuzz_e2e::namespaces_are_promised;
use splicefuzz_exec::{
    Auxiliary, CoverageMode, ExecError, ForkExec, Launched, Persistent, Sandbox, SessionError,
    SessionSettings, Settings, TargetCommand,
};

use crate::namespaces::{covered, forkserver, known};
use crate::{
    COVERAGE, ITERATIONS, Real, confirming, keeps_the_contract_with_comparisons,
    keeps_the_contract_with_coverage, limited, process,
};

/// @brief Creates the process that starts a target.
///
/// @param sandbox Where the target runs.
///
/// @param command The target.
///
/// @param coverage How it is instrumented.
///
/// @return The same sandbox, in the hands of that process.
///
/// @retval `Err(_)` The process or the target cannot be started.
fn through(
    sandbox: &Sandbox,
    command: &TargetCommand,
    coverage: CoverageMode,
) -> Result<Sandbox, ExecError> {
    let mut plans = ForkExec::plans(command, &process(Duration::MAX, coverage))?;
    let session = SessionSettings {
        limits: limited(),
        ..SessionSettings::default()
    };
    plans.extend(Launched::plans(command, &session)?);
    let auxiliary = Auxiliary::start(sandbox, plans, None).map_err(|source| ExecError::Start {
        program: command.program.clone(),
        source,
    })?;
    Ok(sandbox.clone().started_by(auxiliary))
}

/// @brief Checks the contract of a process for each input.
///
/// @param sandbox Where the target runs.
fn a_process_for_each_input(sandbox: &Sandbox) {
    let build = |command, timeout| {
        let sandbox = through(sandbox, &command, COVERAGE)?;
        covered(&sandbox, command, timeout)
    };
    keeps_the_contract_with_comparisons(&Real::new("contract-cmp", Vec::new(), build));
}

/// @brief Checks the contract of a child for each input.
///
/// @param sandbox Where the target runs.
fn a_child_for_each_input(sandbox: &Sandbox) {
    let build = |command, timeout| {
        let sandbox = through(sandbox, &command, COVERAGE)?;
        forkserver(&sandbox, command, timeout)
    };
    keeps_the_contract_with_comparisons(&Real::new("contract-cmp", Vec::new(), build));
}

/// @brief Checks the contract of a child for many inputs.
///
/// @param sandbox Where the target runs.
fn a_child_for_many_inputs(sandbox: &Sandbox) {
    let build = |command: TargetCommand, timeout| {
        let sandbox = through(sandbox, &command, COVERAGE)?;
        let (known, settings) = known(&sandbox, &command, None)?;
        let guards = known.guards;
        Ok::<_, SessionError>(Persistent::new(
            command, guards, timeout, ITERATIONS, settings,
        ))
    };
    let name = "contract-harness-cmp";
    keeps_the_contract_with_comparisons(&Real::new(name, Vec::new(), build));
}

/// @brief Checks the contract of a new process that confirms what a child said. Both are
/// alive at once.
///
/// @param sandbox Where the target runs.
fn a_new_process_that_confirms(sandbox: &Sandbox) {
    let build = |command: TargetCommand, timeout| {
        let sandbox = through(sandbox, &command, COVERAGE)?;
        let clean = covered(&sandbox, command.clone(), timeout)?;
        let fast = forkserver(&sandbox, command, timeout)?;
        Ok(confirming(fast, clean, timeout))
    };
    keeps_the_contract_with_coverage(&Real::new("contract-coverage", Vec::new(), build));
}

/// @brief Checks the contract of a target without instrumentation.
///
/// @param sandbox Where the target runs.
fn a_target_without_instrumentation(sandbox: &Sandbox) {
    let build = |command: TargetCommand, timeout| {
        let settings = Settings {
            sandbox: Some(through(sandbox, &command, CoverageMode::Off)?),
            ..process(timeout, CoverageMode::Off)
        };
        ForkExec::new(command, settings)
    };
    crate::keeps_the_contract_without_coverage(&Real::new("contract", Vec::new(), build));
}

#[test]
fn a_process_for_each_input_keeps_the_contract_through_an_auxiliary_process() {
    if let Some(sandbox) = crate::landlock::sandbox() {
        a_process_for_each_input(&sandbox);
    }
}

#[test]
fn a_child_for_each_input_keeps_the_contract_through_an_auxiliary_process() {
    if let Some(sandbox) = crate::landlock::sandbox() {
        a_child_for_each_input(&sandbox);
    }
}

#[test]
fn a_child_for_many_inputs_keeps_the_contract_through_an_auxiliary_process() {
    if let Some(sandbox) = crate::landlock::sandbox() {
        a_child_for_many_inputs(&sandbox);
    }
}

#[test]
fn a_new_process_that_confirms_keeps_the_contract_through_an_auxiliary_process() {
    if let Some(sandbox) = crate::landlock::sandbox() {
        a_new_process_that_confirms(&sandbox);
    }
}

#[test]
fn a_target_without_instrumentation_keeps_the_contract_through_an_auxiliary_process() {
    if let Some(sandbox) = crate::landlock::sandbox() {
        a_target_without_instrumentation(&sandbox);
    }
}

#[test]
fn a_process_for_each_input_keeps_it_through_an_auxiliary_process_in_namespaces() {
    if namespaces_are_promised() {
        a_process_for_each_input(&crate::namespaces::sandbox());
    }
}

#[test]
fn a_child_for_each_input_keeps_it_through_an_auxiliary_process_in_namespaces() {
    if namespaces_are_promised() {
        a_child_for_each_input(&crate::namespaces::sandbox());
    }
}

#[test]
fn a_child_for_many_inputs_keeps_it_through_an_auxiliary_process_in_namespaces() {
    if namespaces_are_promised() {
        a_child_for_many_inputs(&crate::namespaces::sandbox());
    }
}

#[test]
fn a_new_process_that_confirms_keeps_it_through_an_auxiliary_process_in_namespaces() {
    if namespaces_are_promised() {
        a_new_process_that_confirms(&crate::namespaces::sandbox());
    }
}

#[test]
fn a_target_without_instrumentation_keeps_it_through_an_auxiliary_process_in_namespaces() {
    if namespaces_are_promised() {
        a_target_without_instrumentation(&crate::namespaces::sandbox());
    }
}
