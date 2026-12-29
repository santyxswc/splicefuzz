/*
 * @file landlock.rs
 * @brief The battery on every executor whose target has only Landlock.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.8.0
 * @copyright Apache-2.0
 */

//! @brief The battery on every executor whose target has only Landlock.
//!
//! This is what a place that denies namespaces gives, and needs none itself. The rows
//! are the ones of `namespaces.rs`.

use splicefuzz_e2e::landlock;
use splicefuzz_exec::{Layer, Layers, Sandbox};

use crate::namespaces::{
    a_child_for_each_input, a_child_for_many_inputs, a_new_process_that_confirms,
    a_process_for_each_input, a_target_without_instrumentation, launchers,
};

/// @brief Describes a sandbox with one layer.
///
/// @return The sandbox. Its launcher is the program `runner`. `None` where this kernel
/// has no Landlock.
pub fn sandbox() -> Option<Sandbox> {
    landlock()?;
    let layers = Layers::default().with(Layer::Landlock);
    let launcher = env!("CARGO_BIN_EXE_runner").into();
    Some(Sandbox::new(launcher, layers, 64 << 20, Some(64)))
}

#[test]
fn a_process_for_each_input_keeps_the_contract_with_landlock_alone() {
    if let Some(sandbox) = sandbox() {
        a_process_for_each_input(&sandbox);
    }
}

#[test]
fn a_child_for_each_input_keeps_the_contract_with_landlock_alone() {
    if let Some(sandbox) = sandbox() {
        a_child_for_each_input(&sandbox);
    }
}

#[test]
fn a_child_for_many_inputs_keeps_the_contract_with_landlock_alone() {
    if let Some(sandbox) = sandbox() {
        a_child_for_many_inputs(&sandbox);
    }
}

#[test]
fn a_new_process_that_confirms_keeps_the_contract_with_landlock_alone() {
    if let Some(sandbox) = sandbox() {
        a_new_process_that_confirms(&sandbox);
    }
}

#[test]
fn a_target_without_instrumentation_ends_the_same_with_landlock_alone() {
    if let Some(sandbox) = sandbox() {
        a_target_without_instrumentation(&sandbox);
    }
}

#[test]
fn a_target_gets_another_temporary_directory_after_some_inputs() {
    if let Some(sandbox) = sandbox() {
        assert_eq!(launchers(&sandbox, 5, true), 3);
        assert_eq!(launchers(&sandbox, 12, true), 1);
    }
}
