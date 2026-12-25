/*
 * @file main.rs
 * @brief Runs the real program against the compiled test programs.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

//! @brief Runs the real program against the compiled test programs.
//!
//! These tests start processes with the standard library, so no supervisor may
//! exist in the same process: its sweep would kill them. The tests that use one
//! are in `testing/e2e`.
//!
//! Every crash is run with `--no-core`. A container shares the setting for core
//! dumps with its host, and the host would store them.

mod doctor;
mod hostile;
mod json;
mod network;
mod output;
mod refusals;
mod support;
mod verdicts;
