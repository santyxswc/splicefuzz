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

mod campaign;
mod cc;
mod cmin;
mod comparisons;
mod dictionary;
mod doctor;
mod endings;
mod engine;
mod executors;
mod executors_hostile;
mod fuzz;
mod fuzz_hostile;
mod fuzz_refusals;
mod guided;
mod hostile;
mod input_to_state;
mod json;
mod landlock;
mod limits;
mod lineage;
mod namespaces;
mod network;
mod output;
mod refusals;
mod resume;
mod roadblock_seeds;
mod roadblocks;
mod showmap;
mod support;
mod tmin;
mod triage;
mod triage_hostile;
mod verdicts;
