/*
 * @file lib.rs
 * @brief Executors: the ways in which the fuzzer runs a target.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

//! @brief Executors: the ways in which the fuzzer runs a target.
//!
//! * [`ForkExec`] starts a new process for each input. It is slow, and no
//!   execution can affect the next one through the memory of the process.
//! * [`sanitizer_options`] builds the options that make the sanitizers report
//!   an error in a way that can be told from an ordinary exit.

mod fork_exec;
pub mod sanitizer_options;

pub use fork_exec::{Arg, ExecError, ForkExec, SanitizerPolicy, Settings, Step, TargetCommand};
pub use splicefuzz_sys::spawn::{CoreDumps, Protection, SpawnError, Sweep};
