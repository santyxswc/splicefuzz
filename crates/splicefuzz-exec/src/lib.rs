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
//!   execution can affect the next one through the memory of the process. It
//!   can count what each input reaches in a target built with `splicefuzz cc`.
//! * [`Session`] talks to a target that stays alive, and that creates a child for
//!   each input, or for many. It is not an executor of the engine yet: `splicefuzz
//!   fuzz` does not use it.
//! * [`sanitizer_options`] builds the options that make the sanitizers report
//!   an error in a way that can be told from an ordinary exit.
//! * [`LlvmSymbolizer`] asks another process for the names of addresses.

mod coverage;
mod fork_exec;
pub mod sanitizer_options;
mod session;
mod symbolizer;

pub use coverage::{CoverageMode, GreetingError, TargetGuards};
pub use fork_exec::{Arg, ExecError, ForkExec, SanitizerPolicy, Settings, Step, TargetCommand};
pub use session::{
    Forking, Greeted, Launched, Outcome, Persisting, Run, SWEEP_INTERVAL, Session, SessionError,
    SessionSettings, Wait,
};
pub use splicefuzz_os::spawn::{CoreDumps, Protection, SpawnError, Sweep};
pub use splicefuzz_proto::channel::{End, MessageError, Misuse, Refusal, Violation};
pub use symbolizer::{LlvmSymbolizer, SymbolizerError};

/// @brief Compiles the example of the README with the other examples.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct Readme;
