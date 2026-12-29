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
//! * [`Forkserver`] creates a child of a target that was started once, for each
//!   input. [`Persistent`] runs many inputs in one child of a harness. Both work
//!   through a [`Session`], which talks to such a target.
//! * [`Retrying`] starts a target again when it has died. [`Confirming`] asks a
//!   new process before a crash or a timeout is believed.
//! * [`sanitizer_options`] builds the options that make the sanitizers report
//!   an error in a way that can be told from an ordinary exit.
//! * [`ResourceLimits`] says how much the target may use, and [`Runtimes`] which
//!   sanitizers it has, on which the limit on its memory depends.
//! * [`LlvmSymbolizer`] asks another process for the names of addresses.
//! * [`ForkExec::plans`] and [`Launched::plans`] say before what they will start, for an
//!   [`Auxiliary`] process that starts nothing else.
//! * All of them start what they run in a [`Sandbox`], if they are given one. They
//!   do not know whether they were.

mod comparison_log;
mod confirm;
mod coverage;
mod fork_exec;
mod limits;
pub mod sanitizer_options;
mod served;
mod session;
mod symbolizer;

pub use confirm::{
    Attempt, Candidate, Confirming, Mortal, Retrying, START_ATTEMPTS, Tally, hang_timeout,
};
pub use coverage::{CoverageMode, GreetingError, TargetGuards};
pub use fork_exec::{
    Arg, ExecError, ForkExec, Missing, SanitizerPolicy, Settings, Step, TargetCommand,
};
pub use limits::{MemoryLimit, ResourceLimits, Runtimes};
pub use served::{Forkserver, Persistent, REMEMBERED};
pub use session::{
    Forking, Greeted, Launched, Outcome, Persisting, Run, SWEEP_INTERVAL, Session, SessionError,
    SessionSettings, Wait,
};
pub use splicefuzz_os::auxiliary::{Auxiliary, AuxiliaryLost};
pub use splicefuzz_os::sandbox::{
    Denial, Hiding, Landlock, Layer, Layers, Sandbox, enter as enter_launcher,
};
pub use splicefuzz_os::spawn::{CoreDumps, LauncherLost, Plan, Protection, SpawnError, Sweep};
pub use splicefuzz_proto::channel::{End, MessageError, Misuse, Refusal, Violation};
pub use symbolizer::{LlvmSymbolizer, SymbolizerError};

/// @brief Compiles the example of the README with the other examples.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct Readme;
