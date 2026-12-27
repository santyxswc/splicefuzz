/*
 * @file lib.rs
 * @brief The use cases of splicefuzz, one function for each.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

//! @brief The use cases of splicefuzz, one function for each.
//!
//! This is what the command line calls, and what another program would. It reads
//! the files, finds the programs and starts the processes, and leaves the
//! decisions to the crates below.
//!
//! * [`cc()`]: compiles a target with the instrumentation that reports its
//!   coverage.
//! * [`fuzz()`]: runs a target on random changes of the seeds, keeps the inputs
//!   that reach new code, and saves the ones that make it crash or hang.
//! * [`lineage()`]: rebuilds one of those inputs from its seed.
//! * [`repro()`]: runs a target once on an input, says how it ended and reads
//!   the report of AddressSanitizer.
//! * [`showmap()`]: runs a target once on an input, and lists the edges of the
//!   program that it reached.
//! * [`doctor()`]: says what this host offers.
//!
//! The target is hostile (ADR 0009)
//! and this version does not confine it: run only what you would run without
//! splicefuzz, or do it in a disposable machine.
//!
//! The results can be serialized. In that form everything that the target or
//! another program chose is printable ASCII. In the fields of the types it is
//! as it came, inside types that escape it when they are displayed, except where
//! the documentation of a field warns.
//!
//! @warning All of them except [`lineage()`] and [`cc()`] make this process the one that adopts the orphans of
//! its descendants, and kill the children that splicefuzz did not start. Do not
//! start others from the same process, and [`cc()`] starts a compiler. See [`ForkExec`](splicefuzz_exec::ForkExec).

// The code that ships must not panic. The tests of the modules are compiled
// apart, and a panic is how they fail.
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects,
        clippy::unreachable,
        clippy::todo,
        clippy::unimplemented,
        clippy::as_conversions
    )
)]

pub mod cc;
pub mod doctor;
mod error;
pub mod fuzz;
pub mod lineage;
pub mod repro;
pub mod showmap;
mod target;

pub use cc::{CcOptions, Language, cc};
pub use doctor::{DoctorReport, doctor};
pub use error::{Error, ErrorClass};
pub use fuzz::{ExecutorKind, FuzzOptions, FuzzReport, ITERATIONS, StopOnSignal, Watcher, fuzz};
pub use lineage::{LineageReport, lineage, save_new};
pub use repro::{ReproOptions, ReproReport, repro};
pub use showmap::{ShowmapOptions, ShowmapReport, showmap};

pub use splicefuzz_core::coverage::Buckets;
pub use splicefuzz_core::{Escaped, Signal, Verdict};
pub use splicefuzz_engine::{
    Budget, Coverage, Event, EventSink, FindingCounts, FindingKind, ReportOutcome, Reproducibility,
    Reproduction, StopReason, StopSignal, Summary,
};
pub use splicefuzz_exec::{
    CoreDumps, CoverageMode, ExecError, GreetingError, SessionError, TargetGuards,
};
pub use splicefuzz_os::file::ReadError;
pub use splicefuzz_os::probe::signal_name;
pub use splicefuzz_store::{SavedInput, SkipReason, Skipped, Step, StoreError};
pub use splicefuzz_triage as triage;

/// @brief Compiles the examples of the README with the other examples.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct Readme;
