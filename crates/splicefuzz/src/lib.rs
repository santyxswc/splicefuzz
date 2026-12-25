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
//! * [`repro()`]: runs a target once on an input, says how it ended and reads
//!   the report of AddressSanitizer.
//! * [`doctor()`]: says what this host offers.
//!
//! There is no fuzzer yet. The target is hostile (ADR 0009) and this version
//! does not confine it: run only what you would run without splicefuzz, or do it
//! in a disposable machine.
//!
//! Both results can be serialized. In that form everything that the target or
//! another program chose is printable ASCII. In the fields of the types it is
//! as it came, inside types that escape it when they are displayed, except where
//! the documentation of a field warns.
//!
//! @warning Both functions make this process the one that adopts the orphans of
//! its descendants, and kill the children that splicefuzz did not start. Do not
//! start others from the same process. See [`ForkExec`](splicefuzz_exec::ForkExec).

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

pub mod doctor;
mod error;
pub mod repro;
mod target;

pub use doctor::{DoctorReport, doctor};
pub use error::{Error, ErrorClass};
pub use repro::{ReproOptions, ReproReport, repro};

pub use splicefuzz_core::{Escaped, Signal, Verdict};
pub use splicefuzz_engine::{ReportOutcome, Reproduction};
pub use splicefuzz_exec::{CoreDumps, ExecError};
pub use splicefuzz_sys::file::ReadError;
pub use splicefuzz_sys::probe::signal_name;
pub use splicefuzz_triage as triage;
