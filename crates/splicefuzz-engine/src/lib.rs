/*
 * @file lib.rs
 * @brief The engine of the fuzzer, and the ports it works through.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

//! @brief The engine of the fuzzer, and the ports it works through.
//!
//! The engine decides what to run and what a result means. It knows no
//! processes and never looks at a clock: what it needs from the outside, it
//! asks for through a trait that an outer crate implements (ADR 0007).
//!
//! * [`Executor`]: the port for running a target.
//! * [`Mutator`]: the port for changing an input.
//! * [`repro()`]: runs a target once and reads its sanitizer report.
//!
//! The loop of the fuzzer does not exist yet.

#![no_std]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::unreachable,
    clippy::todo,
    clippy::unimplemented,
    clippy::as_conversions
)]

extern crate alloc;

mod executor;
mod mutator;
mod repro;

pub use executor::{Execution, Executor};
pub use mutator::Mutator;
pub use repro::{ReportOutcome, Reproduction, repro};
