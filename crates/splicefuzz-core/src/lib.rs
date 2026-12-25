/*
 * @file lib.rs
 * @brief Crate root: lints, module list and re-exports.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

//! @brief Domain types of the splicefuzz fuzzer.
//!
//! The crate does not know processes, files or clocks: it has no dependencies
//! and does not use the standard library. What it says about an execution, it
//! says with values that somebody else observed.
//!
//! * [`Verdict`]: what one execution of the target ended as.
//! * [`Escaped`]: bytes that the target controls, made safe to print.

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

mod untrusted;
mod verdict;

pub use untrusted::Escaped;
pub use verdict::{Signal, Verdict};
