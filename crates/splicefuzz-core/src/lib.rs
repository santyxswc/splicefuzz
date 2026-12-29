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
//! * [`rng`]: a random generator that repeats, with a stream for each consumer.
//! * [`mutation`]: changes to an input as data, and how they are applied.
//! * [`dictionary`]: words of a file format, read from a file in the form of AFL.
//! * [`lineage`]: where an input comes from, and the record that says it.
//! * [`coverage`]: what an execution reached, and whether it is new.
//! * [`comparison`]: what an execution compared.
//! * [`Fnv`]: a hash that tells whether bytes changed.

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

pub mod comparison;
pub mod coverage;
pub mod dictionary;
mod digest;
pub mod lineage;
pub mod mutation;
pub mod rng;
mod untrusted;
mod verdict;

pub use digest::Fnv;
pub use untrusted::Escaped;
pub use verdict::{Resource, Signal, Verdict};

/// @brief Compiles the examples of the README with the other examples.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct Readme;
