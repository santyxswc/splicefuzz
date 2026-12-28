/*
 * @file lib.rs
 * @brief What a campaign reports while it runs, as JSON Lines.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

//! @brief What splicefuzz reports to other programs.
//!
//! * [`JsonLines`] is an [`EventSink`](splicefuzz_engine::EventSink) that writes
//!   one line for each event.
//! * [`json`] has the parts that the lines share with the other JSON outputs of
//!   splicefuzz, so that one thing has one form in all of them.
//!
//! * [`triage`] writes the report of a triage as JSON, and [`sarif`] writes it as
//!   SARIF 2.1.0. Its page for people is in `splicefuzz-triage`.
//!
//! The lines are described in `docs/output-directory.md`, and the reports in
//! `docs/triage.md`.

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

pub mod json;
mod lines;
pub mod sarif;
pub mod triage;

pub use lines::{JsonLines, SCHEMA};

/// @brief Compiles the example of the README with the other examples.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct Readme;
