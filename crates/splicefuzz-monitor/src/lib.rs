/*
 * @file lib.rs
 * @brief What a campaign reports while it runs, as JSON Lines.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

//! @brief What a campaign reports while it runs, as JSON Lines.
//!
//! * [`JsonLines`] is an [`EventSink`](splicefuzz_engine::EventSink) that writes
//!   one line for each event.
//! * [`json`] has the parts that the lines share with the other JSON outputs of
//!   splicefuzz, so that one thing has one form in all of them.
//!
//! The lines are described in `docs/output-directory.md`.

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

pub use lines::{JsonLines, SCHEMA};

/// @brief Compiles the example of the README with the other examples.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct Readme;
