/*
 * @file lib.rs
 * @brief Crate root: lints, module list and re-exports.
 * @author Santiago Caicedo
 * @date 2026-12-26
 * @since 0.3.0
 * @copyright Apache-2.0
 */

//! @brief What the fuzzer and the runtime inside the target share.
//!
//! The runtime is C code that is linked into the target. It and the fuzzer talk
//! through shared memory and through two pipes, and this crate has the one
//! definition of what goes through both. `docs/protocol.md` in the repository
//! describes it for people.
//!
//! * [`layout`]: names of the variables, sizes and positions of the fields.
//! * [`MapHeader`] and [`decode_greeting`]: what the runtime says about the
//!   program at the start of the coverage region.
//! * [`AddressTable`]: which module and which offset a guard belongs to.
//! * [`decode_log`]: what the target compared.
//! * [`channel`]: the messages of the two pipes, and the order in which they may
//!   come.
//! * [`c_header()`]: the same definitions as a C header.
//! * [`runtime`]: the source of the runtime.
//!
//! Everything that is decoded was written by a target that is hostile (ADR
//! 0009). The decoders take a private copy of the shared memory, believe no
//! count and no offset in it, and give typed errors.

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

mod c_header;
pub mod channel;
mod error;
mod header;
pub mod layout;
mod log;
mod read;
pub mod runtime;
mod table;

pub use c_header::c_header;
pub use error::ProtoError;
pub use header::{MapFlags, MapHeader, decode_greeting};
pub use log::decode_log;
pub use table::{AddressTable, Location, Module};

/// @brief Compiles the example of the README with the other examples.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct Readme;
