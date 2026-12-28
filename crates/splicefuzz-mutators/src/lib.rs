/*
 * @file lib.rs
 * @brief Crate root: lints, module list and re-exports.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

//! @brief How a new input is made out of an existing one.
//!
//! The mutators implement the port [`Mutator`](splicefuzz_engine::Mutator) of
//! the engine. They decide which operations to perform and draw their
//! parameters. What an operation does to the bytes is decided by
//! [`apply`](splicefuzz_core::mutation::apply), and by nothing here.
//!
//! * [`Havoc`]: a random number of random operations, one after another. It can be
//!   given a dictionary.
//!
//! Three more are pieces of a campaign and not mutators, because each needs
//! something that the port does not give:
//!
//! * [`InputToState`]: writes in an input what the target compared it with.
//! * [`splice()`]: joins the start of an input and the end of another one.
//! * [`walk`]: every small change of a kind, one at a time and none at random.
//!
//! [`stages()`] makes the stages of a campaign out of them: [`InputToState`],
//! [`Walking`], a random stage with [`Havoc`], and [`Splicing`].
//!
//! @example
//!
//! ```
//! use splicefuzz_core::mutation::apply_all;
//! use splicefuzz_core::rng::Streams;
//! use splicefuzz_engine::Mutator as _;
//! use splicefuzz_mutators::{Havoc, HavocConfig};
//!
//! let config = HavocConfig { max_len: 64, ..HavocConfig::default() };
//! let mut rng = Streams::from_seed(1).mutation;
//! let mut input = b"GET / HTTP/1.1".to_vec();
//! let mut applied = Vec::new();
//! Havoc::new(config).mutate(&mut input, &mut rng, &mut applied);
//! assert!(input.len() <= 64);
//!
//! let mut rebuilt = b"GET / HTTP/1.1".to_vec();
//! apply_all(&mut rebuilt, &applied, 64)?;
//! assert_eq!(rebuilt, input);
//! # Ok::<(), splicefuzz_core::mutation::ApplyAllError>(())
//! ```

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

mod boundary;
mod havoc;
mod input_to_state;
mod splice;
mod stages;
pub mod walk;

use core::num::NonZeroU32;

pub use havoc::{Havoc, HavocConfig};
pub use input_to_state::{ComparisonLimits, ComparisonWork, InputToState};
pub use splice::splice;
pub use stages::{Splicing, Stages, Walking, stages};

/// @brief Makes a constant that is not zero.
///
/// @param value The number.
///
/// @return The number, or 1 if it is 0.
const fn number(value: u32) -> NonZeroU32 {
    match NonZeroU32::new(value) {
        Some(value) => value,
        None => NonZeroU32::MIN,
    }
}

/// @brief Compiles the example of the README with the other examples.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct Readme;
