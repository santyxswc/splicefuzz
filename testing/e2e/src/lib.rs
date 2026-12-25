/*
 * @file lib.rs
 * @brief What the tests share with the programs that they start.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

//! @brief What the tests share with the programs that they start.

pub mod store;

use std::path::{Path, PathBuf};

/// @brief The symbolizer that belongs to the compiler of the programs.
pub const SYMBOLIZER: &str = env!("SPLICEFUZZ_SYMBOLIZER");

/// @brief Gives the path of a test program.
///
/// @param name Its name in the table of `build.rs`.
///
/// @return The path.
#[must_use]
pub fn program(name: &str) -> PathBuf {
    Path::new(env!("SPLICEFUZZ_PROGRAMS")).join(name)
}
