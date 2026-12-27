/*
 * @file dictionary.rs
 * @brief Reads a dictionary that somebody else may have written.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.5.0
 * @copyright Apache-2.0
 */

//! @brief Reads a dictionary that somebody else may have written.

use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};

use splicefuzz_core::Escaped;
use splicefuzz_core::dictionary::{Dictionary, DictionaryError, DictionaryLimits, parse};
use splicefuzz_os::file::{ReadError, read_regular};
use thiserror::Error;

use crate::error::SHOWN;

/// @brief Why a dictionary was not loaded.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum DictionaryLoadError {
    /// @brief The file is a link, is not a regular one, is larger than
    /// [`DictionaryLimits::max_text_len`], or cannot be read.
    #[error("cannot read the dictionary {}", Escaped::truncated(path.as_os_str().as_bytes(), SHOWN))]
    Read {
        /// @brief The file.
        path: PathBuf,
        /// @brief The reason.
        source: ReadError,
    },
    /// @brief The file is not a dictionary.
    #[error("{} is not a dictionary", Escaped::truncated(path.as_os_str().as_bytes(), SHOWN))]
    Parse {
        /// @brief The file.
        path: PathBuf,
        /// @brief The line and what is wrong with it.
        source: DictionaryError,
    },
}

/// @brief Reads a dictionary from a file, with the rules of a seed.
///
/// @param path The file. It must not be a link itself.
///
/// @param level The highest level of the entries that are kept.
///
/// @param limits How much is read and kept.
///
/// @return The tokens.
///
/// @retval `Err(DictionaryLoadError::Read { .. })` It is not a regular file within
/// the limit. Nothing waits for a FIFO.
///
/// @retval `Err(DictionaryLoadError::Parse { .. })` A line of it is wrong. No
/// part of the file is used.
///
/// @note A directory with a file for each token, which AFL++ also takes, is not
/// read.
pub fn load_dictionary(
    path: &Path,
    level: u32,
    limits: &DictionaryLimits,
) -> Result<Dictionary, DictionaryLoadError> {
    let maximum = u64::try_from(limits.max_text_len).unwrap_or(u64::MAX);
    let text = read_regular(path, maximum).map_err(|source| DictionaryLoadError::Read {
        path: path.to_owned(),
        source,
    })?;
    parse(&text, level, limits).map_err(|source| DictionaryLoadError::Parse {
        path: path.to_owned(),
        source,
    })
}
