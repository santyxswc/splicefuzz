/*
 * @file seeds.rs
 * @brief Reads a directory of seeds that somebody else may have written.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

//! @brief Reads a directory of seeds that somebody else may have written.
//!
//! A corpus is often downloaded, or restored from a cache. An entry of it can be
//! a link to a private file, a FIFO that blocks whoever opens it, or a file that
//! does not fit in memory. Such an entry is skipped with its reason, and the
//! others are used.

use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};

use splicefuzz_core::Escaped;
use splicefuzz_os::directory::{Directory, DirectoryError, FileName};
use splicefuzz_os::file::ReadError;
use thiserror::Error;

use crate::error::SHOWN;

/// @brief How much of a directory of seeds is read.
///
/// @example
///
/// ```
/// use splicefuzz_store::SeedLimits;
///
/// let limits = SeedLimits { max_input_len: 4096, ..SeedLimits::default() };
/// assert_eq!(limits.max_entries, 65_536);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SeedLimits {
    /// @brief Bytes of one seed, the maximum length of an input of the
    /// campaign. 1 MiB by default. A larger file is skipped and never cut.
    pub max_input_len: u32,
    /// @brief Entries of the directory, whatever they are. 65536 by default.
    /// More are an error: the kernel lists them in no particular order, so a
    /// part of them would not be the same part each time.
    pub max_entries: usize,
    /// @brief Bytes of all the seeds together. 256 MiB by default. A seed that
    /// does not fit in what is left is skipped, and a smaller one after it can
    /// still fit.
    pub max_total_len: u64,
}

impl Default for SeedLimits {
    /// @brief Limits for a corpus of ordinary files.
    ///
    /// @return The values given for each field.
    fn default() -> Self {
        Self {
            max_input_len: 1 << 20,
            max_entries: 1 << 16,
            max_total_len: 1 << 28,
        }
    }
}

/// @brief An input that the user gave.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Seed {
    /// @brief Name of its file. It only serves to tell people which one it is.
    pub name: FileName,
    /// @brief Its contents. They can be empty.
    pub bytes: Vec<u8>,
}

/// @brief An entry of the directory that is not used.
#[derive(Debug)]
pub struct Skipped {
    /// @brief Its name.
    pub name: FileName,
    /// @brief Why it is not used.
    pub reason: SkipReason,
}

/// @brief Why an entry of the directory is not used as a seed.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum SkipReason {
    /// @brief It is a link, it is not a regular file, it is larger than
    /// [`SeedLimits::max_input_len`], or it cannot be read.
    #[error(transparent)]
    Unusable(ReadError),
    /// @brief It does not fit in what the seeds before it left of
    /// [`SeedLimits::max_total_len`].
    #[error("with it the seeds have more than {maximum} bytes")]
    TotalTooLarge {
        /// @brief The limit.
        maximum: u64,
    },
    /// @brief Its name says that a splicefuzz was still writing it. The
    /// directory is the queue of a campaign that was killed.
    #[error("it is a temporary file")]
    Temporary,
    /// @brief It is in a directory of findings, and its name is not the one of a
    /// finding.
    #[error("its name is not the one of a saved input")]
    OtherName,
}

/// @brief What a directory of seeds has.
#[derive(Debug)]
pub struct Seeds {
    /// @brief The seeds, in the order of the bytes of their names.
    pub seeds: Vec<Seed>,
    /// @brief The entries that are not used, in the same order.
    pub skipped: Vec<Skipped>,
}

/// @brief Why a directory of seeds was not read.
#[derive(Debug, Error)]
#[error("cannot read the seeds in {}", Escaped::truncated(path.as_os_str().as_bytes(), SHOWN))]
pub struct LoadError {
    /// @brief The directory.
    pub path: PathBuf,
    /// @brief The reason.
    pub source: DirectoryError,
}

/// @brief Reads the seeds of a directory.
///
/// @param path The directory. It must not be a link itself.
///
/// @param limits How much is read.
///
/// @return The seeds and what was skipped. The order depends only on the names.
/// There can be no seeds at all: whether that is a problem is for the caller to
/// say.
///
/// @retval `Err(LoadError)` The directory cannot be opened or listed, or has
/// more than [`SeedLimits::max_entries`] entries.
///
/// @note Only files directly in the directory are read. No link is followed and
/// nothing waits for a FIFO.
pub fn load_seeds(path: &Path, limits: &SeedLimits) -> Result<Seeds, LoadError> {
    let failed = |source| LoadError {
        path: path.to_owned(),
        source,
    };
    let directory = Directory::open(path).map_err(failed)?;
    let mut seeds = Vec::new();
    let mut skipped = Vec::new();
    let mut left = limits.max_total_len;
    for name in directory.names(limits.max_entries).map_err(failed)? {
        match load_seed(&directory, &name, limits, &mut left) {
            Ok(bytes) => seeds.push(Seed { name, bytes }),
            Err(reason) => skipped.push(Skipped { name, reason }),
        }
    }
    Ok(Seeds { seeds, skipped })
}

/// @brief Reads one entry.
///
/// @param directory The directory.
///
/// @param name The entry.
///
/// @param limits How much is read.
///
/// @param left Bytes that the seeds may still take. The length of this one is
/// taken from it.
///
/// @return The contents.
///
/// @retval `Err(_)` The reason why it is skipped.
fn load_seed(
    directory: &Directory,
    name: &FileName,
    limits: &SeedLimits,
    left: &mut u64,
) -> Result<Vec<u8>, SkipReason> {
    if name.is_temporary() {
        return Err(SkipReason::Temporary);
    }
    let mut bytes = Vec::new();
    directory
        .read_file(name, limits.max_input_len.into(), &mut bytes)
        .map_err(SkipReason::Unusable)?;
    *left = u64::try_from(bytes.len())
        .ok()
        .and_then(|length| left.checked_sub(length))
        .ok_or(SkipReason::TotalTooLarge {
            maximum: limits.max_total_len,
        })?;
    Ok(bytes)
}
