/*
 * @file corpus.rs
 * @brief Writes a directory that has inputs and nothing else.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.5.0
 * @copyright Apache-2.0
 */

//! @brief Writes a directory that has inputs and nothing else.

use std::collections::BTreeSet;
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};

use splicefuzz_core::Escaped;
use splicefuzz_os::directory::{Directory, DirectoryError, FileName};
use thiserror::Error;

use crate::error::SHOWN;
use crate::output::create_empty;
use crate::{Seed, StoreError};

/// @brief Longest name that is taken over from an input, in bytes.
const MAX_NAME: usize = 128;

/// @brief A new directory for inputs, such as the few that a corpus was reduced to.
///
/// Whoever reads a directory of seeds uses every file in it, so there is nothing else
/// in it: no version, and no list of where the inputs come from.
#[derive(Debug)]
pub struct CorpusDirectory {
    /// @brief Where it is.
    path: PathBuf,
    /// @brief The directory.
    directory: Directory,
}

/// @brief Why an input was not written.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum CorpusError {
    /// @brief The file was not created.
    #[error(
        "cannot write {name} in {}",
        Escaped::truncated(path.as_os_str().as_bytes(), SHOWN)
    )]
    Write {
        /// @brief The directory.
        path: PathBuf,
        /// @brief The file.
        name: FileName,
        /// @brief The reason.
        source: DirectoryError,
    },
    /// @brief The system cannot say that the files are on the disk.
    #[error(
        "cannot write {} to the disk",
        Escaped::truncated(path.as_os_str().as_bytes(), SHOWN)
    )]
    Sync {
        /// @brief The directory.
        path: PathBuf,
        /// @brief The reason.
        source: DirectoryError,
    },
}

impl CorpusDirectory {
    /// @brief Creates the directory.
    ///
    /// @param path The directory. It must not exist, or be empty. An empty one keeps
    /// its permissions, and a new one is only for this user.
    ///
    /// @return The directory. It is empty.
    ///
    /// @retval `Err(StoreError::NotEmpty { .. })` It has something in it.
    ///
    /// @retval `Err(StoreError::Directory { .. })` The path is a link or a file, or it
    /// cannot be created.
    pub fn create(path: &Path) -> Result<Self, StoreError> {
        Ok(Self {
            path: path.to_owned(),
            directory: create_empty(path)?,
        })
    }

    /// @brief Writes inputs.
    ///
    /// Each file is created whole or not at all. When all of them are there the file
    /// system is synced once. If this is killed in the middle, a part of them is there,
    /// and nothing in the directory says so.
    ///
    /// @param inputs The inputs. Their names can come from somebody else.
    ///
    /// @return The name of each file, in the same order. It is the one of the input if
    /// [`is_plain`] says so and no input before it has the same one, and otherwise
    /// `renamed-` and a number of six digits or more.
    ///
    /// @retval `Err(_)` A file was not written, or may not be on the disk. The ones
    /// before it stay.
    pub fn write(&self, inputs: &[&Seed]) -> Result<Vec<FileName>, CorpusError> {
        let names = names(inputs);
        for (name, input) in names.iter().zip(inputs) {
            self.directory
                .create_file_unsynced(name, &input.bytes)
                .map_err(|source| CorpusError::Write {
                    path: self.path.clone(),
                    name: name.clone(),
                    source,
                })?;
        }
        self.directory
            .sync_file_system()
            .map_err(|source| CorpusError::Sync {
                path: self.path.clone(),
                source,
            })?;
        Ok(names)
    }
}

/// @brief Names the files of inputs.
///
/// @param inputs The inputs.
///
/// @return A name for each one, all different.
fn names(inputs: &[&Seed]) -> Vec<FileName> {
    let mut taken: BTreeSet<&[u8]> = BTreeSet::new();
    let own: Vec<bool> = inputs
        .iter()
        .map(|input| is_plain(&input.name) && taken.insert(input.name.as_bytes()))
        .collect();
    let mut numbered = (0_u64..)
        .filter_map(|number| FileName::new(format!("renamed-{number:06}").as_bytes()).ok())
        .filter(|name| !taken.contains(name.as_bytes()));
    inputs
        .iter()
        .zip(own)
        .map(|(input, own)| {
            let other = if own { None } else { numbered.next() };
            other.unwrap_or_else(|| input.name.clone())
        })
        .collect()
}

/// @brief Tells whether a name means nothing to a terminal, a shell or a program that
/// gets it as an argument.
///
/// @param name The name.
///
/// @return Whether it has at most 128 bytes, starts with a letter or a digit of ASCII,
/// and has only those and `.`, `_`, `-`, `+`, `,`, `:`, `=` and `@`. The names of a
/// queue and of a finding are such names.
#[must_use]
pub fn is_plain(name: &FileName) -> bool {
    let bytes = name.as_bytes();
    let is_allowed = |byte: &u8| byte.is_ascii_alphanumeric() || b"._-+,:=@".contains(byte);
    bytes.len() <= MAX_NAME
        && bytes.first().is_some_and(u8::is_ascii_alphanumeric)
        && bytes.iter().all(is_allowed)
}
