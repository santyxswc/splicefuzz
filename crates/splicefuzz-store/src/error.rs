/*
 * @file error.rs
 * @brief Why an output directory could not be written or read.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

//! @brief Why an output directory could not be written or read.

use std::io;
use std::os::unix::ffi::OsStrExt as _;
use std::path::PathBuf;

use splicefuzz_core::Escaped;
use splicefuzz_core::lineage::{DecodeError, EntryId};
use splicefuzz_core::mutation::ApplyAllError;
use splicefuzz_os::directory::DirectoryError;
use splicefuzz_os::file::ReadError;
use thiserror::Error;

use crate::layout::{SavedInput, StoredFile};

/// @brief Longest path, in bytes, that a message repeats.
pub(crate) const SHOWN: usize = 4096;

/// @brief Why an output directory could not be written or read.
///
/// The messages escape every path of the user. The other names in them were
/// made by this crate, so they are safe to print.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum StoreError {
    /// @brief The output directory cannot be created, opened or listed. A link
    /// and a file are refused here.
    #[error("cannot use {} as an output directory", Escaped::truncated(path.as_os_str().as_bytes(), SHOWN))]
    Directory {
        /// @brief The directory.
        path: PathBuf,
        /// @brief The reason.
        source: DirectoryError,
    },
    /// @brief The directory for a new campaign has something in it, perhaps the
    /// results of another one.
    #[error("{} is not empty, and a campaign does not write over another one", Escaped::truncated(path.as_os_str().as_bytes(), SHOWN))]
    NotEmpty {
        /// @brief The directory.
        path: PathBuf,
    },
    /// @brief The directory does not say that it is the output of a campaign.
    /// One that was killed while it was being created does not say it either.
    #[error("{} is not the output directory of a campaign", Escaped::truncated(path.as_os_str().as_bytes(), SHOWN))]
    NotACampaign {
        /// @brief The directory.
        path: PathBuf,
    },
    /// @brief The directory has a version of the layout that this code does not
    /// read.
    #[error("{} has the layout of another version of splicefuzz", Escaped::truncated(path.as_os_str().as_bytes(), SHOWN))]
    UnknownFormat {
        /// @brief The directory.
        path: PathBuf,
    },
    /// @brief A path does not have the form of a saved input.
    #[error("{} is not the path of a saved input, such as out/crashes/id:000000,sig:06", Escaped::truncated(path.as_os_str().as_bytes(), SHOWN))]
    NotASavedInput {
        /// @brief The path.
        path: PathBuf,
    },
    /// @brief A directory of the layout cannot be created or opened.
    #[error("cannot use the directory {folder} of the campaign")]
    Folder {
        /// @brief Its path inside the output directory.
        folder: String,
        /// @brief The reason.
        source: DirectoryError,
    },
    /// @brief A directory of the layout is not the one that this campaign
    /// created. Somebody put another one in its place.
    #[error("the directory {folder} of the campaign was replaced")]
    Replaced {
        /// @brief Its path inside the output directory.
        folder: String,
    },
    /// @brief A file was not written.
    #[error("cannot write {file}")]
    Write {
        /// @brief The file.
        file: StoredFile,
        /// @brief The reason.
        source: DirectoryError,
    },
    /// @brief A file was not read.
    #[error("cannot read {file}")]
    Read {
        /// @brief The file.
        file: StoredFile,
        /// @brief The reason.
        source: ReadError,
    },
    /// @brief An input to store is longer than the limit with which it would be
    /// read. Nothing was written for it.
    #[error("{input} would have more than {maximum} bytes")]
    InputTooLong {
        /// @brief The input it would be.
        input: SavedInput,
        /// @brief The limit.
        maximum: u32,
    },
    /// @brief The lineage record of an input is not valid within the limits. If
    /// it was about to be stored, nothing was written.
    #[error("the lineage record of {input} is not valid")]
    Lineage {
        /// @brief The input.
        input: SavedInput,
        /// @brief The reason.
        source: DecodeError,
    },
    /// @brief An input that was made from another says that it is a seed. Only
    /// the entries that the campaign started with are: a seed that is a finding
    /// comes from its entry by no operations. If it was about to be stored,
    /// nothing was written.
    #[error("{input} is not a seed, and its lineage names no parent")]
    NoParent {
        /// @brief The input.
        input: SavedInput,
    },
    /// @brief The campaign has no such entry in its queue.
    #[error("the queue has no entry {}", entry.number())]
    UnknownEntry {
        /// @brief The entry.
        entry: EntryId,
    },
    /// @brief The parent of an input is not in the queue, or has no lineage
    /// record.
    #[error("{input} comes from entry {} of the queue, which is not there", parent.number())]
    UnknownParent {
        /// @brief The input.
        input: SavedInput,
        /// @brief The parent that its lineage names.
        parent: EntryId,
    },
    /// @brief An entry of the queue says that it comes from itself or from a
    /// later one.
    #[error("{input} says that it comes from entry {} of the queue, which is not an earlier one", parent.number())]
    ParentNotEarlier {
        /// @brief The entry.
        input: SavedInput,
        /// @brief The parent that its lineage names.
        parent: EntryId,
    },
    /// @brief The operations of an input cannot be applied to its parent.
    #[error("the lineage of {input} does not fit its parent")]
    Apply {
        /// @brief The input.
        input: SavedInput,
        /// @brief The operation and the reason.
        source: ApplyAllError,
    },
    /// @brief What the lineage of an input gives is not what its file has. One
    /// of the two was changed.
    #[error("{input} is not what its lineage gives")]
    Differs {
        /// @brief The input.
        input: SavedInput,
    },
    /// @brief Another process works in the directory.
    #[error("{} is in use by another process", Escaped::truncated(path.as_os_str().as_bytes(), SHOWN))]
    InUse {
        /// @brief The directory.
        path: PathBuf,
    },
    /// @brief The campaign was never written down, so it cannot go on.
    #[error("the campaign has no checkpoint")]
    NoCheckpoint,
    /// @brief A file that is a text has other bytes.
    #[error("{file} is not a text")]
    NotText {
        /// @brief The file.
        file: StoredFile,
    },
    /// @brief The log of the campaign cannot be gone on with.
    #[error("cannot go on with the log {}", StoredFile::Events)]
    Log {
        /// @brief The reason.
        source: DirectoryError,
    },
    /// @brief What is newer than the checkpoint was not removed.
    #[error("cannot take back what {folder} has after the checkpoint")]
    TakeBack {
        /// @brief The directory, inside the output directory.
        folder: String,
        /// @brief The reason.
        source: DirectoryError,
    },
    /// @brief The system could not say that the files of a new campaign are on
    /// the disk.
    #[error("cannot make the new campaign durable")]
    Sync {
        /// @brief The reason.
        source: DirectoryError,
    },
    /// @brief There are no numbers left for another input.
    #[error("the campaign has no numbers left for another input")]
    Full,
}

impl StoreError {
    /// @brief Tells whether the reason is that a file or a directory of the
    /// layout does not exist.
    ///
    /// @return Whether it is.
    pub(crate) fn is_missing(&self) -> bool {
        let (Self::Folder {
            source: DirectoryError::System { source, .. },
            ..
        }
        | Self::Read {
            source: ReadError::System(source),
            ..
        }) = self
        else {
            return false;
        };
        source.kind() == io::ErrorKind::NotFound
    }
}
