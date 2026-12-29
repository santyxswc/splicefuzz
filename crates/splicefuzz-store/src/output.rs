/*
 * @file output.rs
 * @brief Reads an output directory, and rebuilds the inputs in it.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

//! @brief Reads an output directory, and rebuilds the inputs in it.

use std::fs::File;
use std::io;
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};

use splicefuzz_core::lineage::{self, EntryId, Lineage};
use splicefuzz_core::mutation::{MutationOp, apply_all};
use splicefuzz_os::directory::{Directory, DirectoryError, Lock, Operation};
use splicefuzz_os::reserved::Reserved;

use crate::error::StoreError;
use crate::layout::{FORMAT, FORMAT_START, MAX_EARLIER, SavedInput, StoredFile, own_name};

/// @brief Most names directly in an output directory that is resumed.
const MAX_ROOT: usize = 1 << 16;

/// @brief How large the files of an output directory can be.
///
/// @note They are not stored. A campaign is read with limits at least as high
/// as the ones it was written with.
///
/// @example
///
/// ```
/// use splicefuzz_store::StoreLimits;
///
/// let limits = StoreLimits { max_input_len: 4096, ..StoreLimits::default() };
/// assert_eq!(limits.max_diagnostics_len, 1 << 20);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoreLimits {
    /// @brief Bytes of one input, the maximum length of an input of the
    /// campaign. 1 MiB by default.
    pub max_input_len: u32,
    /// @brief Bytes that are kept of what the target wrote in one execution. 1
    /// MiB by default. The rest is cut when it is stored.
    pub max_diagnostics_len: usize,
    /// @brief Limits of a lineage record, apart from the bytes that its operations
    /// carry. For those there is always room for one more input of the maximum
    /// length, which is what joining two inputs can take.
    pub lineage: lineage::Limits,
}

impl StoreLimits {
    /// @brief Gives the limits that a lineage record is written and read with.
    ///
    /// @return [`StoreLimits::lineage`] with room for
    /// [`StoreLimits::max_input_len`] carried bytes.
    pub(crate) fn record(&self) -> lineage::Limits {
        self.lineage.carrying(self.max_input_len)
    }
}

impl Default for StoreLimits {
    /// @brief The limits of the other parts of splicefuzz.
    ///
    /// @return The values given for each field.
    fn default() -> Self {
        Self {
            max_input_len: 1 << 20,
            max_diagnostics_len: 1 << 20,
            lineage: lineage::Limits::default(),
        }
    }
}

/// @brief One input on the way from a seed to a saved input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Step {
    /// @brief The input.
    pub input: SavedInput,
    /// @brief What was done to the one before it. The first step is a seed and
    /// has none.
    pub ops: Vec<MutationOp>,
}

/// @brief A saved input that was made again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rebuilt {
    /// @brief Its bytes, equal to those of its file.
    pub bytes: Vec<u8>,
    /// @brief How it was made, from the seed to the input itself.
    pub chain: Vec<Step>,
}

/// @brief The output directory of a campaign, for reading.
///
/// The campaign can still be running: what is read is always complete.
#[derive(Debug)]
pub struct OutputDirectory {
    /// @brief The directory.
    root: Directory,
    /// @brief How much is read.
    limits: StoreLimits,
}

impl OutputDirectory {
    /// @brief Opens the output directory of a campaign.
    ///
    /// @param path The directory. It must not be a link itself.
    ///
    /// @param limits How much is read of each file.
    ///
    /// @return The directory. Nothing is ever written through it.
    ///
    /// @retval `Err(StoreError::Directory { .. })` It cannot be opened.
    ///
    /// @retval `Err(StoreError::NotACampaign { .. })` It is not the output of a
    /// campaign, or of one that did not finish creating it.
    ///
    /// @retval `Err(StoreError::UnknownFormat { .. })` It has another version of
    /// the layout.
    ///
    /// @retval `Err(StoreError::Folder { .. })` The directory with the version
    /// is something else.
    ///
    /// @retval `Err(StoreError::Read { .. })` The version cannot be read.
    pub fn open(path: &Path, limits: StoreLimits) -> Result<Self, StoreError> {
        let root = Directory::open(path).map_err(|source| StoreError::Directory {
            path: path.to_owned(),
            source,
        })?;
        let output = Self::new(root, limits);
        let mut format = Vec::new();
        match output.read(StoredFile::Format, 64, &mut format) {
            Ok(()) if format == FORMAT.as_bytes() => Ok(output),
            Ok(()) if format.starts_with(FORMAT_START.as_bytes()) => {
                Err(StoreError::UnknownFormat {
                    path: path.to_owned(),
                })
            }
            Err(error) if !error.is_missing() => Err(error),
            _ => Err(StoreError::NotACampaign {
                path: path.to_owned(),
            }),
        }
    }

    /// @brief Opens the output directory that a path of a saved input is in.
    ///
    /// @param path The path, such as `out/crashes/id:000000,sig:06`. It has to
    /// include the name of the directory of the input.
    ///
    /// @param limits How much is read of each file.
    ///
    /// @return The directory and the input. Whether the input exists is only
    /// known when it is read.
    ///
    /// @retval `Err(StoreError::NotASavedInput { .. })` The path does not end
    /// exactly as the one of a saved input.
    ///
    /// @retval `Err(_)` The same as [`OutputDirectory::open`].
    pub fn resolve(path: &Path, limits: StoreLimits) -> Result<(Self, SavedInput), StoreError> {
        let parts = || {
            let folder = path.parent()?;
            let input =
                SavedInput::parse(folder.file_name()?.as_bytes(), path.file_name()?.as_bytes())?;
            Some((folder.parent()?, input))
        };
        let (root, input) = parts().ok_or_else(|| StoreError::NotASavedInput {
            path: path.to_owned(),
        })?;
        let root = if root.as_os_str().is_empty() {
            PathBuf::from(".")
        } else {
            root.to_owned()
        };
        Ok((Self::open(&root, limits)?, input))
    }

    /// @brief Reads the bytes of an input.
    ///
    /// @param input The input.
    ///
    /// @param\[out\] bytes Receives them. What it had is dropped, and its memory
    /// is used again.
    ///
    /// @return Nothing.
    ///
    /// @retval `Err(StoreError::Read { .. })` There is no such input, or its
    /// file is not a regular one within the limit.
    ///
    /// @retval `Err(StoreError::Folder { .. })` The directory it is in cannot be
    /// opened.
    pub fn input(&self, input: SavedInput, bytes: &mut Vec<u8>) -> Result<(), StoreError> {
        let maximum = self.limits.max_input_len.into();
        self.read(StoredFile::Input(input), maximum, bytes)
    }

    /// @brief Reads what the target wrote on its standard error with an input.
    ///
    /// @param input The input.
    ///
    /// @return The bytes. The target wrote them, so they are not safe to print.
    ///
    /// @retval `Err(_)` The same as [`OutputDirectory::input`]. An entry of the
    /// queue has no such file.
    pub fn diagnostics(&self, input: SavedInput) -> Result<Vec<u8>, StoreError> {
        let maximum = u64::try_from(self.limits.max_diagnostics_len).unwrap_or(u64::MAX);
        let mut bytes = Vec::new();
        self.read(StoredFile::Diagnostics(input), maximum, &mut bytes)?;
        Ok(bytes)
    }

    /// @brief Reads the inputs that the same process had run before a finding.
    ///
    /// @param input The finding.
    ///
    /// @return They, the oldest one first. None, except for
    /// [`SavedInput::NotReproduced`].
    ///
    /// @retval `Err(_)` The same as [`OutputDirectory::input`], except that a file
    /// that is missing only ends the list.
    pub fn earlier(&self, input: SavedInput) -> Result<Vec<Vec<u8>>, StoreError> {
        let mut inputs = Vec::new();
        for distance in 1..=MAX_EARLIER {
            let mut bytes = Vec::new();
            let maximum = self.limits.max_input_len.into();
            match self.read(StoredFile::Before(input, distance), maximum, &mut bytes) {
                Ok(()) => inputs.push(bytes),
                Err(error) if error.is_missing() => break,
                Err(error) => return Err(error),
            }
        }
        inputs.reverse();
        Ok(inputs)
    }

    /// @brief Reads where an input comes from.
    ///
    /// @param input The input.
    ///
    /// @return What its record says. [`OutputDirectory::rebuild`] tells whether
    /// it is true.
    ///
    /// @retval `Err(StoreError::Lineage { .. })` The record is not valid.
    ///
    /// @retval `Err(_)` The same as [`OutputDirectory::input`].
    pub fn lineage(&self, input: SavedInput) -> Result<Lineage, StoreError> {
        let limits = self.limits.record();
        let maximum = u64::try_from(limits.max_record_len).unwrap_or(u64::MAX);
        let mut record = Vec::new();
        self.read(StoredFile::Lineage(input), maximum, &mut record)?;
        lineage::decode(&record, &limits).map_err(|source| StoreError::Lineage { input, source })
    }

    /// @brief Makes an input again from its seed.
    ///
    /// The lineage is what somebody says about an input, and the file is the
    /// input. At each step the two are compared.
    ///
    /// @param input The input.
    ///
    /// @return Its bytes, and the steps that lead to them.
    ///
    /// @retval `Err(StoreError::Differs { .. })` The file of an input on the way
    /// is not what its lineage gives. It names the one nearest to the seed.
    ///
    /// @retval `Err(StoreError::Apply { .. })` The operations of an input do not
    /// fit its parent.
    ///
    /// @retval `Err(StoreError::UnknownParent { .. })` A parent is not there.
    ///
    /// @retval `Err(StoreError::ParentNotEarlier { .. })` The parent of an entry
    /// of the queue does not have a smaller number.
    ///
    /// @retval `Err(StoreError::NoParent { .. })` A finding says that it is a
    /// seed, so there is nothing to compare it with.
    ///
    /// @retval `Err(_)` The same as [`OutputDirectory::lineage`], about any
    /// input on the way.
    ///
    /// @note The bytes of a seed are taken from the queue as they are. Nothing
    /// in the directory tells whether they changed.
    pub fn rebuild(&self, input: SavedInput) -> Result<Rebuilt, StoreError> {
        let chain = self.chain(input)?;
        let mut bytes = Vec::new();
        let mut stored = Vec::new();
        let mut steps = chain.iter().enumerate().peekable();
        while let Some((index, step)) = steps.next() {
            self.input(step.input, &mut stored).map_err(|error| {
                match (step.input, steps.peek()) {
                    (SavedInput::Queue(parent), Some((_, child))) => {
                        missing_parent(error, child.input, parent)
                    }
                    _ => error,
                }
            })?;
            if index == 0 {
                bytes.clone_from(&stored);
                continue;
            }
            apply_all(&mut bytes, &step.ops, self.limits.max_input_len).map_err(|source| {
                StoreError::Apply {
                    input: step.input,
                    source,
                }
            })?;
            if bytes != stored {
                return Err(StoreError::Differs { input: step.input });
            }
        }
        Ok(Rebuilt { bytes, chain })
    }

    /// @brief Follows the parents of an input down to a seed.
    ///
    /// @param input The input.
    ///
    /// @return The steps, from the seed to the input. There is at least one.
    ///
    /// @retval `Err(_)` The same as [`OutputDirectory::rebuild`], except for
    /// what needs the bytes.
    fn chain(&self, input: SavedInput) -> Result<Vec<Step>, StoreError> {
        let mut chain = Vec::new();
        let mut current = input;
        let mut lineage = self.lineage(input)?;
        // The number of a parent is smaller each time, so this ends.
        while let Lineage::Derived { parent, ops } = lineage {
            check_parent(current, parent)?;
            chain.push(Step {
                input: current,
                ops,
            });
            let child = current;
            current = SavedInput::Queue(parent);
            lineage = self
                .lineage(current)
                .map_err(|error| missing_parent(error, child, parent))?;
        }
        if !matches!(current, SavedInput::Queue(_)) {
            return Err(StoreError::NoParent { input: current });
        }
        chain.push(Step {
            input: current,
            ops: Vec::new(),
        });
        chain.reverse();
        Ok(chain)
    }

    /// @brief Joins an open directory and the limits.
    ///
    /// @param root The directory.
    ///
    /// @param limits The limits.
    ///
    /// @return The output directory. Nothing in it was checked.
    pub(crate) fn new(root: Directory, limits: StoreLimits) -> Self {
        Self { root, limits }
    }

    /// @brief Waits until everything in the directory is on the disk.
    ///
    /// @return Nothing.
    ///
    /// @retval `Err(StoreError::Sync { .. })` The system cannot say that it is.
    pub(crate) fn sync(&self) -> Result<(), StoreError> {
        self.root
            .sync_file_system()
            .map_err(|source| StoreError::Sync { source })
    }

    /// @brief Gives the limits.
    ///
    /// @return The limits.
    pub(crate) fn limits(&self) -> &StoreLimits {
        &self.limits
    }

    /// @brief Changes the limits.
    ///
    /// @param limits The new ones.
    pub(crate) fn set_limits(&mut self, limits: StoreLimits) {
        self.limits = limits;
    }

    /// @brief Opens a directory of the layout, without following a link at any
    /// level.
    ///
    /// @param folder Its path inside this one.
    ///
    /// @return The directory.
    ///
    /// @retval `Err(StoreError::Folder { .. })` It, or one that it is in, cannot
    /// be opened.
    pub(crate) fn folder(&self, folder: &str) -> Result<Directory, StoreError> {
        let opened = match folder.rsplit_once('/') {
            Some((parent, name)) => self.folder(parent)?.open_directory(&own_name(name)),
            None => self.root.open_directory(&own_name(folder)),
        };
        opened.map_err(|source| StoreError::Folder {
            folder: folder.to_owned(),
            source,
        })
    }

    /// @brief Creates a directory of the layout, which only this user can use.
    ///
    /// @param folder Its path inside this one.
    ///
    /// @return The directory.
    ///
    /// @retval `Err(StoreError::Folder { .. })` It exists or cannot be created.
    pub(crate) fn create_folder(&self, folder: &str) -> Result<Directory, StoreError> {
        let created = match folder.rsplit_once('/') {
            Some((parent, name)) => self
                .folder(parent)?
                .create_directory(&own_name(name), PRIVATE),
            None => self.root.create_directory(&own_name(folder), PRIVATE),
        };
        created.map_err(|source| StoreError::Folder {
            folder: folder.to_owned(),
            source,
        })
    }

    /// @brief Creates an empty file directly in this directory.
    ///
    /// @param file The file.
    ///
    /// @return The file, open for writing at its end.
    ///
    /// @retval `Err(StoreError::Write { .. })` It exists or cannot be created.
    pub(crate) fn create_log(&self, file: StoredFile) -> Result<File, StoreError> {
        self.root
            .create_log(&file.name())
            .map_err(|source| StoreError::Write { file, source })
    }

    /// @brief Takes the lock of the directory, which is the one of the file with the
    /// version: it is never replaced.
    ///
    /// @param path The directory, for the error.
    ///
    /// @return The lock.
    ///
    /// @retval `Err(StoreError::InUse { .. })` Another process has it.
    ///
    /// @retval `Err(StoreError::Folder { .. })` The system refused.
    pub(crate) fn lock(&self, path: &Path) -> Result<Lock, StoreError> {
        let file = StoredFile::Format;
        let folder = file.folder();
        self.folder(&folder)?
            .lock(&file.name())
            .map_err(|source| match source {
                DirectoryError::Locked => StoreError::InUse {
                    path: path.to_owned(),
                },
                source => StoreError::Folder { folder, source },
            })
    }

    /// @brief Checks that the log has what it had. Nothing changes.
    ///
    /// @param len How many bytes that is.
    ///
    /// @return Nothing.
    ///
    /// @retval `Err(StoreError::Log { .. })` It has fewer, or cannot be read.
    pub(crate) fn check_log(&self, len: u64) -> Result<(), StoreError> {
        let file = StoredFile::Events;
        match self.root.file_size(&file.name()) {
            Ok(found) if found < len => Err(StoreError::Log {
                source: DirectoryError::Shorter { expected: len },
            }),
            Ok(_) => Ok(()),
            Err(source) => Err(StoreError::Read { file, source }),
        }
    }

    /// @brief Goes on with the log after its first bytes.
    ///
    /// @param len How many stay.
    ///
    /// @return The log, open for writing at its end, and how many bytes went.
    ///
    /// @retval `Err(StoreError::Log { .. })` It cannot be read or written.
    pub(crate) fn continue_log(&self, len: u64) -> Result<(File, u64), StoreError> {
        // What was being written when a process was killed, also this same copy.
        let clean = || {
            for name in self.root.names(MAX_ROOT)? {
                if name.is_temporary() {
                    self.root.remove_file(&name)?;
                }
            }
            self.root.continue_log(&StoredFile::Events.name(), len)
        };
        clean().map_err(|source| StoreError::Log { source })
    }

    /// @brief Reads a file.
    ///
    /// @param file The file.
    ///
    /// @param maximum Most bytes that are accepted.
    ///
    /// @param\[out\] contents Receives the contents.
    ///
    /// @return Nothing.
    ///
    /// @retval `Err(_)` The same as [`OutputDirectory::input`].
    pub(crate) fn read(
        &self,
        file: StoredFile,
        maximum: u64,
        contents: &mut Vec<u8>,
    ) -> Result<(), StoreError> {
        self.folder(&file.folder())?
            .read_file(&file.name(), maximum, contents)
            .map_err(|source| StoreError::Read { file, source })
    }
}

/// @brief Permissions of every directory: findings can be sensitive.
pub(crate) const PRIVATE: u32 = 0o700;

/// @brief Checks that the parent of an entry of the queue is an earlier one.
///
/// @param input The input. A finding is not in the queue and can come from any
/// entry of it.
///
/// @param parent The parent that its lineage names.
///
/// @return Nothing.
///
/// @retval `Err(StoreError::ParentNotEarlier { .. })` It is not.
fn check_parent(input: SavedInput, parent: EntryId) -> Result<(), StoreError> {
    match input {
        SavedInput::Queue(id) if parent >= id => {
            Err(StoreError::ParentNotEarlier { input, parent })
        }
        _ => Ok(()),
    }
}

/// @brief Says that a parent is not there, if that is why it was not read.
///
/// @param error Why it was not read.
///
/// @param input The input that names it.
///
/// @param parent The parent.
///
/// @return An error that names both, or the same error if it has another cause.
fn missing_parent(error: StoreError, input: SavedInput, parent: EntryId) -> StoreError {
    if error.is_missing() {
        StoreError::UnknownParent { input, parent }
    } else {
        error
    }
}

/// @brief Creates a directory, or opens one that is empty.
///
/// @param path The directory.
///
/// @return The directory.
///
/// @retval `Err(StoreError::NotEmpty { .. })` It has something in it.
///
/// @retval `Err(StoreError::Directory { .. })` It cannot be used.
pub(crate) fn create_empty(path: &Path) -> Result<Directory, StoreError> {
    // A confined process can open one that is there, and not the directory that it is in,
    // which is the first step to create one.
    let directory = match Directory::open(path) {
        Err(error) if is_missing(&error) => match Directory::create(path, PRIVATE) {
            Err(DirectoryError::Exists) => Directory::open(path),
            result => result,
        },
        result => result,
    };
    directory
        .and_then(|directory| directory.names(0).map(|_| directory))
        .map_err(about(path))
}

/// @brief Tells whether there is nothing with the name of a directory.
///
/// @param error Why it was not opened.
///
/// @return Whether that is the reason.
fn is_missing(error: &DirectoryError) -> bool {
    matches!(error, DirectoryError::System { source, .. }
        if source.kind() == io::ErrorKind::NotFound)
}

/// @brief Names the directory in an error.
///
/// @param path The directory.
///
/// @return A function that describes the failure.
fn about(path: &Path) -> impl FnOnce(DirectoryError) -> StoreError {
    move |error| match error {
        DirectoryError::TooManyNames { .. } => StoreError::NotEmpty {
            path: path.to_owned(),
        },
        source => StoreError::Directory {
            path: path.to_owned(),
            source,
        },
    }
}

/// @brief Creates an output directory before there is anything to write in it, so that a
/// process can confine itself to it.
///
/// [`Campaign::create`](crate::Campaign::create),
/// [`CorpusDirectory::create`](crate::CorpusDirectory::create) and
/// [`ReportDirectory::create`](crate::ReportDirectory::create) take it as it is.
///
/// @param path The directory.
///
/// @return What removes it again, unless [`Reserved::keep`] is called or something is in
/// it. `None` if it was there, and empty.
///
/// @retval `Err(StoreError::NotEmpty { .. })` It was there, with something in it.
///
/// @retval `Err(StoreError::Directory { .. })` It cannot be used.
pub fn reserve(path: &Path) -> Result<Option<Reserved>, StoreError> {
    match Directory::open(path).and_then(|directory| directory.names(0)) {
        Err(error) if is_missing(&error) => Reserved::directory(path, PRIVATE)
            .map_err(|source| DirectoryError::System {
                operation: Operation::CreateDirectory,
                source,
            })
            .map_err(about(path)),
        found => found.map(|_| None).map_err(about(path)),
    }
}
