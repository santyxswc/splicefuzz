/*
 * @file directory.rs
 * @brief Open directories, and files that appear in them complete or not at all.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

//! @brief Open directories, and files that appear in them complete or not at all.
//!
//! A path is resolved again each time it is used, and somebody can put a link
//! in the middle of it between two uses. A [`Directory`] is resolved once.
//! Everything else takes one name inside it, and no link is followed.
//!
//! [`Directory::create_file`] and [`Directory::replace_file`] survive being killed at any moment: a file has
//! its final name only when all of its contents are in it, and are on the disk.
//! [`Directory::create_file_unsynced`] leaves the disk for later, for many files
//! that only count together: [`Directory::sync_file_system`] waits for them all.

use std::error::Error;
use std::ffi::OsStr;
use std::fmt;
use std::fs::File;
use std::io::{self, Read as _, Seek as _, Write as _};
use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};
use std::process;
use std::sync::atomic::{AtomicU64, Ordering};

use rustix::fs::{AtFlags, CWD, Dir, FileType, FlockOperation, Mode, OFlags, RenameFlags};
use rustix::io::Errno;
use splicefuzz_core::Escaped;

use crate::file::{self, ReadError};

/// @brief How the name of a file that is still being written starts.
///
/// A process that is killed can leave one behind. Its contents mean nothing.
pub const TEMPORARY_PREFIX: &str = ".splicefuzz-tmp-";

/// @brief How many names are tried for a temporary file. More than one is only
/// needed next to what a killed process with the same number left.
const ATTEMPTS: u32 = 1024;

/// @brief The name of something inside a directory.
///
/// It is bytes, as in the kernel, and need not be UTF-8. It is displayed
/// escaped, so it is safe to print. Names are ordered by their bytes.
///
/// @invariant It has between 1 and 255 bytes, none of them zero or a slash, and
/// is neither `.` nor `..`. It cannot lead out of its directory.
///
/// @example
///
/// ```
/// use splicefuzz_os::directory::{FileName, NameError};
///
/// let name = FileName::new(b"a\x1b[31m")?;
/// assert_eq!(name.to_string(), r"a\x1b[31m");
/// assert_eq!(FileName::new(b"../a"), Err(NameError::Slash));
/// # Ok::<(), NameError>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FileName(Vec<u8>);

impl FileName {
    /// @brief Most bytes of a name, the limit of Linux.
    pub const MAX_LEN: usize = 255;

    /// @brief Accepts a name.
    ///
    /// @param bytes The name.
    ///
    /// @return The name. Whether something has it is not looked at.
    ///
    /// @retval `Err(NameError::Empty)` It has no bytes.
    ///
    /// @retval `Err(NameError::Dots)` It is `.` or `..`.
    ///
    /// @retval `Err(NameError::Slash)` It has a slash.
    ///
    /// @retval `Err(NameError::ZeroByte)` It has a zero byte.
    ///
    /// @retval `Err(NameError::TooLong)` It has more than
    /// [`FileName::MAX_LEN`] bytes.
    pub fn new(bytes: &[u8]) -> Result<Self, NameError> {
        if bytes.is_empty() {
            Err(NameError::Empty)
        } else if matches!(bytes, b"." | b"..") {
            Err(NameError::Dots)
        } else if bytes.contains(&b'/') {
            Err(NameError::Slash)
        } else if bytes.contains(&0) {
            Err(NameError::ZeroByte)
        } else if bytes.len() > Self::MAX_LEN {
            Err(NameError::TooLong)
        } else {
            Ok(Self(bytes.to_vec()))
        }
    }

    /// @brief Gives the bytes.
    ///
    /// @return The name as it is, not escaped.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// @brief Tells whether this is the name of a file that is being written,
    /// or that a killed process left.
    ///
    /// @return Whether it starts with [`TEMPORARY_PREFIX`].
    #[must_use]
    pub fn is_temporary(&self) -> bool {
        self.0.starts_with(TEMPORARY_PREFIX.as_bytes())
    }

    /// @brief Gives the name as a path of one component.
    ///
    /// @return The path.
    fn as_path(&self) -> &Path {
        Path::new(OsStr::from_bytes(&self.0))
    }
}

impl fmt::Display for FileName {
    /// @brief Writes the name, escaped.
    ///
    /// @param f Destination.
    ///
    /// @return The result of writing.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        Escaped::new(&self.0).fmt(f)
    }
}

/// @brief Why some bytes are not a [`FileName`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum NameError {
    /// @brief There are none.
    Empty,
    /// @brief They are `.` or `..`, which name directories that already have
    /// another name.
    Dots,
    /// @brief One is a slash, so this is a path.
    Slash,
    /// @brief One is zero, where the kernel would end the name.
    ZeroByte,
    /// @brief There are more than [`FileName::MAX_LEN`].
    TooLong,
}

impl fmt::Display for NameError {
    /// @brief Writes the reason.
    ///
    /// @param f Destination.
    ///
    /// @return The result of writing.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Empty => "the name is empty",
            Self::Dots => "the name is `.` or `..`",
            Self::Slash => "the name has a slash",
            Self::ZeroByte => "the name has a zero byte",
            Self::TooLong => "the name has more than 255 bytes",
        })
    }
}

impl Error for NameError {}

/// @brief What was asked of the system when it failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Operation {
    /// @brief Opening a directory.
    OpenDirectory,
    /// @brief Creating a directory.
    CreateDirectory,
    /// @brief Reading the names in a directory.
    List,
    /// @brief Creating the temporary file.
    CreateFile,
    /// @brief Creating a file that grows under its final name.
    CreateLog,
    /// @brief Writing the contents.
    Write,
    /// @brief Waiting until the contents are on the disk.
    SyncFile,
    /// @brief Giving the file its final name.
    Rename,
    /// @brief Waiting until the names of the directory are on the disk.
    SyncDirectory,
    /// @brief Waiting until all of the file system is on the disk.
    SyncFileSystem,
    /// @brief Removing a file.
    Remove,
    /// @brief Taking the lock of a file.
    Lock,
    /// @brief Reading what a file has, to go on after it.
    ReadLog,
}

impl fmt::Display for Operation {
    /// @brief Writes what the operation does.
    ///
    /// @param f Destination.
    ///
    /// @return The result of writing.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::OpenDirectory => "open the directory",
            Self::CreateDirectory => "create the directory",
            Self::List => "list the directory",
            Self::CreateFile => "create a temporary file",
            Self::CreateLog => "create the file",
            Self::Write => "write the file",
            Self::SyncFile => "sync the file",
            Self::Rename => "give the file its name",
            Self::SyncDirectory => "sync the directory",
            Self::SyncFileSystem => "sync the file system",
            Self::Remove => "remove the file",
            Self::Lock => "lock the file",
            Self::ReadLog => "read the file",
        })
    }
}

/// @brief Why something was not done with a directory.
#[derive(Debug)]
#[non_exhaustive]
pub enum DirectoryError {
    /// @brief The name is taken, by anything, also by a link that leads nowhere.
    Exists,
    /// @brief A symbolic link is where a directory should be.
    Link,
    /// @brief Something else is where a directory should be.
    NotDirectory,
    /// @brief Another process has the lock.
    Locked,
    /// @brief The file has fewer bytes than whoever goes on with it says.
    Shorter {
        /// @brief How many it was to have.
        expected: u64,
    },
    /// @brief The directory has more names than the limit.
    TooManyNames {
        /// @brief The limit.
        maximum: usize,
    },
    /// @brief The system refused.
    System {
        /// @brief What it was asked.
        operation: Operation,
        /// @brief Its error, with the number.
        source: io::Error,
    },
}

impl DirectoryError {
    /// @brief Builds the function that adds the operation to an error.
    ///
    /// @param operation What was asked of the system.
    ///
    /// @return A function for `map_err`.
    fn during<E: Into<io::Error>>(operation: Operation) -> impl Fn(E) -> Self {
        move |source| Self::System {
            operation,
            source: source.into(),
        }
    }
}

impl fmt::Display for DirectoryError {
    /// @brief Writes the reason. The error of the system is the source.
    ///
    /// @param f Destination.
    ///
    /// @return The result of writing.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Exists => f.write_str("the name already exists"),
            Self::Link => f.write_str("it is a symbolic link, which is not followed"),
            Self::NotDirectory => f.write_str("it is not a directory"),
            Self::Locked => f.write_str("another process has its lock"),
            Self::Shorter { expected } => write!(f, "it has less than {expected} bytes"),
            Self::TooManyNames { maximum } => write!(f, "it has more than {maximum} entries"),
            Self::System { operation, .. } => write!(f, "the system could not {operation}"),
        }
    }
}

impl Error for DirectoryError {
    /// @brief Gives the error of the system.
    ///
    /// @return `None` if something was refused and nothing failed.
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::System { source, .. } => Some(source),
            Self::Exists
            | Self::Link
            | Self::NotDirectory
            | Self::Locked
            | Self::Shorter { .. }
            | Self::TooManyNames { .. } => None,
        }
    }
}

/// @brief An open directory.
///
/// It stays the same directory if it is moved, or if something else takes its
/// path.
///
/// @example
///
/// ```
/// use splicefuzz_os::directory::{Directory, DirectoryError, FileName};
///
/// let path = std::env::temp_dir().join(format!("directory-{}", std::process::id()));
/// let directory = Directory::create(&path, 0o700)?;
/// let name = FileName::new(b"greeting")?;
/// directory.create_file(&name, b"hello")?;
/// assert!(matches!(
///     directory.create_file(&name, b"bye"),
///     Err(DirectoryError::Exists)
/// ));
/// let mut contents = Vec::new();
/// directory.read_file(&name, 100, &mut contents)?;
/// assert_eq!(contents, b"hello");
/// # std::fs::remove_dir_all(path)?;
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Debug)]
pub struct Directory {
    /// @brief The descriptor. It is closed when a program is executed.
    descriptor: OwnedFd,
}

impl Directory {
    /// @brief Opens a directory.
    ///
    /// @param path The directory. Its last component must not be a link, also
    /// when a slash follows it. The ones before it can be.
    ///
    /// @return The directory.
    ///
    /// @retval `Err(DirectoryError::Link)` It is a symbolic link.
    ///
    /// @retval `Err(DirectoryError::NotDirectory)` It, or something on the way
    /// to it, is not a directory.
    ///
    /// @retval `Err(DirectoryError::System { .. })` It cannot be opened.
    pub fn open(path: &Path) -> Result<Self, DirectoryError> {
        // With a slash or `/.` at the end the kernel follows the link. The
        // components leave both out.
        let path: PathBuf = path.components().collect();
        Self::open_at(CWD, &path, OFlags::NOFOLLOW)
    }

    /// @brief Creates a directory and opens it.
    ///
    /// @param path The directory. The one it is in must exist, and can be
    /// reached through links.
    ///
    /// @param mode Its permissions, from which the system takes away those of
    /// the `umask`.
    ///
    /// @return The directory.
    ///
    /// @retval `Err(DirectoryError::Exists)` The path exists, whatever it is.
    ///
    /// @retval `Err(_)` The same as [`Directory::open`], about the directory it
    /// is in or about the new one.
    pub fn create(path: &Path, mode: u32) -> Result<Self, DirectoryError> {
        // A path without a last name is the root or ends in `..`.
        let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
            return Err(DirectoryError::Exists);
        };
        let name = FileName::new(name.as_bytes()).map_err(|error| {
            DirectoryError::during(Operation::CreateDirectory)(match error {
                NameError::TooLong => Errno::NAMETOOLONG,
                _ => Errno::INVAL,
            })
        })?;
        let parent = if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        };
        Self::open_at(CWD, parent, OFlags::empty())?.create_directory(&name, mode)
    }

    /// @brief Opens a directory inside this one.
    ///
    /// @param name Its name.
    ///
    /// @return The directory.
    ///
    /// @retval `Err(DirectoryError::Link)` It is a symbolic link.
    ///
    /// @retval `Err(DirectoryError::NotDirectory)` It is something else.
    ///
    /// @retval `Err(DirectoryError::System { .. })` It cannot be opened.
    pub fn open_directory(&self, name: &FileName) -> Result<Self, DirectoryError> {
        Self::open_at(self.descriptor.as_fd(), name.as_path(), OFlags::NOFOLLOW)
    }

    /// @brief Creates a directory inside this one and opens it.
    ///
    /// @param name Its name.
    ///
    /// @param mode Its permissions, from which the system takes away those of
    /// the `umask`.
    ///
    /// @return The directory.
    ///
    /// @retval `Err(DirectoryError::Exists)` The name is taken.
    ///
    /// @retval `Err(_)` It cannot be created, or the same as
    /// [`Directory::open_directory`].
    pub fn create_directory(&self, name: &FileName, mode: u32) -> Result<Self, DirectoryError> {
        let mode = Mode::from_raw_mode(mode);
        rustix::fs::mkdirat(&self.descriptor, name.as_path(), mode).map_err(
            |error| match error {
                Errno::EXIST => DirectoryError::Exists,
                error => DirectoryError::during(Operation::CreateDirectory)(error),
            },
        )?;
        self.sync()?;
        self.open_directory(name)
    }

    /// @brief Creates a file with its contents, in one step for whoever looks.
    ///
    /// The contents go to a file with a temporary name, which gets the final
    /// one when they are on the disk. A process that is killed in the middle
    /// leaves at most the temporary file. The mode is 0600.
    ///
    /// @param name The final name.
    ///
    /// @param contents The contents.
    ///
    /// @return Nothing. The file and its name are on the disk.
    ///
    /// @pre The name is not a temporary one, which readers ignore.
    ///
    /// @retval `Err(DirectoryError::Exists)` The name is taken. What has it is
    /// not touched.
    ///
    /// @retval `Err(DirectoryError::System { .. })` A step failed. After
    /// [`Operation::SyncDirectory`] the file exists and is complete, and may
    /// not survive a power failure. After any other the name does not exist.
    ///
    /// @post The temporary file is gone, also after an error, unless the system
    /// refuses to remove it.
    ///
    /// @note It needs a file system that can rename without replacing. NFS
    /// cannot, and the result is an error of [`Operation::Rename`].
    pub fn create_file(&self, name: &FileName, contents: &[u8]) -> Result<(), DirectoryError> {
        self.create_file_with(name, |file| {
            file.write_all(contents)
                .map_err(DirectoryError::during(Operation::Write))?;
            step();
            file.sync_all()
                .map_err(DirectoryError::during(Operation::SyncFile))
        })?;
        step();
        self.sync()
    }

    /// @brief Creates a file with its contents, and does not wait for the disk.
    ///
    /// It is as [`Directory::create_file`] for every process that looks while
    /// the system runs: the contents are whole or the name does not exist, also
    /// if this process is killed. Nothing is overwritten and no link is
    /// followed.
    ///
    /// @param name The final name.
    ///
    /// @param contents The contents.
    ///
    /// @return Nothing. The file can be read.
    ///
    /// @warning It promises nothing about a power failure or a crash of the
    /// system. Until [`Directory::sync_file_system`] returns, the file can be
    /// lost, or can have its name and not its contents. Whoever calls this needs
    /// another way to tell that the file counts, such as a file that is created
    /// after the sync.
    ///
    /// @pre The name is not a temporary one, which readers ignore.
    ///
    /// @retval `Err(DirectoryError::Exists)` The name is taken. What has it is
    /// not touched.
    ///
    /// @retval `Err(DirectoryError::System { .. })` A step failed. The name does
    /// not exist.
    pub fn create_file_unsynced(
        &self,
        name: &FileName,
        contents: &[u8],
    ) -> Result<(), DirectoryError> {
        self.create_file_with(name, |file| {
            file.write_all(contents)
                .map_err(DirectoryError::during(Operation::Write))
        })
    }

    /// @brief Creates a file, or puts another one in its place, in one step for whoever
    /// looks.
    ///
    /// The contents go to a file with a temporary name, which gets the final one when they
    /// are on the disk. So the name always has all of the old contents or all of the new
    /// ones, also if the process is killed or the power fails. The mode is 0600.
    ///
    /// @param name The final name. If a link has it, the link is replaced, and not what it
    /// leads to.
    ///
    /// @param contents The contents.
    ///
    /// @return Nothing. The file and its name are on the disk.
    ///
    /// @pre The name is not a temporary one, which readers ignore.
    ///
    /// @retval `Err(DirectoryError::System { .. })` A step failed. After
    /// [`Operation::SyncDirectory`] the new file is there, and the old one may come back
    /// after a power failure. After any other the old one is untouched.
    ///
    /// @post The temporary file is gone, also after an error, unless the system refuses to
    /// remove it.
    pub fn replace_file(&self, name: &FileName, contents: &[u8]) -> Result<(), DirectoryError> {
        let (temporary, mut file) = self.temporary_file()?;
        let written = file
            .write_all(contents)
            .map_err(DirectoryError::during(Operation::Write));
        step();
        let synced = written.and_then(|()| {
            file.sync_all()
                .map_err(DirectoryError::during(Operation::SyncFile))
        });
        step();
        self.finish(
            &temporary,
            synced.and_then(|()| self.rename_over(&temporary, name)),
        )?;
        step();
        self.sync()
    }

    /// @brief Goes on with a log that another process wrote: makes a new file with its
    /// first bytes, and puts it in the place of the old one.
    ///
    /// The old file is not cut, which is a right of its own for the system. At every moment
    /// the name has the old log or the new one.
    ///
    /// @param name Its name.
    ///
    /// @param len How many of its bytes stay.
    ///
    /// @return The new file, open for writing at its end, and how many bytes the old one had
    /// more.
    ///
    /// @retval `Err(DirectoryError::Shorter { .. })` It has fewer bytes.
    ///
    /// @retval `Err(DirectoryError::Link)` It is a link.
    ///
    /// @retval `Err(DirectoryError::System { .. })` It cannot be read, or the new one cannot
    /// be written. The old one is untouched.
    pub fn continue_log(&self, name: &FileName, len: u64) -> Result<(File, u64), DirectoryError> {
        let mut old = file::open_regular_at(self.descriptor.as_fd(), name.as_path())
            .map_err(unreadable(Operation::ReadLog))?;
        let reading = DirectoryError::during(Operation::ReadLog);
        let found = old.metadata().map_err(&reading)?.len();
        let more = found
            .checked_sub(len)
            .ok_or(DirectoryError::Shorter { expected: len })?;
        old.rewind().map_err(&reading)?;
        let (temporary, mut new) = self.temporary_file()?;
        let copied = io::copy(&mut old.take(len), &mut new)
            .map_err(DirectoryError::during(Operation::Write))
            .and_then(|copied| {
                if copied == len {
                    Ok(())
                } else {
                    Err(DirectoryError::Shorter { expected: len })
                }
            });
        step();
        let synced = copied.and_then(|()| {
            new.sync_all()
                .map_err(DirectoryError::during(Operation::SyncFile))
        });
        step();
        self.finish(
            &temporary,
            synced.and_then(|()| self.rename_over(&temporary, name)),
        )?;
        step();
        self.sync()?;
        Ok((new, more))
    }

    /// @brief Removes a file, or a link. What a link leads to stays.
    ///
    /// @param name Its name.
    ///
    /// @return Whether there was one. The directory is not synced.
    ///
    /// @retval `Err(DirectoryError::System { .. })` The system refused, for example because
    /// it is a directory.
    pub fn remove_file(&self, name: &FileName) -> Result<bool, DirectoryError> {
        step();
        match rustix::fs::unlinkat(&self.descriptor, name.as_path(), AtFlags::empty()) {
            Ok(()) => Ok(true),
            Err(Errno::NOENT) => Ok(false),
            Err(error) => Err(DirectoryError::during(Operation::Remove)(error)),
        }
    }

    /// @brief Takes the lock of a file, so that no other process that asks for it gets it.
    ///
    /// The system gives it back when the process ends, however that is, and a program that
    /// is executed does not get it.
    ///
    /// @param name The file. It is opened for reading, and no link is followed.
    ///
    /// @return The lock. It is given back when it is dropped.
    ///
    /// @retval `Err(DirectoryError::Locked)` Another process has it, or this one already.
    ///
    /// @retval `Err(DirectoryError::Link)` It is a link.
    ///
    /// @retval `Err(DirectoryError::System { .. })` It cannot be opened or locked.
    pub fn lock(&self, name: &FileName) -> Result<Lock, DirectoryError> {
        let file = file::open_regular_at(self.descriptor.as_fd(), name.as_path())
            .map_err(unreadable(Operation::Lock))?;
        match rustix::fs::flock(&file, FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => Ok(Lock { _file: file }),
            Err(Errno::WOULDBLOCK) => Err(DirectoryError::Locked),
            Err(error) => Err(DirectoryError::during(Operation::Lock)(error)),
        }
    }

    /// @brief Creates an empty file and leaves it open, for a log that grows.
    ///
    /// Whoever looks sees it from the start, with what was written so far. The
    /// mode is 0600.
    ///
    /// @param name Its name.
    ///
    /// @return The file. Every write goes to its end. Nothing is synced.
    ///
    /// @retval `Err(DirectoryError::Exists)` The name is taken, also by a link
    /// that leads nowhere. What has it is not touched.
    ///
    /// @retval `Err(DirectoryError::System { .. })` It cannot be created.
    pub fn create_log(&self, name: &FileName) -> Result<File, DirectoryError> {
        let flags = OFlags::WRONLY
            | OFlags::APPEND
            | OFlags::CREATE
            | OFlags::EXCL
            | OFlags::NOFOLLOW
            | OFlags::CLOEXEC;
        let mode = Mode::RUSR | Mode::WUSR;
        rustix::fs::openat(&self.descriptor, name.as_path(), flags, mode)
            .map(File::from)
            .map_err(|error| match error {
                Errno::EXIST => DirectoryError::Exists,
                error => DirectoryError::during(Operation::CreateLog)(error),
            })
    }

    /// @brief Waits until everything that was written to the file system of
    /// this directory is on the disk.
    ///
    /// @return Nothing.
    ///
    /// @retval `Err(DirectoryError::System { .. })` Something could not be
    /// written. It is not known which file.
    ///
    /// @note It also waits for what other programs wrote to the same file
    /// system, so it can take long on a machine that is busy writing.
    pub fn sync_file_system(&self) -> Result<(), DirectoryError> {
        rustix::fs::syncfs(&self.descriptor)
            .map_err(DirectoryError::during(Operation::SyncFileSystem))
    }

    /// @brief Creates a file whose contents a function writes, and gives it its
    /// name when the function returns.
    ///
    /// @param name The final name.
    ///
    /// @param write Writes the contents, and syncs them if that is wanted.
    ///
    /// @return Nothing. The directory is not synced.
    ///
    /// @retval `Err(_)` The error of the function, or the ones of
    /// [`Directory::create_file`]. The name does not exist.
    fn create_file_with(
        &self,
        name: &FileName,
        write: impl FnOnce(&mut File) -> Result<(), DirectoryError>,
    ) -> Result<(), DirectoryError> {
        let (temporary, mut file) = self.temporary_file()?;
        let written = write(&mut file);
        step();
        self.finish(
            &temporary,
            written.and_then(|()| self.rename_to_new(&temporary, name)),
        )
    }

    /// @brief Removes a temporary file that did not get its name.
    ///
    /// @param temporary The file.
    ///
    /// @param written Whether it did.
    ///
    /// @return The same.
    ///
    /// @retval `Err(_)` The same.
    fn finish(
        &self,
        temporary: &str,
        written: Result<(), DirectoryError>,
    ) -> Result<(), DirectoryError> {
        if written.is_err() {
            // The first error is the one that matters, and the name says that
            // the file is not to be read.
            let _ = rustix::fs::unlinkat(&self.descriptor, temporary, AtFlags::empty());
        }
        written
    }

    /// @brief Creates an empty file that readers ignore.
    ///
    /// @return Its name, and the file open for writing.
    ///
    /// @retval `Err(DirectoryError::System { .. })` It cannot be created.
    fn temporary_file(&self) -> Result<(String, File), DirectoryError> {
        // Threads share the number of the process, so they share the counter.
        static NEXT: AtomicU64 = AtomicU64::new(0);
        step();
        let flags = OFlags::WRONLY
            | OFlags::APPEND
            | OFlags::CREATE
            | OFlags::EXCL
            | OFlags::NOFOLLOW
            | OFlags::CLOEXEC;
        let mode = Mode::RUSR | Mode::WUSR;
        let mut last = Errno::EXIST;
        for _ in 0..ATTEMPTS {
            let number = NEXT.fetch_add(1, Ordering::Relaxed);
            let name = format!("{TEMPORARY_PREFIX}{}-{number}", process::id());
            match rustix::fs::openat(&self.descriptor, name.as_str(), flags, mode) {
                Ok(file) => {
                    step();
                    return Ok((name, File::from(file)));
                }
                Err(error) => last = error,
            }
            if last != Errno::EXIST {
                break;
            }
        }
        Err(DirectoryError::during(Operation::CreateFile)(last))
    }

    /// @brief Gives a file of this directory a name that nothing has.
    ///
    /// @param from The name it has.
    ///
    /// @param to The new one.
    ///
    /// @return Nothing.
    ///
    /// @retval `Err(DirectoryError::Exists)` The new name is taken.
    ///
    /// @retval `Err(DirectoryError::System { .. })` The system refused.
    fn rename_to_new(&self, from: &str, to: &FileName) -> Result<(), DirectoryError> {
        rustix::fs::renameat_with(
            &self.descriptor,
            from,
            &self.descriptor,
            to.as_path(),
            RenameFlags::NOREPLACE,
        )
        .map_err(|error| match error {
            Errno::EXIST => DirectoryError::Exists,
            error => DirectoryError::during(Operation::Rename)(error),
        })
    }

    /// @brief Gives a file of this directory a name, and takes it from what has it.
    ///
    /// @param from The name it has.
    ///
    /// @param to The new one.
    ///
    /// @return Nothing.
    ///
    /// @retval `Err(DirectoryError::System { .. })` The system refused, for example because
    /// a directory has the name.
    fn rename_over(&self, from: &str, to: &FileName) -> Result<(), DirectoryError> {
        rustix::fs::renameat(&self.descriptor, from, &self.descriptor, to.as_path())
            .map_err(DirectoryError::during(Operation::Rename))
    }

    /// @brief Reads a file of this directory, with the rules of
    /// [`read_regular`](file::read_regular).
    ///
    /// @param name Its name.
    ///
    /// @param maximum Most bytes that are accepted.
    ///
    /// @param\[out\] contents Receives the contents. What it had is dropped, and
    /// its memory is used again.
    ///
    /// @return Nothing.
    ///
    /// @retval `Err(_)` The same as [`read_regular`](file::read_regular).
    /// `contents` can then have a part of the file.
    pub fn read_file(
        &self,
        name: &FileName,
        maximum: u64,
        contents: &mut Vec<u8>,
    ) -> Result<(), ReadError> {
        file::read_regular_at(self.descriptor.as_fd(), name.as_path(), maximum, contents)
    }

    /// @brief Says how large a file of this directory is, without opening it.
    ///
    /// @param name Its name.
    ///
    /// @return Its size in bytes, as the file system reports it. The file can change
    /// before it is read, so it is no limit for the reading.
    ///
    /// @retval `Err(ReadError::Link)` It is a symbolic link.
    ///
    /// @retval `Err(ReadError::NotRegular)` It is something else than a file.
    ///
    /// @retval `Err(ReadError::System(_))` The system cannot tell.
    pub fn file_size(&self, name: &FileName) -> Result<u64, ReadError> {
        let flags = AtFlags::SYMLINK_NOFOLLOW;
        let stat = rustix::fs::statat(&self.descriptor, name.as_path(), flags)
            .map_err(|error| ReadError::System(error.into()))?;
        match FileType::from_raw_mode(stat.st_mode) {
            FileType::RegularFile => Ok(u64::try_from(stat.st_size).unwrap_or(u64::MAX)),
            FileType::Symlink => Err(ReadError::Link),
            _ => Err(ReadError::NotRegular),
        }
    }

    /// @brief Lists the names in this directory.
    ///
    /// @param maximum Most names that are accepted.
    ///
    /// @return The names in the order of their bytes, without `.` and `..`.
    /// Temporary ones are among them.
    ///
    /// @retval `Err(DirectoryError::TooManyNames { .. })` There are more. No
    /// part of the list is given, because which names come first depends on the
    /// file system.
    ///
    /// @retval `Err(DirectoryError::System { .. })` It cannot be read, or a
    /// name is longer than [`FileName::MAX_LEN`], which some file systems of
    /// other platforms allow.
    pub fn names(&self, maximum: usize) -> Result<Vec<FileName>, DirectoryError> {
        let failed = DirectoryError::during(Operation::List);
        let mut names = Vec::new();
        // It opens the directory again, so each call starts at the first name.
        for entry in Dir::read_from(&self.descriptor).map_err(&failed)? {
            let entry = entry.map_err(&failed)?;
            let name = entry.file_name().to_bytes();
            if matches!(name, b"." | b"..") {
                continue;
            }
            if names.len() >= maximum {
                return Err(DirectoryError::TooManyNames { maximum });
            }
            names.push(FileName::new(name).map_err(|_| failed(Errno::NAMETOOLONG))?);
        }
        names.sort_unstable();
        Ok(names)
    }

    /// @brief Tells whether two handles are of one directory.
    ///
    /// @param other The other one.
    ///
    /// @return `false` also if the system cannot tell.
    #[must_use]
    pub fn is_same(&self, other: &Self) -> bool {
        let identity = |directory: &Self| {
            rustix::fs::fstat(&directory.descriptor)
                .ok()
                .map(|stat| (stat.st_dev, stat.st_ino))
        };
        identity(self).is_some_and(|own| identity(other) == Some(own))
    }

    /// @brief Waits until the names of this directory are on the disk.
    ///
    /// @return Nothing.
    ///
    /// @retval `Err(DirectoryError::System { .. })` The system could not write
    /// them.
    pub fn sync(&self) -> Result<(), DirectoryError> {
        rustix::fs::fsync(&self.descriptor)
            .map_err(DirectoryError::during(Operation::SyncDirectory))
    }

    /// @brief Opens a directory.
    ///
    /// @param start Where a relative path starts.
    ///
    /// @param path The directory.
    ///
    /// @param link What to do if it is a link: [`OFlags::NOFOLLOW`], or nothing
    /// to follow it.
    ///
    /// @return The directory.
    ///
    /// @retval `Err(_)` The same as [`Directory::open`].
    fn open_at(start: BorrowedFd<'_>, path: &Path, link: OFlags) -> Result<Self, DirectoryError> {
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | link;
        rustix::fs::openat(start, path, flags, Mode::empty())
            .map(|descriptor| Self { descriptor })
            .map_err(|error| match error {
                // The kernel says of a link that it is not a directory.
                Errno::NOTDIR | Errno::LOOP if file::is_link(start, path) => DirectoryError::Link,
                Errno::NOTDIR => DirectoryError::NotDirectory,
                error => DirectoryError::during(Operation::OpenDirectory)(error),
            })
    }
}

/// @brief The lock of a file. Whoever has it is the only one, among those that ask for it.
#[derive(Debug)]
pub struct Lock {
    /// @brief The file. The lock belongs to its descriptor.
    _file: File,
}

/// @brief Builds the function that says why a file was not opened.
///
/// @param operation What it was opened for.
///
/// @return A function for `map_err`.
fn unreadable(operation: Operation) -> impl Fn(ReadError) -> DirectoryError {
    move |error| match error {
        ReadError::Link => DirectoryError::Link,
        ReadError::System(source) => DirectoryError::System { operation, source },
        ReadError::NotRegular | ReadError::TooLarge { .. } => {
            DirectoryError::during(operation)(Errno::INVAL)
        }
    }
}

/// @brief The variable that says at which step the process ends, in a test.
///
/// It is only looked at in a build with debug assertions. A program that is built with
/// `--release`, as every one that is given to somebody, does not have it.
#[cfg(debug_assertions)]
const DIE_AT_STEP: &str = "SPLICEFUZZ_TEST_DIE_AT_STEP";

/// @brief Counts a step of writing in a directory, and ends the process there with SIGKILL
/// if a test asked for it.
///
/// Every place between two calls to the system that change a directory has one, so a test
/// that goes through the numbers cuts the process in each of them.
#[cfg(debug_assertions)]
fn step() {
    use std::sync::OnceLock;

    static LAST: OnceLock<Option<u64>> = OnceLock::new();
    static STEPS: AtomicU64 = AtomicU64::new(1);
    let last = *LAST.get_or_init(|| std::env::var(DIE_AT_STEP).ok()?.parse().ok());
    if last.is_some_and(|last| STEPS.fetch_add(1, Ordering::Relaxed) == last) {
        // It does not come back from this, unless the system refuses.
        let _ =
            rustix::process::kill_process(rustix::process::getpid(), rustix::process::Signal::KILL);
    }
}

/// @brief Does nothing: this is not a build for tests.
#[cfg(not(debug_assertions))]
const fn step() {}

#[cfg(test)]
mod tests {
    use std::{env, fs};

    use super::*;

    #[test]
    fn a_write_that_fails_leaves_nothing_behind() {
        let path = env::temp_dir().join(format!("directory-write-{}", process::id()));
        let directory = Directory::create(&path, 0o700).unwrap();
        let name = FileName::new(b"file").unwrap();
        let error = directory
            .create_file_with(&name, |file| {
                file.write_all(b"the first half").unwrap();
                // While it is written, only the temporary name exists.
                let names = directory.names(10).unwrap();
                assert!(matches!(names.as_slice(), [name] if name.is_temporary()));
                Err(DirectoryError::during(Operation::Write)(Errno::NOSPC))
            })
            .unwrap_err();
        assert_eq!(error.to_string(), "the system could not write the file");
        let DirectoryError::System {
            operation: Operation::Write,
            source,
        } = error
        else {
            panic!("{error:?}");
        };
        assert_eq!(source.raw_os_error(), Some(Errno::NOSPC.raw_os_error()));
        assert_eq!(directory.names(10).unwrap(), []);
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn what_a_killed_process_left_is_not_in_the_way() {
        let path = env::temp_dir().join(format!("directory-stale-{}", process::id()));
        let directory = Directory::create(&path, 0o700).unwrap();
        // The next names that this process would use, as another one with the
        // same number left them.
        let (last, _) = directory.temporary_file().unwrap();
        let number: u64 = last.rsplit_once('-').unwrap().1.parse().unwrap();
        for stale in number + 1..number + 20 {
            let name = format!("{TEMPORARY_PREFIX}{}-{stale}", process::id());
            // A test in another thread can have taken a number.
            fs::write(path.join(name), "partial").unwrap();
        }
        let name = FileName::new(b"file").unwrap();
        directory.create_file(&name, b"whole").unwrap();
        assert_eq!(fs::read(path.join("file")).unwrap(), b"whole");
        fs::remove_dir_all(path).unwrap();
    }
}
