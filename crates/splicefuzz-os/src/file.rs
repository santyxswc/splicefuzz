/*
 * @file file.rs
 * @brief Reads files that somebody else chose, and finds programs.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

//! @brief Reads files that somebody else chose, and finds programs.
//!
//! An input can come from a corpus that nobody has looked at. A name in it can
//! be a link to another file, a FIFO that blocks whoever opens it, or a file
//! without end.

use std::error::Error;
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{self, Read as _};
use std::os::fd::BorrowedFd;
use std::path::{Path, PathBuf};
use std::{env, fmt};

use rustix::fs::{Access, AtFlags, CWD, FileType, Mode, OFlags};
use rustix::io::Errno;

/// @brief Why a file was not read.
#[derive(Debug)]
#[non_exhaustive]
pub enum ReadError {
    /// @brief The path is a symbolic link, which is not followed.
    Link,
    /// @brief It is a directory, a FIFO, a device or a socket.
    NotRegular,
    /// @brief It has more bytes than the limit.
    TooLarge {
        /// @brief The limit.
        maximum: u64,
    },
    /// @brief The system could not open or read it.
    System(io::Error),
}

impl fmt::Display for ReadError {
    /// @brief Writes the reason. The error of the system is the source.
    ///
    /// @param f Destination.
    ///
    /// @return The result of writing.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Link => f.write_str("it is a symbolic link, which is not followed"),
            Self::NotRegular => f.write_str("it is not a regular file"),
            Self::TooLarge { maximum } => write!(f, "it has more than {maximum} bytes"),
            Self::System(_) => f.write_str("the system could not read it"),
        }
    }
}

impl Error for ReadError {
    /// @brief Gives the error of the system.
    ///
    /// @return `None` if the file was refused and nothing failed.
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::System(source) => Some(source),
            Self::Link | Self::NotRegular | Self::TooLarge { .. } => None,
        }
    }
}

/// @brief Reads a whole regular file within a limit.
///
/// The type is checked on the open file, so nobody can exchange it between the
/// check and the reading. The limit applies to the bytes that are read, and not
/// to the size that the file system reports, which can change.
///
/// @param path The file. Only its last component must not be a link.
///
/// @param maximum Most bytes that are accepted.
///
/// @return The contents.
///
/// @retval `Err(ReadError::Link)` It is a symbolic link.
///
/// @retval `Err(ReadError::NotRegular)` It is something else than a file. A FIFO
/// is refused without waiting for a writer.
///
/// @retval `Err(ReadError::TooLarge { .. })` It has more bytes.
///
/// @retval `Err(ReadError::System(_))` It cannot be opened or read.
pub fn read_regular(path: &Path, maximum: u64) -> Result<Vec<u8>, ReadError> {
    let mut contents = Vec::new();
    read_regular_at(CWD, path, maximum, &mut contents)?;
    Ok(contents)
}

/// @brief Reads a whole regular file within a limit, from a directory that is
/// already open.
///
/// @param directory Where a relative path starts.
///
/// @param path The file. Only its last component must not be a link.
///
/// @param maximum Most bytes that are accepted.
///
/// @param\[out\] contents Receives the contents. What it had is dropped, and
/// its memory is used again.
///
/// @return Nothing.
///
/// @retval `Err(_)` The same as [`read_regular`]. `contents` can then have a
/// part of the file.
pub(crate) fn read_regular_at(
    directory: BorrowedFd<'_>,
    path: &Path,
    maximum: u64,
    contents: &mut Vec<u8>,
) -> Result<(), ReadError> {
    contents.clear();
    let flags =
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY;
    let file = rustix::fs::openat(directory, path, flags, Mode::empty()).map_err(|error| {
        match error {
            // The same number means that the directories have too many links.
            Errno::LOOP if is_link(directory, path) => ReadError::Link,
            // A socket, or a device without a driver.
            Errno::NXIO => ReadError::NotRegular,
            error => ReadError::System(error.into()),
        }
    })?;
    let file = File::from(file);
    if !file.metadata().map_err(ReadError::System)?.is_file() {
        return Err(ReadError::NotRegular);
    }
    // One byte more tells a file of that size from a larger one.
    file.take(maximum.saturating_add(1))
        .read_to_end(contents)
        .map_err(ReadError::System)?;
    if u64::try_from(contents.len()).is_ok_and(|length| length <= maximum) {
        Ok(())
    } else {
        Err(ReadError::TooLarge { maximum })
    }
}

/// @brief Tells whether a path is a symbolic link.
///
/// It only explains a refusal that already took place. Nothing is opened
/// because of the answer.
///
/// @param directory Where a relative path starts.
///
/// @param path The path.
///
/// @return `false` also if the system cannot tell.
pub(crate) fn is_link(directory: BorrowedFd<'_>, path: &Path) -> bool {
    rustix::fs::statat(directory, path, AtFlags::SYMLINK_NOFOLLOW)
        .is_ok_and(|stat| FileType::from_raw_mode(stat.st_mode).is_symlink())
}

/// @brief Finds a program in the directories of the variable `PATH` of this
/// process.
///
/// @param name Name of the program, without a slash.
///
/// @return The path of the first regular file with that name that this user may
/// execute, or `None`. It is absolute.
///
/// @note A relative directory in `PATH`, or an empty one, which means the
/// current directory, is skipped: what runs would depend on where the command
/// was typed.
#[must_use]
pub fn find_program(name: &OsStr) -> Option<PathBuf> {
    find_in(&env::var_os("PATH")?, name)
}

/// @brief Checks that a path is a program that this user may execute.
///
/// It finds a mistake early, before anything is written or started. It proves
/// nothing: the file can change, and only the kernel knows whether it can run
/// what is in it.
///
/// @param path The program. Links are followed, as when it is executed.
///
/// @return Nothing.
///
/// @retval `Err(_)` There is no such file, or it is not a regular one with the
/// permission to be executed. The error is the one that executing it would give.
pub fn check_program(path: &Path) -> io::Result<()> {
    if !path.metadata()?.is_file() {
        return Err(Errno::ACCESS.into());
    }
    Ok(rustix::fs::access(path, Access::EXEC_OK)?)
}

/// @brief Finds a program in a list of directories.
///
/// @param directories The list, in the form of `PATH`.
///
/// @param name Name of the program.
///
/// @return The first one, or `None`.
fn find_in(directories: &OsString, name: &OsStr) -> Option<PathBuf> {
    env::split_paths(directories)
        .filter(|directory| directory.is_absolute())
        .map(|directory| directory.join(name))
        .find(|path| check_program(path).is_ok())
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt as _;

    use super::*;

    #[test]
    fn only_a_program_in_an_absolute_directory_is_found() {
        let root = env::temp_dir().join(format!("find-{}", std::process::id()));
        for (directory, mode) in [("plain", 0o644), ("first", 0o755), ("second", 0o755)] {
            fs::create_dir_all(root.join(directory)).unwrap();
            let file = root.join(directory).join("tool");
            fs::write(&file, "").unwrap();
            fs::set_permissions(file, fs::Permissions::from_mode(mode)).unwrap();
        }
        // A directory with the name of the program.
        fs::create_dir_all(root.join("directory/tool")).unwrap();

        let list = |names: &[&str]| env::join_paths(names.iter().map(|name| root.join(name)));
        let find = |list: &OsString| find_in(list, "tool".as_ref());
        let all = list(&["missing", "directory", "plain", "first", "second"]).unwrap();
        assert_eq!(find(&all), Some(root.join("first/tool")));
        assert_eq!(find(&list(&["directory", "plain"]).unwrap()), None);
        // From the root of the file system, each of these names the program.
        for relative in ["", ".", ":.", "bin:usr/bin"] {
            assert_eq!(find_in(&relative.into(), "sh".as_ref()), None);
        }
        fs::remove_dir_all(root).unwrap();
    }
}
