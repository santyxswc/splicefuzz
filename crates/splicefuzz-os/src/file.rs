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
    let file = open_regular_at(directory, path)?;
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

/// @brief Opens a regular file for reading, from a directory that is already open.
///
/// @param directory Where a relative path starts.
///
/// @param path The file. Only its last component must not be a link.
///
/// @return The file.
///
/// @retval `Err(_)` The same as [`read_regular`], except for the size.
pub(crate) fn open_regular_at(directory: BorrowedFd<'_>, path: &Path) -> Result<File, ReadError> {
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
    Ok(file)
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

/// @brief Bytes that [`search_program`] reads at once, besides what it keeps of the
/// read before.
const CHUNK: usize = 1 << 16;

/// @brief Looks for names in a program, without keeping it in memory.
///
/// @param path The program. Links are followed, as when it is executed. A FIFO is
/// refused without waiting for a writer, and nothing but a regular file is read.
///
/// @param names The names. An empty one is never found.
///
/// @param maximum Most bytes that are looked at.
///
/// @return For each name, whether its bytes are somewhere in the file.
///
/// @retval `Err(ReadError::NotRegular)` It is something else than a file.
///
/// @retval `Err(ReadError::TooLarge { .. })` It has more bytes, and not every name
/// was found in the first ones.
///
/// @retval `Err(ReadError::System(_))` It cannot be opened or read. A user can have
/// the permission to execute a file and not the one to read it.
///
/// @example
///
/// ```
/// use splicefuzz_os::file::search_program;
///
/// let names: [&[u8]; 2] = [b"\x7fELF", b"no program has this text, except this one"];
/// let found = search_program("/bin/sh".as_ref(), &names, 1 << 30)?;
/// assert_eq!(found, [true, false]);
/// # Ok::<(), splicefuzz_os::file::ReadError>(())
/// ```
pub fn search_program(path: &Path, names: &[&[u8]], maximum: u64) -> Result<Vec<bool>, ReadError> {
    let mut file = open_regular(path)?;
    // A name can start in one read and end in the next one.
    let overlap = names.iter().map(|name| name.len()).max().unwrap_or(0);
    let mut found = vec![false; names.len()];
    let mut window = Vec::with_capacity(overlap.saturating_add(CHUNK));
    let mut left = maximum;
    while found.contains(&false) {
        // One byte more tells a file of that size from a larger one.
        let wanted = left.saturating_add(1).min(CHUNK as u64);
        let read = (&mut file)
            .take(wanted)
            .read_to_end(&mut window)
            .map_err(ReadError::System)?;
        if read == 0 {
            break;
        }
        left = left
            .checked_sub(u64::try_from(read).unwrap_or(u64::MAX))
            .ok_or(ReadError::TooLarge { maximum })?;
        mark(&window, names, &mut found);
        window.drain(..window.len().saturating_sub(overlap));
    }
    Ok(found)
}

/// @brief Opens a regular file for reading.
///
/// @param path The file. Links are followed. A FIFO is refused without waiting for a
/// writer.
///
/// @return The file.
///
/// @retval `Err(ReadError::NotRegular)` It is something else.
///
/// @retval `Err(ReadError::System(_))` It cannot be opened.
pub fn open_regular(path: &Path) -> Result<File, ReadError> {
    let flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK | OFlags::NOCTTY;
    let file = rustix::fs::open(path, flags, Mode::empty()).map_err(|error| match error {
        Errno::NXIO => ReadError::NotRegular,
        error => ReadError::System(error.into()),
    })?;
    let file = File::from(file);
    if !file.metadata().map_err(ReadError::System)?.is_file() {
        return Err(ReadError::NotRegular);
    }
    Ok(file)
}

/// @brief Marks the names that are in some bytes.
///
/// @param bytes The bytes.
///
/// @param names The names.
///
/// @param\[in,out\] found What was found until now.
fn mark(bytes: &[u8], names: &[&[u8]], found: &mut [bool]) {
    for (name, found) in names.iter().zip(found) {
        let Some(first) = name.first().filter(|_| !*found) else {
            continue;
        };
        let mut rest = bytes;
        while let Some(start) = rest.iter().position(|byte| byte == first) {
            rest = rest.get(start..).unwrap_or_default();
            if rest.starts_with(name) {
                *found = true;
                break;
            }
            rest = rest.get(1..).unwrap_or_default();
        }
    }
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

    #[test]
    fn a_name_is_found_wherever_it_is_and_nothing_else_is_read() {
        let root = env::temp_dir().join(format!("search-{}", std::process::id()));
        fs::create_dir_all(&root).unwrap();
        let file = root.join("program");
        let names: [&[u8]; 3] = [b"__long_name", b"_x", b""];
        let search = |path: &Path, maximum| search_program(path, &names, maximum);

        // Before, across and after the end of a read, and at the end of the file.
        for start in (0..12).map(|less| CHUNK - less).chain([0, 3 * CHUNK]) {
            let mut bytes = vec![b'_'; start];
            bytes.extend_from_slice(b"_long_name");
            fs::write(&file, &bytes).unwrap();
            // The underscore before the name is the last one of the filling.
            let expected = [start > 0, false, false];
            assert_eq!(search(&file, 1 << 20).unwrap(), expected, "{start}");
        }
        fs::write(&file, "__long_nam_x").unwrap();
        assert_eq!(search(&file, 12).unwrap(), [false, true, false]);
        assert!(matches!(
            search(&file, 11),
            Err(ReadError::TooLarge { maximum: 11 })
        ));
        fs::write(&file, "").unwrap();
        assert_eq!(search(&file, 0).unwrap(), [false; 3]);

        // A program is executed through a link, so it is read through one.
        fs::write(&file, "__long_name").unwrap();
        let link = root.join("link");
        std::os::unix::fs::symlink(&file, &link).unwrap();
        assert_eq!(search(&link, 99).unwrap(), [true, false, false]);

        let fifo = root.join("fifo");
        rustix::fs::mkfifoat(CWD, &fifo, Mode::RUSR | Mode::WUSR).unwrap();
        for path in [&fifo, &root, Path::new("/dev/zero")] {
            assert!(
                matches!(search(path, 99), Err(ReadError::NotRegular)),
                "{path:?}"
            );
        }
        assert!(matches!(
            search(&root.join("missing"), 99),
            Err(ReadError::System(_))
        ));
        // Whoever is root can read everything.
        fs::set_permissions(&file, fs::Permissions::from_mode(0o111)).unwrap();
        if !rustix::process::geteuid().is_root() {
            assert!(matches!(search(&file, 99), Err(ReadError::System(_))));
        }
        fs::remove_dir_all(root).unwrap();
    }
}
