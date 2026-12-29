/*
 * @file reserved.rs
 * @brief An output that exists before there is anything to write in it.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.8.0
 * @copyright Apache-2.0
 */

//! @brief An output that exists before there is anything to write in it.
//!
//! A process that confines itself can only be allowed to write in what is there. So its
//! output is created before, and has to go again if the work ends without a result. The
//! one that created it cannot do that any more, because it would have to write in the
//! directory that the output is in. The [`Auxiliary`](crate::auxiliary::Auxiliary)
//! process does it, when it ends.
//!
//! What was never used is told apart without a message, by its permissions. A directory
//! has the sticky bit until [`Reserved::keep`]. A file has none at all until
//! [`Reserved::save`] has written all of it.

use std::fs::File;
use std::io::{self, Write as _};
use std::os::fd::{AsFd as _, OwnedFd};
use std::path::{Path, PathBuf};

use rustix::fs::{AtFlags, CWD, FileType, Mode, OFlags};
use rustix::io::Errno;

/// @brief The permissions of a file that is complete.
const COMPLETE: Mode = Mode::RUSR.union(Mode::WUSR);

/// @brief A directory or a file that this process created, or whose place it knows.
/// Dropping it removes it, if it was not used and this process still can.
#[derive(Debug)]
pub struct Reserved {
    /// @brief Its path, without links.
    path: PathBuf,
    /// @brief The directory that it is in.
    parent: OwnedFd,
    /// @brief Itself. For the process that created it, it is open.
    own: OwnedFd,
}

impl Reserved {
    /// @brief Creates a directory.
    ///
    /// @param path The directory. The one it is in must exist.
    ///
    /// @param mode Its permissions, from which the system takes away those of the
    /// `umask`.
    ///
    /// @return It. `None` if something has the name: then it is not for this to remove.
    ///
    /// @retval `Err(_)` It cannot be created.
    pub fn directory(path: &Path, mode: u32) -> io::Result<Option<Self>> {
        let Some((path, parent)) = place(path)? else {
            return Ok(None);
        };
        let name = path.file_name().unwrap_or_default();
        match rustix::fs::mkdirat(&parent, name, Mode::from_raw_mode(mode)) {
            Err(Errno::EXIST) => return Ok(None),
            created => created?,
        }
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let own = rustix::fs::openat(&parent, name, flags, Mode::empty())?;
        let reserved = Self { path, parent, own };
        let mode = reserved.permissions()? | Mode::SVTX;
        rustix::fs::fchmod(&reserved.own, mode)?;
        Ok(Some(reserved))
    }

    /// @brief Creates a file.
    ///
    /// @param path The file. The directory it is in must exist.
    ///
    /// @return It, without permissions.
    ///
    /// @retval `Err(_)` It cannot be created. With the kind
    /// [`io::ErrorKind::AlreadyExists`], something has the name.
    pub fn file(path: &Path) -> io::Result<Self> {
        let (path, parent) = place(path)?.ok_or(Errno::EXIST)?;
        let flags =
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let name = path.file_name().unwrap_or_default();
        let own = rustix::fs::openat(&parent, name, flags, Mode::empty())?;
        Ok(Self { path, parent, own })
    }

    /// @brief Finds what another process created.
    ///
    /// @param path Its path, without links.
    ///
    /// @return It.
    ///
    /// @retval `Err(_)` It is not there.
    pub(crate) fn find(path: &Path) -> io::Result<Self> {
        let (path, parent) = place(path)?.ok_or(Errno::INVAL)?;
        let own = look(&parent, &path)?;
        Ok(Self { path, parent, own })
    }

    /// @brief Gives its path.
    ///
    /// @return An absolute path, without links.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// @brief Reads its permissions.
    ///
    /// @return Them.
    ///
    /// @retval `Err(_)` The system cannot tell.
    fn permissions(&self) -> io::Result<Mode> {
        let stat = rustix::fs::fstat(self.own.as_fd())?;
        Ok(Mode::from_raw_mode(stat.st_mode))
    }

    /// @brief Says that the directory is used, so that it stays also if it is empty.
    ///
    /// @return Nothing.
    ///
    /// @retval `Err(_)` The system refuses.
    pub fn keep(&self) -> io::Result<()> {
        let mode = self.permissions()? - Mode::SVTX;
        Ok(rustix::fs::fchmod(&self.own, mode)?)
    }

    /// @brief Writes the file, and says that it is complete.
    ///
    /// @param contents What it holds.
    ///
    /// @return Nothing. It is on the disk.
    ///
    /// @retval `Err(_)` It could not be written. It has no permissions then, and is
    /// removed at the end.
    pub fn save(&self, contents: &[u8]) -> io::Result<()> {
        let mut file = File::from(self.own.try_clone()?);
        file.write_all(contents)?;
        file.sync_all()?;
        rustix::fs::fchmod(&file, COMPLETE)?;
        file.sync_all()
    }

    /// @brief Removes it if nobody used it.
    ///
    /// @return Nothing. What was used stays, and so does something else that has the
    /// name now.
    ///
    /// @retval `Err(_)` The system refuses.
    pub(crate) fn withdraw(&self) -> io::Result<()> {
        let own = rustix::fs::fstat(self.own.as_fd())?;
        let found = match look(&self.parent, &self.path) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            found => rustix::fs::fstat(found?)?,
        };
        if (found.st_dev, found.st_ino) != (own.st_dev, own.st_ino) {
            return Ok(());
        }
        let name = self.path.file_name().unwrap_or_default();
        let mode = Mode::from_raw_mode(own.st_mode);
        if FileType::from_raw_mode(own.st_mode).is_dir() {
            if !mode.contains(Mode::SVTX) {
                return Ok(());
            }
            return match rustix::fs::unlinkat(&self.parent, name, AtFlags::REMOVEDIR) {
                Err(Errno::NOTEMPTY) => Ok(()),
                removed => Ok(removed?),
            };
        }
        if mode.is_empty() {
            rustix::fs::unlinkat(&self.parent, name, AtFlags::empty())?;
        }
        Ok(())
    }
}

impl Drop for Reserved {
    /// @brief Removes it if nobody used it. A confined process cannot, and leaves it to
    /// the auxiliary one.
    fn drop(&mut self) {
        let _ = self.withdraw();
    }
}

/// @brief Opens the directory that something is in.
///
/// @param path The path of that something.
///
/// @return Its path without links, and the directory. `None` if the path has no last
/// name, as the root.
///
/// @retval `Err(_)` There is no such directory.
fn place(path: &Path) -> io::Result<Option<(PathBuf, OwnedFd)>> {
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return Ok(None);
    };
    let parent = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    };
    let parent = parent.canonicalize()?;
    let flags = OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let descriptor = rustix::fs::openat(CWD, &parent, flags, Mode::empty())?;
    Ok(Some((parent.join(name), descriptor)))
}

/// @brief Opens something only to refer to it.
///
/// @param parent The directory that it is in.
///
/// @param path Its path, of which the last name counts.
///
/// @return The descriptor.
///
/// @retval `Err(_)` It is not there.
fn look(parent: &OwnedFd, path: &Path) -> io::Result<OwnedFd> {
    let flags = OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let name = path.file_name().unwrap_or_default();
    Ok(rustix::fs::openat(parent, name, flags, Mode::empty())?)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt as _;

    use super::*;

    /// @brief A directory of one test.
    struct Place(PathBuf);

    impl Place {
        fn new(name: &str) -> Self {
            let path = std::env::temp_dir().join(format!("{name}-{}", std::process::id()));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for Place {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn what_was_not_used_goes_and_what_was_used_stays() {
        let place = Place::new("reserved");
        let path = place.0.join("out");
        drop(Reserved::directory(&path, 0o700).unwrap().unwrap());
        assert!(!path.exists());
        let reserved = Reserved::directory(&path, 0o700).unwrap().unwrap();
        // It belongs to whoever created it first.
        assert!(Reserved::directory(&path, 0o700).unwrap().is_none());
        assert!(path.exists());
        fs::write(path.join("log"), "x").unwrap();
        drop(reserved);
        assert!(path.exists());
        fs::remove_dir_all(&path).unwrap();
        let reserved = Reserved::directory(&path, 0o700).unwrap().unwrap();
        reserved.keep().unwrap();
        drop(reserved);
        let mode = fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o7777, 0o700);

        let path = place.0.join("file");
        let reserved = Reserved::file(&path).unwrap();
        let error = Reserved::file(&path).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
        // Half a file is none.
        (&File::from(reserved.own.try_clone().unwrap()))
            .write_all(b"half")
            .unwrap();
        drop(reserved);
        assert!(!path.exists());
        // An empty one can be complete.
        for contents in [&b""[..], b"whole"] {
            let reserved = Reserved::file(&path).unwrap();
            reserved.save(contents).unwrap();
            drop(reserved);
            assert_eq!(fs::read(&path).unwrap(), contents);
            let mode = fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
            fs::remove_file(&path).unwrap();
        }
    }

    #[test]
    fn something_else_with_the_name_is_left_alone() {
        let place = Place::new("replaced");
        let path = place.0.join("out");
        let reserved = Reserved::directory(&path, 0o700).unwrap().unwrap();
        let other = Reserved::find(reserved.path()).unwrap();
        fs::rename(&path, place.0.join("moved")).unwrap();
        fs::create_dir(&path).unwrap();
        other.withdraw().unwrap();
        assert!(path.exists());
        fs::remove_dir(&path).unwrap();
        other.withdraw().unwrap();
        drop((reserved, other));
        assert!(place.0.join("moved").exists());

        for bad in ["/", ".."] {
            assert!(Reserved::directory(bad.as_ref(), 0o700).unwrap().is_none());
            assert!(Reserved::file(bad.as_ref()).is_err());
        }
        assert!(Reserved::directory(&place.0.join("a/b"), 0o700).is_err());
        assert!(Reserved::find(&place.0.join("nothing")).is_err());
    }
}
