/*
 * @file scratch.rs
 * @brief A temporary directory of the host for one target, and its removal.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.8.0
 * @copyright Apache-2.0
 */

//! @brief A temporary directory of the host for one target, and its removal.
//!
//! Where nothing can be mounted, a target cannot get a `/tmp` of its own. It gets this
//! directory, which is the only one that it can write, and `TMPDIR` names it.
//!
//! What is in it was made by a hostile program: any number of files, names of any
//! bytes, directories without permissions, and directories in directories to any
//! depth. So the removal follows no link, uses no path that is longer than one name,
//! and keeps no more descriptors or memory open for a deeper tree.
//!
//! It is removed when no process of the target can be left, which is after the sweep
//! that follows its end. If the process that started the target is killed, the directory
//! stays. An auxiliary process outlives the fuzzer for long enough to remove it.

use std::ffi::{CString, OsStr};
use std::io;
use std::os::fd::{AsRawFd as _, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use rustix::fs::{AtFlags, CWD, Dir, Mode, OFlags, RenameFlags};
use rustix::io::Errno;

use crate::random;

/// @brief How the name starts. What follows is random.
const PREFIX: &str = "splicefuzz-target-";

/// @brief How many entries are read before they are removed.
const AT_ONCE: usize = 1024;

/// @brief The directories of targets that have ended.
///
/// There is one list for the process, as there is one of its children: what one
/// supervisor sweeps can have been a process of a target of another one.
static ABANDONED: Mutex<Vec<Created>> = Mutex::new(Vec::new());

/// @brief A directory for one target. Dropping it leaves it to the next
/// [`Abandoned`].
#[derive(Debug)]
pub(crate) struct Scratch(Option<Created>);

/// @brief A directory that this process created.
#[derive(Debug)]
struct Created {
    /// @brief Its path, without links.
    path: PathBuf,
    /// @brief The directory that it is in.
    parent: OwnedFd,
    /// @brief The directory itself, wherever it is now.
    own: OwnedFd,
}

impl Scratch {
    /// @brief Creates a directory.
    ///
    /// @param parent Where. It is the one of the system for temporary files.
    ///
    /// @return The directory. Only this user can enter it.
    ///
    /// @retval `Err(_)` It cannot be created.
    pub(crate) fn create(parent: &Path) -> io::Result<Self> {
        Created::below(parent).map(|created| Self(Some(created)))
    }

    /// @brief Gives its path.
    ///
    /// @return An absolute path without links. Its last name always has the same
    /// length.
    pub(crate) fn path(&self) -> &Path {
        self.0
            .as_ref()
            .map_or(Path::new("/"), |created| &created.path)
    }
}

impl Drop for Scratch {
    /// @brief Leaves the directory to whoever sweeps next.
    fn drop(&mut self) {
        list().extend(self.0.take());
    }
}

impl Scratch {
    /// @brief Removes it now, or leaves it if that fails.
    ///
    /// @pre No target was started with it.
    pub(crate) fn remove(mut self) {
        if let Some(created) = &self.0
            && created.remove().is_ok()
        {
            self.0 = None;
        }
    }
}

/// @brief Takes the lock of the list.
///
/// @return The list.
fn list() -> std::sync::MutexGuard<'static, Vec<Created>> {
    // Every change is one call that leaves it complete.
    ABANDONED.lock().unwrap_or_else(PoisonError::into_inner)
}

/// @brief The directories of the targets that have ended until now.
///
/// What is not removed goes back to the list, for the next time.
#[derive(Debug)]
pub(crate) struct Abandoned(Vec<Created>);

impl Abandoned {
    /// @brief Takes all of them.
    ///
    /// @return Them.
    pub(crate) fn take() -> Self {
        Self(std::mem::take(&mut *list()))
    }

    /// @brief Removes them. One that cannot be removed is tried again the next time.
    ///
    /// @pre No process that such a target started is running. One that goes on writing
    /// could keep this from ending.
    pub(crate) fn remove(mut self) {
        self.0.retain(|created| created.remove().is_err());
    }
}

impl Drop for Abandoned {
    /// @brief Gives back what is left.
    fn drop(&mut self) {
        list().append(&mut self.0);
    }
}

impl Created {
    /// @brief Creates a directory.
    ///
    /// @param parent Where.
    ///
    /// @return The directory.
    ///
    /// @retval `Err(_)` It cannot be created, or something has its name.
    fn below(parent: &Path) -> io::Result<Self> {
        let path = parent.canonicalize()?;
        let random = || random::number().map_err(io::Error::other);
        let name = format!("{PREFIX}{:016x}{:016x}", random()?, random()?);
        let flags = OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let parent = rustix::fs::openat(CWD, &path, flags, Mode::empty())?;
        // It fails if anything has the name, also a link.
        rustix::fs::mkdirat(&parent, &name, Mode::RWXU)?;
        let own = open(&parent, OsStr::new(&name))?;
        // The mask of the user can have taken something away.
        rustix::fs::fchmod(&own, Mode::RWXU)?;
        Ok(Self {
            path: path.join(name),
            parent,
            own,
        })
    }

    /// @brief Removes the directory and all that is in it.
    ///
    /// @return Nothing. If something else has its name now, that stays.
    ///
    /// @retval `Err(_)` The system refuses.
    fn remove(&self) -> io::Result<()> {
        rustix::fs::fchmod(&self.own, Mode::RWXU)?;
        empty(&self.own)?;
        let name = self.path.file_name().unwrap_or_default();
        let flags = OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let found = match rustix::fs::openat(&self.parent, name, flags, Mode::empty()) {
            Err(Errno::NOENT) => return Ok(()),
            found => rustix::fs::fstat(found?)?,
        };
        let own = rustix::fs::fstat(&self.own)?;
        if (found.st_dev, found.st_ino) == (own.st_dev, own.st_ino) {
            // It only removes an empty directory, whatever happened since.
            rustix::fs::unlinkat(&self.parent, name, AtFlags::REMOVEDIR)?;
        }
        Ok(())
    }
}

/// @brief Opens a directory to list it.
///
/// @param parent The directory that it is in.
///
/// @param name Its name.
///
/// @return The directory.
///
/// @retval `Err(_)` It is not one, or cannot be listed.
fn open(parent: &OwnedFd, name: &OsStr) -> io::Result<OwnedFd> {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    Ok(rustix::fs::openat(parent, name, flags, Mode::empty())?)
}

/// @brief Reads some of the names in a directory.
///
/// @param directory The directory.
///
/// @return At most [`AT_ONCE`]. None if it is empty.
///
/// @retval `Err(_)` It cannot be listed.
fn some_names(directory: &OwnedFd) -> io::Result<Vec<CString>> {
    let mut names = Vec::new();
    for entry in Dir::read_from(directory)? {
        let name = entry?.file_name().to_owned();
        if name.as_c_str() != c"." && name.as_c_str() != c".." {
            names.push(name);
        }
        if names.len() == AT_ONCE {
            break;
        }
    }
    Ok(names)
}

/// @brief Removes something that is no directory.
///
/// @param directory The directory that it is in.
///
/// @param name Its name.
///
/// @return Whether it is gone. If not, it is a directory.
///
/// @retval `Err(_)` The system refuses.
fn unlink(directory: &OwnedFd, name: &CString) -> io::Result<bool> {
    match rustix::fs::unlinkat(directory, name, AtFlags::empty()) {
        Ok(()) | Err(Errno::NOENT) => Ok(true),
        Err(Errno::ISDIR) => Ok(false),
        Err(error) => Err(error.into()),
    }
}

/// @brief Lets this user do everything with a directory.
///
/// @param parent The directory that it is in.
///
/// @param name Its name. A link is not followed.
///
/// @return Nothing.
///
/// @retval `Err(_)` It is not a directory, or the system refuses.
fn unlock(parent: &OwnedFd, name: &CString) -> io::Result<()> {
    let flags = OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let place = rustix::fs::openat(parent, name, flags, Mode::empty())?;
    // The name leads to exactly what is open.
    let name = format!("/proc/self/fd/{}", place.as_raw_fd());
    Ok(rustix::fs::chmod(name, Mode::RWXU)?)
}

/// @brief Removes all that is in a directory.
///
/// A directory in a directory is moved up to the top before it is looked at. So there
/// are never more than two of them open, however deep the tree is.
///
/// @param top The directory.
///
/// @return Nothing.
///
/// @retval `Err(_)` The system refuses.
fn empty(top: &OwnedFd) -> io::Result<()> {
    let mut moved = 0_u64;
    loop {
        let names = some_names(top)?;
        if names.is_empty() {
            return Ok(());
        }
        for name in names {
            if unlink(top, &name)? {
                continue;
            }
            unlock(top, &name)?;
            let directory = open(top, OsStr::from_bytes(name.to_bytes()))?;
            loop {
                let inner = some_names(&directory)?;
                if inner.is_empty() {
                    break;
                }
                for inner in inner {
                    if !unlink(&directory, &inner)? {
                        // Moving a directory changes its `..`, so it has to be writable.
                        unlock(&directory, &inner)?;
                        move_up(&directory, &inner, top, &mut moved)?;
                    }
                }
            }
            rustix::fs::unlinkat(top, &name, AtFlags::REMOVEDIR)?;
        }
    }
}

/// @brief Moves a directory to the top under a name that is free.
///
/// @param from The directory that it is in.
///
/// @param name Its name.
///
/// @param top Where it goes.
///
/// @param\[in,out\] moved The number that the next name has.
///
/// @return Nothing.
///
/// @retval `Err(_)` The system refuses.
fn move_up(from: &OwnedFd, name: &CString, top: &OwnedFd, moved: &mut u64) -> io::Result<()> {
    loop {
        *moved = moved.wrapping_add(1);
        let free = moved.to_string();
        match rustix::fs::renameat_with(from, name, top, free, RenameFlags::NOREPLACE) {
            // The target chose the names that are there.
            Err(Errno::EXIST) => {}
            result => return Ok(result?),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _, symlink};

    use super::*;

    /// @brief Creates a directory in the one of the system.
    fn created() -> Created {
        Created::below(&std::env::temp_dir()).unwrap()
    }

    #[test]
    fn a_directory_is_new_and_only_for_this_user() {
        let [one, other] = [created(), created()];
        assert_ne!(one.path, other.path);
        for created in [one, other] {
            let name = created.path.file_name().unwrap().to_str().unwrap();
            assert_eq!(name.len(), PREFIX.len() + 32);
            assert_eq!(fs::metadata(&created.path).unwrap().mode() & 0o7777, 0o700);
            created.remove().unwrap();
            assert!(!created.path.exists());
            // It is gone, and that is what was wanted.
            created.remove().unwrap();
        }
        let missing = Created::below(Path::new("/nonexistent")).unwrap_err();
        assert_eq!(missing.kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn what_a_target_leaves_is_removed_and_what_it_links_to_is_not() {
        let outside = created();
        let witness = outside.path.join("witness");
        fs::write(&witness, "x").unwrap();
        let created = created();
        // More than are read at once, and names that the removal would use itself.
        for number in 0..AT_ONCE + 10 {
            fs::write(created.path.join(number.to_string()), "").unwrap();
        }
        let inner = created.path.join("a b\n/1/2");
        fs::create_dir_all(&inner).unwrap();
        symlink(&outside.path, created.path.join("link")).unwrap();
        symlink(&outside.path, inner.join("link")).unwrap();
        symlink("/nonexistent", inner.join("nowhere")).unwrap();
        let closed = |path: &Path| fs::set_permissions(path, fs::Permissions::from_mode(0o0));
        closed(&inner).unwrap();
        closed(inner.parent().unwrap()).unwrap();
        closed(&created.path).unwrap();
        created.remove().unwrap();
        assert!(created.path.symlink_metadata().is_err());
        assert_eq!(fs::read(&witness).unwrap(), b"x");
        outside.remove().unwrap();
    }

    #[test]
    fn a_tree_that_is_deeper_than_a_path_can_be_is_removed() {
        let created = created();
        let mut place = open(&created.parent, created.path.file_name().unwrap()).unwrap();
        let name = "d".repeat(200);
        let mut depth = 0;
        while depth < 3000 {
            match rustix::fs::mkdirat(&place, &name, Mode::RWXU) {
                Ok(()) => place = open(&place, OsStr::new(&name)).unwrap(),
                // AppArmor, which is what a container of Docker has on Ubuntu, refuses
                // what it cannot name in a path. Then a target cannot go deeper either.
                Err(Errno::NAMETOOLONG) if depth >= 16 => break,
                Err(error) => panic!("{depth}: {error}"),
            }
            depth += 1;
        }
        drop(place);
        created.remove().unwrap();
        assert!(!created.path.exists());
    }

    #[test]
    fn another_directory_with_the_same_name_stays() {
        let created = created();
        let aside = created.path.with_extension("aside");
        fs::rename(&created.path, &aside).unwrap();
        fs::write(aside.join("file"), "").unwrap();
        fs::create_dir(&created.path).unwrap();
        created.remove().unwrap();
        assert!(created.path.exists());
        // What was in the one that was created is gone all the same.
        fs::remove_dir(&aside).unwrap();
        fs::remove_dir(&created.path).unwrap();
    }

    #[test]
    fn a_directory_that_was_not_used_goes_at_once() {
        let scratch = Scratch::create(&std::env::temp_dir()).unwrap();
        let path = scratch.path().to_owned();
        assert!(path.exists());
        scratch.remove();
        assert!(!path.exists());
    }

    #[test]
    fn a_directory_goes_with_the_sweep_after_its_target() {
        let scratch = Scratch::create(&std::env::temp_dir()).unwrap();
        let path = scratch.path().to_owned();
        fs::write(path.join("file"), "").unwrap();
        Abandoned::take().remove();
        // It is still in use.
        assert!(path.join("file").exists());
        drop(scratch);
        drop(Abandoned::take());
        // Taking them is not removing them.
        assert!(path.join("file").exists());
        Abandoned::take().remove();
        // A test in another thread can have taken it out of the list.
        for _ in 0..1000 {
            if !path.exists() {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        panic!("it is still there");
    }
}
