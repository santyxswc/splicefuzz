/*
 * @file mounts.rs
 * @brief Changes what files the target sees, in a mount namespace of its own.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.8.0
 * @copyright Apache-2.0
 */

//! @brief Changes what files the target sees, in a mount namespace of its own.
//!
//! A mount goes on a directory that is already open, and the directory is opened
//! without following any link. So a link that somebody planted in a directory that
//! the user can write is an error, and never the place of a mount. The paths come
//! from the user and from the fuzzer, and none from the target.
//!
//! Everything here is in the launcher, which has one thread, and after the mounts
//! were made private: nothing reaches the host.

use std::io;
use std::os::fd::{AsRawFd as _, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Component, Path, PathBuf};

use rustix::fs::{CWD, FileType, Mode, OFlags, ResolveFlags, StatVfsMountFlags};
use rustix::io::Errno;
use rustix::mount::{MountFlags, MountPropagationFlags};

use super::order::Order;
use super::{Confinement, Sandbox, Trouble, about, failed};

/// @brief Options of the file system that hides a directory. Nothing is written to
/// it, except the places where something is shown.
const EMPTY: &std::ffi::CStr = c"size=64k,mode=0755";

/// @brief Flags of every file system that is created here.
const PLAIN: MountFlags = MountFlags::NOSUID.union(MountFlags::NODEV);

/// @brief Bytes of the temporary file system for each file that it can have.
const BYTES_FOR_A_FILE: u64 = 1 << 10;

/// @brief Fewest files that the temporary file system can have.
const FEWEST_FILES: u64 = 1 << 10;

/// @brief Tells how many files and directories the temporary file system can have.
///
/// The size is a limit for what is in the files. An empty file takes none of it, and
/// memory of the kernel that nothing else limits, so their number has a limit too.
///
/// @param size Most bytes in the file system.
///
/// @return One for each [`BYTES_FOR_A_FILE`], and at least [`FEWEST_FILES`]. The
/// directories that the launcher creates there are some of them.
pub(super) const fn files(size: u64) -> u64 {
    let files = size / BYTES_FOR_A_FILE;
    if files < FEWEST_FILES {
        FEWEST_FILES
    } else {
        files
    }
}

/// @brief What happens to a path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Change {
    /// @brief It is a part of the temporary file system.
    Temporary,
    /// @brief It is empty.
    Hidden,
    /// @brief It is what it was, read-only.
    Shown,
    /// @brief It is what it was, and can be written.
    Writable,
    /// @brief It is the program, which is put back if it would be missing.
    Program,
}

impl Change {
    /// @brief Tells whether what was below the path is gone.
    ///
    /// @return Whether it is.
    pub(super) const fn covers(self) -> bool {
        matches!(self, Self::Temporary | Self::Hidden)
    }
}

/// @brief A path, what happens to it, and its number in a failure.
pub(super) type Entry<'order> = (&'order Path, Change, u16);

/// @brief Finds the closest change at a path or above it.
///
/// @param path The path.
///
/// @param entries The changes.
///
/// @return The path of the change and what it is. If there are two for one path, the
/// one that is made last.
fn closest<'order>(path: &Path, entries: &[Entry<'order>]) -> Option<(&'order Path, Change)> {
    entries
        .iter()
        .filter(|(other, ..)| path.starts_with(other))
        .max_by_key(|(other, change, _)| (other.components().count(), *change))
        .map(|(other, change, _)| (*other, *change))
}

/// @brief Tells whether a path is missing after the changes.
///
/// @param path The path.
///
/// @param sandbox What changes.
///
/// @return Whether it is.
pub(super) fn is_covered(path: &Path, sandbox: &Sandbox) -> bool {
    closest(path, &entries(sandbox)).is_some_and(|(_, change)| change.covers())
}

/// @brief Lists the changes.
///
/// @param sandbox What changes.
///
/// @return They have the numbers that [`Sandbox::path`] reads.
pub(super) fn entries(sandbox: &Sandbox) -> Vec<Entry<'_>> {
    [
        (&sandbox.temporary, Change::Temporary),
        (&sandbox.hidden, Change::Hidden),
        (&sandbox.shown, Change::Shown),
        (&sandbox.writable, Change::Writable),
    ]
    .into_iter()
    .flat_map(|(paths, change)| paths.iter().map(move |path| (path.as_path(), change)))
    .zip(1..)
    .map(|((path, change), index)| (path, change, index))
    .collect()
}

/// @brief Separates the mounts of this process from all others.
///
/// @return Nothing.
///
/// @retval `Err(_)` The kernel refuses.
pub(super) fn separate() -> Result<(), Trouble> {
    let private = MountPropagationFlags::PRIVATE | MountPropagationFlags::REC;
    rustix::mount::mount_change("/", private).map_err(failed(Confinement::Private))
}

/// @brief Makes the changes and enters the working directory.
///
/// @param order What was asked for.
///
/// @return The path that executes the program.
///
/// @retval `Err(_)` A step failed. The mounts are then incomplete, and nothing may be
/// executed.
///
/// @pre [`separate`] did its part.
pub(super) fn arrange(order: &Order) -> Result<PathBuf, Trouble> {
    let sandbox = &order.sandbox;
    let program = open(&order.resolved).map_err(failed(Confinement::Program))?;
    let mut all = entries(sandbox);
    // It stays where it is if nothing covers it.
    if closest(&order.resolved, &all).is_some_and(|(_, change)| change.covers()) {
        all.push((&order.resolved, Change::Program, 0));
    }
    // What is above first: a change is made on top of the ones around it.
    all.sort_by_key(|(path, change, _)| (path.components().count(), *change));

    // Everything that is put back is opened while it can still be found.
    let mut sources = Vec::new();
    let covered = |place: usize, path: &Path| {
        let above = all.get(..place).unwrap_or_default();
        let covered = closest(path, above).filter(|(_, change)| change.covers());
        covered.map(|(path, _)| path)
    };
    for (place, (path, change, index)) in all.iter().enumerate() {
        sources.push(match change {
            Change::Shown => Some(open(path).map_err(about(Confinement::Show, *index))?),
            Change::Program => Some(program.try_clone().map_err(failed(Confinement::Program))?),
            // One that nothing covers stays as it is, and is not touched.
            Change::Writable if covered(place, path).is_some() => {
                Some(open(path).map_err(about(Confinement::Writable, *index))?)
            }
            Change::Temporary | Change::Hidden | Change::Writable => None,
        });
    }
    let before = rustix::fs::stat(".").ok();

    let mut unsealed = Vec::new();
    let mut parts = 0_u32;
    let mut base = None;
    for (place, ((path, change, index), source)) in all.iter().zip(&sources).enumerate() {
        let covered = covered(place, path);
        let step = match change {
            Change::Temporary => Confinement::Temporary,
            Change::Hidden => Confinement::Hide,
            Change::Shown => Confinement::Show,
            Change::Writable => Confinement::Writable,
            Change::Program => Confinement::Program,
        };
        let done = match (change, source) {
            (Change::Hidden, _) if covered.is_some() => Ok(()),
            (Change::Hidden, _) => {
                unsealed.push((*path, *index));
                hide(path)
            }
            (Change::Temporary, _) => {
                parts = parts.saturating_add(1);
                temporary(path, covered, &mut base, parts, sandbox.temporary_size)
            }
            (Change::Shown | Change::Program, Some(source)) => {
                show(path, covered, source).and_then(|shown| restrict(&shown))
            }
            (Change::Writable, Some(source)) => show(path, covered, source).map(drop),
            (Change::Writable, None) => Ok(()),
            (Change::Shown | Change::Program, None) => Err(io::ErrorKind::NotFound.into()),
        };
        done.map_err(about(step, *index))?;
    }
    // Nothing else is put in what hides a directory.
    for (path, index) in unsealed {
        seal(path).map_err(about(Confinement::Hide, index))?;
    }

    let fallback = sandbox.temporary.first().map(PathBuf::as_path);
    enter(
        order,
        fallback,
        before.map(|stat| (stat.st_dev, stat.st_ino)),
    )?;
    find(order, &program)
}

/// @brief Enters the working directory and finds the program where nothing is mounted.
///
/// @param order What was asked for.
///
/// @return The path that executes the program.
///
/// @retval `Err(_)` One of them is not there any more.
pub(super) fn stay(order: &Order) -> Result<PathBuf, Trouble> {
    let program = open(&order.resolved).map_err(failed(Confinement::Program))?;
    let before = rustix::fs::stat(".").ok();
    let before = before.map(|stat| (stat.st_dev, stat.st_ino));
    enter(order, order.scratch.as_deref(), before)?;
    find(order, &program)
}

/// @brief Opens a path without following a link, only to refer to it.
///
/// @param path The path.
///
/// @return The descriptor.
///
/// @retval `Err(_)` It is not there, or there is a link in it.
pub(super) fn open(path: &Path) -> io::Result<OwnedFd> {
    // With `NOFOLLOW` too, a link at the end would be opened itself, and be no error.
    let flags = OFlags::PATH | OFlags::CLOEXEC;
    let links = ResolveFlags::NO_SYMLINKS;
    Ok(rustix::fs::openat2(CWD, path, flags, Mode::empty(), links)?)
}

/// @brief Names an open file, for the calls that only take a path.
///
/// @param descriptor The file.
///
/// @return A path that leads to exactly that file, wherever it is.
fn named(descriptor: &OwnedFd) -> String {
    format!("/proc/self/fd/{}", descriptor.as_raw_fd())
}

/// @brief Tells whether an open file is a directory.
///
/// @param descriptor The file.
///
/// @return Whether it is.
///
/// @retval `Err(_)` The system cannot tell.
fn is_directory(descriptor: &OwnedFd) -> io::Result<bool> {
    let stat = rustix::fs::fstat(descriptor)?;
    Ok(FileType::from_raw_mode(stat.st_mode).is_dir())
}

/// @brief Mounts an empty file system on a directory.
///
/// @param directory The directory.
///
/// @param options The options of the file system.
///
/// @return Nothing.
///
/// @retval `Err(_)` The kernel refuses.
fn mount_empty(directory: &OwnedFd, options: &std::ffi::CStr) -> io::Result<()> {
    Ok(rustix::mount::mount(
        "splicefuzz",
        named(directory),
        "tmpfs",
        PLAIN,
        options,
    )?)
}

/// @brief Hides a directory, to find out whether that is allowed.
///
/// @param directory One that nobody needs any more.
///
/// @return Nothing.
///
/// @retval `Err(_)` It is not.
///
/// @pre [`separate`] did its part.
pub(super) fn try_to_hide(directory: &Path) -> io::Result<()> {
    hide(directory)?;
    seal(directory)
}

/// @brief Hides a path.
///
/// @param path The path.
///
/// @return Nothing. What hides a directory can still be written, until [`seal`].
///
/// @retval `Err(_)` It is not there, or the kernel refuses.
fn hide(path: &Path) -> io::Result<()> {
    let place = open(path)?;
    if is_directory(&place)? {
        mount_empty(&place, EMPTY)
    } else {
        // An empty file that nobody can fill.
        Ok(rustix::mount::mount_bind("/dev/null", named(&place))?)
    }
}

/// @brief Makes what hides a directory read-only.
///
/// @param path The path.
///
/// @return Nothing.
///
/// @retval `Err(_)` The kernel refuses.
fn seal(path: &Path) -> io::Result<()> {
    let place = open(path)?;
    if is_directory(&place)? {
        restrict(&place)?;
    }
    Ok(())
}

/// @brief Makes one mount read-only.
///
/// @param place The root of the mount.
///
/// @return Nothing.
///
/// @retval `Err(_)` The kernel refuses. It does if a restriction that the mount has
/// from the host is left out, so they are all repeated.
fn restrict(place: &OwnedFd) -> io::Result<()> {
    let has = rustix::fs::fstatvfs(place)?.f_flag;
    let mut flags = MountFlags::BIND | MountFlags::RDONLY;
    for (there, flag) in [
        (StatVfsMountFlags::NOSUID, MountFlags::NOSUID),
        (StatVfsMountFlags::NODEV, MountFlags::NODEV),
        (StatVfsMountFlags::NOEXEC, MountFlags::NOEXEC),
        (StatVfsMountFlags::NOATIME, MountFlags::NOATIME),
        (StatVfsMountFlags::NODIRATIME, MountFlags::NODIRATIME),
        (StatVfsMountFlags::RELATIME, MountFlags::RELATIME),
    ] {
        if has.contains(there) {
            flags |= flag;
        }
    }
    Ok(rustix::mount::mount_remount(named(place), flags, c"")?)
}

/// @brief Mounts a directory of the temporary file system.
///
/// All of them are parts of one file system, so the size is the one of all together,
/// and each is empty for itself.
///
/// @param path The directory.
///
/// @param covered What covers it, if it has to be created there.
///
/// @param\[in,out\] base The root of the file system, after the first one.
///
/// @param part The number of this one.
///
/// @param size Most bytes in the file system.
///
/// @return Nothing.
///
/// @retval `Err(_)` It is not there, or the kernel refuses.
fn temporary(
    path: &Path,
    covered: Option<&Path>,
    base: &mut Option<OwnedFd>,
    part: u32,
    size: u64,
) -> io::Result<()> {
    let place = match covered {
        Some(above) => create(above, path, true)?,
        None => open(path)?,
    };
    let base = match base {
        Some(base) => base,
        none => {
            // A size of zero would be no limit.
            let size = size.max(1);
            let files = files(size);
            let options = format!("size={size},nr_inodes={files},mode=0755");
            mount_empty(&place, &std::ffi::CString::new(options)?)?;
            // The path leads to the new file system now. If it led to anything else,
            // somebody would have changed it meanwhile, and the directories below would
            // be created there.
            let root = open(path)?;
            if same(&root, &place)? || !is_new(&root, files)? {
                return Err(Errno::STALE.into());
            }
            none.insert(root)
        }
    };
    let name = part.to_string();
    rustix::fs::mkdirat(&*base, &name, Mode::RWXU)?;
    let flags = OFlags::PATH | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::DIRECTORY;
    let part = rustix::fs::openat(&*base, &name, flags, Mode::empty())?;
    // As every directory for temporary files, and whatever the mask of the user is.
    let everybody = Mode::RWXU | Mode::RWXG | Mode::RWXO | Mode::SVTX;
    rustix::fs::chmod(named(&part), everybody)?;
    // The first place has the root of the file system on it, and this goes on top.
    let place = open(path)?;
    Ok(rustix::mount::mount_bind(named(&part), named(&place))?)
}

/// @brief Puts a file or a directory at its place.
///
/// @param path The place.
///
/// @param covered What covers it, if it has to be created there.
///
/// @param source The file, opened before anything was changed.
///
/// @return The new mount, which can be written if the file could.
///
/// @retval `Err(_)` The kernel refuses. With `EINVAL`, there is another mount in the
/// directory.
fn show(path: &Path, covered: Option<&Path>, source: &OwnedFd) -> io::Result<OwnedFd> {
    let place = match covered {
        Some(above) => create(above, path, is_directory(source)?)?,
        None => open(path)?,
    };
    rustix::mount::mount_bind(named(source), named(&place))?;
    // The path leads to the new mount now, and the descriptor to what is under it.
    let shown = open(path)?;
    // If it led to another file, somebody would have changed it meanwhile, and what is
    // done with this one would be done with that one.
    if !same(&shown, source)? {
        return Err(Errno::STALE.into());
    }
    Ok(shown)
}

/// @brief Tells whether a directory is in a temporary file system as this module
/// creates it.
///
/// @param directory The directory.
///
/// @param files How many files the file system can have.
///
/// @return Whether the file system is of that kind and for that many files.
///
/// @retval `Err(_)` The system cannot tell.
fn is_new(directory: &OwnedFd, files: u64) -> io::Result<bool> {
    let found = rustix::fs::fstatfs(directory)?;
    let kind = i128::from(found.f_type) == i128::from(libc::TMPFS_MAGIC);
    Ok(kind && found.f_files == files)
}

/// @brief Tells whether two descriptors lead to the same file.
///
/// @param one A file.
///
/// @param other Another one.
///
/// @return Whether they are the same file of the same file system.
///
/// @retval `Err(_)` The system cannot tell.
fn same(one: &OwnedFd, other: &OwnedFd) -> io::Result<bool> {
    let one = rustix::fs::fstat(one)?;
    let other = rustix::fs::fstat(other)?;
    Ok((one.st_dev, one.st_ino) == (other.st_dev, other.st_ino))
}

/// @brief Creates a place for a mount in one of the file systems of this module.
///
/// @param above Where the file system is mounted.
///
/// @param path The place.
///
/// @param directory Whether it is a directory. If not, it is a file.
///
/// @return The place.
///
/// @retval `Err(_)` It cannot be created.
fn create(above: &Path, path: &Path, directory: bool) -> io::Result<OwnedFd> {
    let rest = path.strip_prefix(above).map_err(io::Error::other)?;
    let mut place = open(above)?;
    let mut names = rest.components().peekable();
    while let Some(name) = names.next() {
        let Component::Normal(name) = name else {
            return Err(io::ErrorKind::InvalidInput.into());
        };
        let made = if names.peek().is_some() || directory {
            let mode = Mode::RWXU | Mode::RGRP | Mode::XGRP | Mode::ROTH | Mode::XOTH;
            rustix::fs::mkdirat(&place, name.as_bytes(), mode)
        } else {
            let flags = OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY | OFlags::CLOEXEC;
            let mode = Mode::RUSR | Mode::WUSR;
            rustix::fs::openat(&place, name.as_bytes(), flags, mode).map(drop)
        };
        match made {
            // Something else was put there before, in the same directory.
            Ok(()) | Err(Errno::EXIST) => {}
            Err(error) => return Err(error.into()),
        }
        let flags = OFlags::PATH | OFlags::CLOEXEC | OFlags::NOFOLLOW;
        place = rustix::fs::openat(&place, name.as_bytes(), flags, Mode::empty())?;
    }
    Ok(place)
}

/// @brief Enters the working directory of the target.
///
/// It is always entered again, by its path. The one that this process had would
/// still lead to the files under what hides them.
///
/// @param order What was asked for.
///
/// @param fallback Where the target starts if that is hidden.
///
/// @param before The file system and the number of the directory until now.
///
/// @return Nothing. Without a directory to fall back to, it is the root.
///
/// @retval `Err(_)` It cannot be entered, or it is another one.
fn enter(
    order: &Order,
    fallback: Option<&Path>,
    before: Option<(u64, u64)>,
) -> Result<(), Trouble> {
    let failed = || failed::<io::Error>(Confinement::WorkingDirectory);
    let sandbox = &order.sandbox;
    let visible = order
        .directory
        .as_deref()
        .filter(|directory| !sandbox.hides(directory));
    let directory = visible.or(fallback).unwrap_or(Path::new("/"));
    let place = open(directory).map_err(failed())?;
    rustix::process::chdir(named(&place)).map_err(|error| failed()(error.into()))?;
    let stat = rustix::fs::stat(".").map_err(|error| failed()(error.into()))?;
    if visible.is_some() && before != Some((stat.st_dev, stat.st_ino)) {
        return Err(failed()(Errno::STALE.into()));
    }
    Ok(())
}

/// @brief Finds the path that executes the program after the changes.
///
/// @param order What was asked for.
///
/// @param program The program, opened before the changes.
///
/// @return The path that the user gave, if it still leads to the same file, and
/// otherwise the one without links.
///
/// @retval `Err(_)` None of them does.
fn find(order: &Order, program: &OwnedFd) -> Result<PathBuf, Trouble> {
    let wanted = rustix::fs::fstat(program).map_err(failed(Confinement::Program))?;
    [&order.program, &order.resolved]
        .into_iter()
        .find(|path| {
            rustix::fs::stat(path.as_path())
                .is_ok_and(|stat| (stat.st_dev, stat.st_ino) == (wanted.st_dev, wanted.st_ino))
        })
        .cloned()
        .ok_or_else(|| failed::<io::Error>(Confinement::Program)(Errno::NOENT.into()))
}

/// @brief Mounts a new `/proc`, for the PID namespace of this process.
///
/// @return Nothing.
///
/// @retval `Err(_)` The kernel refuses. It does if parts of the current one are
/// covered, as in most containers.
pub(super) fn mount_proc() -> io::Result<()> {
    let flags = PLAIN | MountFlags::NOEXEC;
    let place = open(Path::new("/proc"))?;
    Ok(rustix::mount::mount(
        "proc",
        named(&place),
        "proc",
        flags,
        None,
    )?)
}

/// @brief Makes the new `/proc` read-only.
///
/// It is for a user who is root. The settings of the kernel are files of root, which
/// a target could then write although it has no capability.
///
/// @return Nothing.
///
/// @retval `Err(_)` The kernel refuses.
pub(super) fn seal_proc() -> io::Result<()> {
    restrict(&open(Path::new("/proc"))?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_closest_change_decides() {
        let paths = |paths: &[&str]| paths.iter().map(PathBuf::from).collect::<Vec<_>>();
        let layers = crate::sandbox::Layers::default();
        let mut sandbox = Sandbox::new("/bin/false".into(), layers, 0, None);
        sandbox.temporary = paths(&["/tmp", "/var/tmp"]);
        sandbox.hidden = paths(&["/home/u", "/home/u/open/closed", "/var/tmp"]);
        sandbox.shown = paths(&["/home/u/open", "/tmp/file"]);
        sandbox.writable = paths(&["/home/u/work"]);
        for (path, covered) in [
            ("/", false),
            ("/home", false),
            ("/home/u", true),
            ("/home/user", false),
            ("/home/u/x", true),
            ("/home/u/work/x", false),
            ("/home/u/open", false),
            ("/home/u/open/x", false),
            ("/home/u/open/closed/x", true),
            ("/tmp", true),
            ("/tmp/other", true),
            ("/tmp/file", false),
            ("/var/tmp/x", true),
        ] {
            let found = is_covered(path.as_ref(), &sandbox);
            assert_eq!(found, covered, "{path}");
        }
        let entries = entries(&sandbox);
        assert_eq!(entries.len(), 8);
        for (path, _, index) in entries {
            assert_eq!(sandbox.path(index), Some(path));
        }
    }

    #[test]
    fn the_number_of_files_follows_the_size() {
        for (size, expected) in [
            (0, 1024),
            (1, 1024),
            (1 << 20, 1024),
            ((1 << 20) + 1024, 1025),
            (64 << 20, 65_536),
            (u64::MAX, u64::MAX >> 10),
        ] {
            assert_eq!(files(size), expected, "{size}");
        }
    }

    #[test]
    fn two_descriptors_of_one_file_are_the_same() {
        let root = std::env::temp_dir().canonicalize().unwrap();
        let root = root.join(format!("mounts-same-{}", std::process::id()));
        std::fs::create_dir_all(root.join("inner")).unwrap();
        let one = open(&root).unwrap();
        assert!(same(&one, &open(&root).unwrap()).unwrap());
        assert!(!same(&one, &open(&root.join("inner")).unwrap()).unwrap());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_link_is_never_followed() {
        let root = std::env::temp_dir().canonicalize().unwrap();
        let root = root.join(format!("mounts-{}", std::process::id()));
        std::fs::create_dir_all(root.join("real/inner")).unwrap();
        std::os::unix::fs::symlink(root.join("real"), root.join("link")).unwrap();
        assert!(open(&root.join("real/inner")).is_ok());
        for path in ["link", "link/inner"] {
            let error = open(&root.join(path)).unwrap_err();
            assert_eq!(error.raw_os_error(), Some(libc::ELOOP), "{path}");
        }
        std::fs::remove_dir_all(root).unwrap();
    }
}
