/*
 * @file landlock.rs
 * @brief Denies files, the network and signals to a target with Landlock.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.8.0
 * @copyright Apache-2.0
 */

//! @brief Denies files, the network and signals to a target with Landlock.
//!
//! Landlock is a part of the kernel with which a process gives up rights, without a
//! privilege and without a namespace. A set of rules names what is denied from then
//! on, and then the places where some of it is allowed. The process that executes the
//! target builds it, after the mounts, and applies it as its last step.
//!
//! Each version of the interface (ABI) can deny more than the one before. The fuzzer
//! asks the kernel once, says what that version denies, and writes the version in the
//! order. The launcher uses exactly that one, so what was said is what is in place, or
//! the start fails.
//!
//! The numbers are the ones of `include/uapi/linux/landlock.h` of Linux, and the
//! versions the ones of `Documentation/userspace-api/landlock.rst`. The headers of a
//! system can be older than its kernel, so they are written here.

use std::cell::RefCell;
use std::ffi::OsStr;
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};

use rustix::fs::{CWD, Dir, FileType, Mode, OFlags, ResolveFlags};
use rustix::io::Errno;

use super::launcher::alone;
use super::mounts::Change;
use super::order::Order;
use super::{Confinement, Hiding, Layer, Sandbox, Trouble, about, failed, mounts};
use crate::probe;

/// @brief Executing a file. ABI 1, as every one without a version of its own.
const EXECUTE: u64 = 1 << 0;
/// @brief Opening a file to write.
const WRITE_FILE: u64 = 1 << 1;
/// @brief Opening a file to read.
const READ_FILE: u64 = 1 << 2;
/// @brief Listing a directory.
const READ_DIR: u64 = 1 << 3;
/// @brief Removing a directory.
const REMOVE_DIR: u64 = 1 << 4;
/// @brief Removing a file.
const REMOVE_FILE: u64 = 1 << 5;
/// @brief Creating a character device.
const MAKE_CHAR: u64 = 1 << 6;
/// @brief Creating a directory.
const MAKE_DIR: u64 = 1 << 7;
/// @brief Creating a file.
const MAKE_REG: u64 = 1 << 8;
/// @brief Creating a socket with a path.
const MAKE_SOCK: u64 = 1 << 9;
/// @brief Creating a fifo.
const MAKE_FIFO: u64 = 1 << 10;
/// @brief Creating a block device.
const MAKE_BLOCK: u64 = 1 << 11;
/// @brief Creating a symbolic link.
const MAKE_SYM: u64 = 1 << 12;
/// @brief Linking or renaming to another directory. ABI 2.
const REFER: u64 = 1 << 13;
/// @brief Truncating a file. ABI 3.
const TRUNCATE: u64 = 1 << 14;
/// @brief Sending a command to a device. ABI 5.
const IOCTL_DEV: u64 = 1 << 15;
/// @brief Connecting to a socket with a path. ABI 9.
const RESOLVE_UNIX: u64 = 1 << 16;

/// @brief Taking a TCP port. ABI 4.
const BIND_TCP: u64 = 1 << 0;
/// @brief Connecting to a TCP port. ABI 4.
const CONNECT_TCP: u64 = 1 << 1;
/// @brief Taking a UDP port. ABI 10.
const BIND_UDP: u64 = 1 << 2;
/// @brief Sending to a UDP port. ABI 10.
const CONNECT_SEND_UDP: u64 = 1 << 3;

/// @brief Connecting to an abstract socket of a process outside. ABI 6.
const ABSTRACT_UNIX_SOCKET: u64 = 1 << 0;
/// @brief Sending a signal to a process outside. ABI 6.
const SIGNAL: u64 = 1 << 1;

/// @brief What reads a file system. All of it is of ABI 1.
const READS: u64 = EXECUTE | READ_FILE | READ_DIR;

/// @brief What writes to a file system, up to ABI 3.
const WRITES: u64 = WRITE_FILE
    | TRUNCATE
    | REMOVE_DIR
    | REMOVE_FILE
    | MAKE_CHAR
    | MAKE_DIR
    | MAKE_REG
    | MAKE_SOCK
    | MAKE_FIFO
    | MAKE_BLOCK
    | MAKE_SYM
    | REFER;

/// @brief What a target can do where it can write. It creates no devices anywhere.
const WRITABLE: u64 = WRITES & !(MAKE_CHAR | MAKE_BLOCK);

/// @brief The rights that a file can have, and not only a directory. The kernel
/// refuses a rule about a file with any other.
const OF_FILES: u64 = EXECUTE | WRITE_FILE | READ_FILE | TRUNCATE;

/// @brief The devices that a target can open to write, and their numbers.
const DEVICES: [(&str, u32, u32); 5] = [
    ("/dev/null", 1, 3),
    ("/dev/zero", 1, 5),
    ("/dev/full", 1, 7),
    ("/dev/random", 1, 8),
    ("/dev/urandom", 1, 9),
];

/// @brief Most entries of a directory that has something hidden in it, when they have
/// to be allowed one by one.
pub(super) const MOST_ENTRIES: usize = 4096;

/// @brief Something that Landlock denies to a target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Denial {
    /// @brief Every write to a file system, except where it is allowed.
    Writes,
    /// @brief TCP: taking a port and connecting to one.
    Tcp,
    /// @brief The commands for a device that it opens itself.
    DeviceIoctl,
    /// @brief Abstract Unix sockets of other processes.
    AbstractSockets,
    /// @brief Signals to other processes.
    Signals,
    /// @brief Unix sockets with a path, of other processes.
    UnixSockets,
    /// @brief UDP: taking a port and sending to one.
    Udp,
}

impl Denial {
    /// @brief Every one, in the order in which Landlock learned them.
    pub const ALL: [Self; 7] = [
        Self::Writes,
        Self::Tcp,
        Self::DeviceIoctl,
        Self::AbstractSockets,
        Self::Signals,
        Self::UnixSockets,
        Self::Udp,
    ];

    /// @brief Gives the name in the texts and in the JSON of a report.
    ///
    /// @return The name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Writes => "writes",
            Self::Tcp => "tcp",
            Self::DeviceIoctl => "device_ioctl",
            Self::AbstractSockets => "abstract_sockets",
            Self::Signals => "signals",
            Self::UnixSockets => "unix_sockets",
            Self::Udp => "udp",
        }
    }

    /// @brief Gives the first version that can deny all of it.
    ///
    /// @return The version.
    const fn since(self) -> u32 {
        match self {
            // Truncating came last.
            Self::Writes => 3,
            Self::Tcp => 4,
            Self::DeviceIoctl => 5,
            Self::AbstractSockets | Self::Signals => 6,
            Self::UnixSockets => 9,
            Self::Udp => 10,
        }
    }

    /// @brief Gives the rights that it takes away.
    ///
    /// @return Them, and nothing else.
    const fn rights(self) -> Rights {
        let (files, network, scopes) = match self {
            Self::Writes => (WRITES, 0, 0),
            Self::Tcp => (0, BIND_TCP | CONNECT_TCP, 0),
            Self::DeviceIoctl => (IOCTL_DEV, 0, 0),
            Self::AbstractSockets => (0, 0, ABSTRACT_UNIX_SOCKET),
            Self::Signals => (0, 0, SIGNAL),
            Self::UnixSockets => (RESOLVE_UNIX, 0, 0),
            Self::Udp => (0, BIND_UDP | CONNECT_SEND_UDP, 0),
        };
        Rights {
            files,
            network,
            scopes,
        }
    }
}

/// @brief The Landlock of a kernel that can deny every write.
///
/// @invariant Its version is at least [`Landlock::OLDEST`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Landlock(u32);

impl Landlock {
    /// @brief The first version that can deny truncating a file. An older one lets a
    /// target empty every file of the user, so it is not used.
    pub const OLDEST: u32 = 3;

    /// @brief Accepts a version.
    ///
    /// @param version The version of the interface.
    ///
    /// @return `None` if it is too old.
    #[must_use]
    pub const fn new(version: u32) -> Option<Self> {
        if version < Self::OLDEST {
            None
        } else {
            Some(Self(version))
        }
    }

    /// @brief Asks the kernel for its version.
    ///
    /// @return `None` if it has none that can be used.
    #[must_use]
    pub fn of_this_kernel() -> Option<Self> {
        probe::landlock_abi().ok().flatten().and_then(Self::new)
    }

    /// @brief Gives the version of the interface.
    ///
    /// @return The version.
    #[must_use]
    pub const fn version(self) -> u32 {
        self.0
    }

    /// @brief Lists what a target is denied with this version.
    ///
    /// @return All that this version can deny and that this program knows.
    pub fn denials(self) -> impl Iterator<Item = Denial> {
        let version = self.0;
        Denial::ALL
            .into_iter()
            .filter(move |denial| denial.since() <= version)
    }

    /// @brief Lists what this version cannot deny yet.
    ///
    /// @return What is left of [`Denial::ALL`] after [`Landlock::denials`]: a newer
    /// kernel denies it, and this one leaves it open.
    pub fn lacks(self) -> impl Iterator<Item = Denial> {
        let version = self.0;
        Denial::ALL
            .into_iter()
            .filter(move |denial| denial.since() > version)
    }

    /// @brief Gives the rights that are taken away.
    ///
    /// @param reads Whether reading is one of them.
    ///
    /// @return Only ones that a kernel with this version knows. It refuses any other.
    fn rights(self, reads: bool) -> Rights {
        let start = Rights {
            files: if reads { READS } else { 0 },
            network: 0,
            scopes: 0,
        };
        self.denials()
            .map(Denial::rights)
            .fold(start, |all, some| Rights {
                files: all.files | some.files,
                network: all.network | some.network,
                scopes: all.scopes | some.scopes,
            })
    }
}

/// @brief What is denied unless a rule allows it. It is the start of
/// `struct landlock_ruleset_attr`, and what follows in newer kernels is then zero.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Rights {
    /// @brief Rights about files: `handled_access_fs`.
    files: u64,
    /// @brief Rights about ports: `handled_access_net`, of ABI 4.
    network: u64,
    /// @brief What cannot leave the group of processes: `scoped`, of ABI 6.
    scopes: u64,
}

/// @brief A place and what is allowed in it: `struct landlock_path_beneath_attr`.
#[repr(C, packed)]
struct Place {
    /// @brief The rights.
    allowed: u64,
    /// @brief The file or directory.
    descriptor: i32,
}

/// @brief `LANDLOCK_RULE_PATH_BENEATH`: the rule is a [`Place`].
const PATH_BENEATH: libc::c_int = 1;

/// @brief A set of rules, which restricts nobody until it is applied.
#[derive(Debug)]
pub(crate) struct Rules {
    /// @brief The set. It is closed when a program is executed.
    descriptor: OwnedFd,
    /// @brief The rights about files that it takes away.
    files: u64,
}

impl Rules {
    /// @brief Creates a set without rules, which denies everything that it is about.
    ///
    /// @param rights What it is about.
    ///
    /// @return The set.
    ///
    /// @retval `Err(_)` The kernel does not know one of the rights, or has no
    /// Landlock.
    fn new(rights: Rights) -> io::Result<Self> {
        // SAFETY: The pointer is to a structure of this function with the size that
        // is given, which the kernel only reads.
        let descriptor = unsafe {
            libc::syscall(
                libc::SYS_landlock_create_ruleset,
                &raw const rights,
                size_of::<Rights>(),
                0_u32,
            )
        };
        let descriptor = i32::try_from(descriptor)
            .ok()
            .filter(|descriptor| *descriptor >= 0)
            .ok_or_else(io::Error::last_os_error)?;
        Ok(Self {
            // SAFETY: The kernel has just opened it, and nobody else knows it.
            descriptor: unsafe { OwnedFd::from_raw_fd(descriptor) },
            files: rights.files,
        })
    }

    /// @brief Allows something in a place and below it.
    ///
    /// @param place A file or a directory.
    ///
    /// @param rights What is allowed. What the set does not deny, or what only a
    /// directory can have if it is a file, is left out.
    ///
    /// @return Nothing.
    ///
    /// @retval `Err(_)` The kernel refuses. With `EBADFD`, the place is in no
    /// directory, such as a memory file or a pipe, and Landlock restricts none of
    /// these.
    fn allow(&self, place: &OwnedFd, rights: u64) -> io::Result<()> {
        self.allow_kind(place, kind(&rustix::fs::fstat(place)?), rights)
    }

    /// @brief Allows something in a place whose kind is known.
    ///
    /// @param place A file or a directory.
    ///
    /// @param kind Which of them.
    ///
    /// @param rights What is allowed.
    ///
    /// @return As [`Rules::allow`].
    ///
    /// @retval `Err(_)` The kernel refuses.
    fn allow_kind(&self, place: &OwnedFd, kind: FileType, rights: u64) -> io::Result<()> {
        let of_kind = if kind.is_dir() { u64::MAX } else { OF_FILES };
        let allowed = rights & self.files & of_kind;
        if allowed == 0 {
            // It would be an empty rule, which the kernel refuses.
            return Ok(());
        }
        let rule = Place {
            allowed,
            descriptor: place.as_raw_fd(),
        };
        // SAFETY: The pointer is to a structure of this function, which has the form
        // that the kernel reads for this kind of rule. Both descriptors are open.
        let result = unsafe {
            libc::syscall(
                libc::SYS_landlock_add_rule,
                self.descriptor.as_raw_fd(),
                PATH_BENEATH,
                &raw const rule,
                0_u32,
            )
        };
        if result == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    /// @brief Restricts this thread, and all that it creates later, for ever.
    ///
    /// @return Nothing.
    ///
    /// @retval `Err(_)` The kernel refuses. Then nothing is restricted.
    ///
    /// @pre This thread cannot gain privileges.
    ///
    /// @note It only makes a system call, so it can run between a `fork` and an
    /// `exec`.
    pub(crate) fn apply(&self) -> io::Result<()> {
        // SAFETY: The call takes a descriptor that is open and an integer.
        let result = unsafe {
            libc::syscall(
                libc::SYS_landlock_restrict_self,
                self.descriptor.as_raw_fd(),
                0_u32,
            )
        };
        if result == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }
}

/// @brief Reads what kind of file something is.
///
/// @param stat What the system says about it.
///
/// @return The kind.
fn kind(stat: &rustix::fs::Stat) -> FileType {
    FileType::from_raw_mode(stat.st_mode)
}

/// @brief Finds out what this kernel has.
///
/// @return Its Landlock.
///
/// @retval `Err(_)` It has none, or one that is too old.
fn found() -> Result<Landlock, Trouble> {
    let version = probe::landlock_abi().map_err(failed(Confinement::Landlock))?;
    let landlock = version.and_then(Landlock::new);
    landlock
        .ok_or(Errno::OPNOTSUPP)
        .map_err(failed(Confinement::Landlock))
}

/// @brief Restricts this process and looks whether a write fails.
///
/// @return Nothing.
///
/// @retval `Err(_)` A step failed, or the write worked.
///
/// @pre This process exists only for this, and cannot gain privileges.
pub(super) fn try_to_deny() -> Result<(), Trouble> {
    let write = || std::fs::File::options().write(true).open("/dev/null");
    let rules = Rules::new(found()?.rights(true)).map_err(failed(Confinement::Rules))?;
    // If it did not work before, it would say nothing that it fails afterwards.
    write().map_err(failed(Confinement::Rules))?;
    rules.apply().map_err(failed(Confinement::Restrict))?;
    match write() {
        Err(error) if error.raw_os_error() == Some(libc::EACCES) => Ok(()),
        Err(error) => Err(failed(Confinement::Restrict)(error)),
        Ok(_) => Err(failed(Confinement::Restrict)(Errno::NOTSUP)),
    }
}

/// @brief Takes from process 1 of a sandbox all that it does not need any more.
///
/// It still reads `/proc`, to find what a target left, and sends signals: a target is
/// no part of its group of processes for Landlock.
///
/// @param landlock What the kernel has.
///
/// @return Nothing.
///
/// @retval `Err(_)` A step failed.
///
/// @pre The process that executes the target exists. It would inherit this.
pub(super) fn withdraw(landlock: Landlock) -> Result<(), Trouble> {
    let mut rights = landlock.rights(true);
    rights.scopes &= !SIGNAL;
    let rules = Rules::new(rights).map_err(failed(Confinement::Rules))?;
    let allow = |path: &Path, rights| {
        let place = mounts::open(path)?;
        rules.allow(&place, rights)
    };
    allow(Path::new("/proc"), READS).map_err(failed(Confinement::Allow))?;
    #[cfg(coverage)]
    if let Some(counters) = std::env::var_os("LLVM_PROFILE_FILE")
        && let Some(directory) = Path::new(&counters).parent()
    {
        // The counters of this process are written when it ends.
        allow(directory, READS | WRITABLE).map_err(failed(Confinement::Allow))?;
    }
    rules.apply().map_err(failed(Confinement::Restrict))
}

/// @brief What a confined fuzzer can do where it can write. It creates files and
/// directories and removes files, and nothing that is executed, or that is a link, a fifo
/// or a socket.
const OF_AN_OUTPUT: u64 = READ_FILE | READ_DIR | WRITE_FILE | REMOVE_FILE | MAKE_REG | MAKE_DIR;

/// @brief Takes from the fuzzer all that it does not need any more, for ever.
///
/// After this it executes nothing, reaches no port of the network, and opens files only
/// where it is told here. It sends no signal to a process outside and connects to no
/// abstract socket of one, if the kernel can deny that. It cannot trace a process outside
/// or read its memory either. What is open stays open.
///
/// @param reads What it can read, with all that is below it.
///
/// @param writes What it can read and write, with all that is below it.
///
/// @return What the kernel denies.
///
/// @retval `Err(_)` A step failed. If it is not [`Confinement::Restrict`], nothing has
/// changed but that this process cannot gain privileges.
///
/// @pre This process has one thread, which is checked: the others would keep their
/// rights.
pub fn confine_engine(reads: &[&Path], writes: &[&Path]) -> Result<Landlock, Trouble> {
    alone()?;
    let landlock = found()?;
    let rules = Rules::new(landlock.rights(true)).map_err(failed(Confinement::Rules))?;
    let allow = |path: &Path, rights| {
        let place = mounts::open(&path.canonicalize()?)?;
        rules.allow(&place, rights)
    };
    for path in reads {
        allow(path, READ_FILE | READ_DIR).map_err(failed(Confinement::Allow))?;
    }
    for path in writes {
        allow(path, OF_AN_OUTPUT).map_err(failed(Confinement::Allow))?;
    }
    #[cfg(coverage)]
    if let Some(counters) = std::env::var_os("LLVM_PROFILE_FILE")
        && let Some(directory) = Path::new(&counters).parent()
    {
        // The counters of this process are written when it ends.
        allow(directory, READS | WRITABLE).map_err(failed(Confinement::Allow))?;
    }
    rustix::thread::set_no_new_privs(true).map_err(failed(Confinement::Restrict))?;
    rules.apply().map_err(failed(Confinement::Restrict))?;
    Ok(landlock)
}

/// @brief A place that a target can use in every start.
#[derive(Debug)]
pub(super) struct Found {
    /// @brief The place.
    place: OwnedFd,
    /// @brief What it is.
    kind: FileType,
    /// @brief What the target can do there.
    rights: u64,
    /// @brief Its path, if it is the root of another file system than the one of the
    /// directory that it is in.
    mounted: Option<PathBuf>,
}

/// @brief Takes a place that was found.
type Take<'take> = dyn Fn(Found) -> io::Result<()> + 'take;

/// @brief Builds the rules for a target.
///
/// @param order What was asked for.
///
/// @param inherit What the target gets open. What it can read there it can also open
/// again, through `/proc`.
///
/// @param started Rules that have already what is the same in every start, as [`Kept`]
/// makes them.
///
/// @return The rules, which nobody has applied. `None` without [`Layer::Landlock`].
///
/// @retval `Err(_)` A step failed.
///
/// @pre The mounts are made: a rule is about a file and not about a path.
pub(super) fn prepare(
    order: &Order,
    inherit: &[OwnedFd],
    started: Option<OwnedFd>,
) -> Result<Option<Rules>, Trouble> {
    let sandbox = &order.sandbox;
    if !sandbox.layers.has(Layer::Landlock) {
        return Ok(None);
    }
    let landlock = sandbox.landlock.ok_or(Errno::OPNOTSUPP);
    let landlock = landlock.map_err(failed(Confinement::Landlock))?;
    let mounted = sandbox.layers.has(Layer::Mount);
    let rights = landlock.rights(!mounted);
    let rules = if let Some(descriptor) = started {
        Rules {
            descriptor,
            files: rights.files,
        }
    } else {
        let rules = Rules::new(rights).map_err(failed(Confinement::Rules))?;
        find(sandbox, &|found| {
            rules.allow_kind(&found.place, found.kind, found.rights)
        })?;
        rules
    };
    if mounted {
        return Ok(Some(rules));
    }

    // What is of this start only.
    let allow = |path: &Path, rights| {
        let place = mounts::open(path)?;
        rules.allow(&place, rights)
    };
    if let Some(scratch) = &order.scratch {
        allow(scratch, READS | WRITABLE).map_err(failed(Confinement::Scratch))?;
    }
    allow(&order.resolved, EXECUTE | READ_FILE).map_err(failed(Confinement::Program))?;
    for descriptor in inherit {
        match rules.allow(descriptor, READ_FILE) {
            Err(error) if error.raw_os_error() == Some(libc::EBADFD) => {}
            result => result.map_err(failed(Confinement::Allow))?,
        }
    }
    Ok(Some(rules))
}

/// @brief Finds the places that a target can use in every start.
///
/// @param sandbox The sandbox.
///
/// @param take Takes each of them.
///
/// @return The directories that were listed for it. None where files are hidden by
/// mounts.
///
/// @retval `Err(_)` Something is not there, or was not taken.
fn find(sandbox: &Sandbox, take: &Take<'_>) -> Result<Vec<(PathBuf, Stamp)>, Trouble> {
    let mounted = sandbox.layers.has(Layer::Mount);
    for (path, major, minor) in DEVICES {
        find_device(take, Path::new(path), (major, minor)).map_err(failed(Confinement::Allow))?;
    }
    let find = |path: &Path, rights| {
        let place = mounts::open(path)?;
        let kind = kind(&rustix::fs::fstat(&place)?);
        take(Found {
            place,
            kind,
            rights,
            mounted: None,
        })
    };
    let entries = mounts::entries(sandbox);
    for (path, change, index) in &entries {
        // Without the mounts, the temporary directories are the ones of the host.
        if *change == Change::Writable || (*change == Change::Temporary && mounted) {
            find(path, READS | WRITABLE).map_err(about(Confinement::Allow, *index))?;
        }
    }
    if mounted {
        return Ok(Vec::new());
    }
    let mut reveal = Reveal::new(sandbox, take)?;
    reveal.below(Path::new("/"))?;
    for (path, change, index) in entries {
        if change != Change::Shown {
            continue;
        }
        if reveal.has_hidden(path) {
            reveal.below(path)?;
        } else {
            find(path, READS).map_err(about(Confinement::Show, index))?;
        }
    }
    Ok(reveal.listed)
}

/// @brief What tells that a directory is the same one, with the same names in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Stamp {
    /// @brief The file system and the number.
    own: (u64, u64),
    /// @brief When a name was added, removed or changed for the last time, and when
    /// anything else was: seconds and nanoseconds. The type of the nanoseconds is not
    /// the same with every way to call the system, and this one holds each of them.
    changed: [(i128, i128); 2],
}

impl Stamp {
    /// @brief Reads it.
    ///
    /// @param stat What the system says about the directory.
    ///
    /// @return The stamp.
    fn of(stat: &rustix::fs::Stat) -> Self {
        Self {
            own: (stat.st_dev, stat.st_ino),
            changed: [
                (stat.st_mtime.into(), stat.st_mtime_nsec.into()),
                (stat.st_ctime.into(), stat.st_ctime_nsec.into()),
            ],
        }
    }
}

/// @brief Most places that are kept open. A process has a limit on its descriptors.
const MOST_KEPT: usize = 256;

/// @brief The places that a target can use in every start, kept open between the starts.
///
/// To find them, every directory above something hidden is listed, and each entry is
/// opened and looked at. That is most of what the rules cost. Whoever starts many targets
/// does it once, and again when a directory has changed. Only the places are kept: each
/// start has a set of rules of its own, because a rule for the temporary directory of one
/// target would let the next one use it.
#[derive(Debug)]
pub(crate) struct Kept {
    /// @brief The places.
    places: Vec<Found>,
    /// @brief The file systems and numbers of what is never allowed.
    blocked: Vec<(u64, u64)>,
    /// @brief The directories that were listed.
    listed: Vec<(PathBuf, Stamp)>,
    /// @brief Every other path of the sandbox, and what was there.
    named: Vec<(PathBuf, (u64, u64))>,
}

impl Kept {
    /// @brief Finds the places.
    ///
    /// @param sandbox The sandbox.
    ///
    /// @return `None` if they cannot be kept: there are too many, mounts hide the files,
    /// or something is not there. The launcher finds out which, and says it.
    pub(crate) fn find(sandbox: &Sandbox) -> Option<Self> {
        if sandbox.hiding() != Some(Hiding::Landlock) {
            return None;
        }
        // Before the directories are listed, so that a later change is seen.
        let above = sandbox.above().map(Path::to_owned);
        let entries = mounts::entries(sandbox).into_iter();
        let mut named: Vec<PathBuf> = entries.map(|(path, ..)| path.to_owned()).collect();
        named.extend(above);
        named.sort();
        named.dedup();
        let named = named
            .into_iter()
            .map(|path| identity(&path).map(|own| (path, own)));
        let named = named.collect::<Option<Vec<_>>>()?;
        let blocked = Reveal::new(sandbox, &|_| Ok(())).ok()?.blocked;

        let places = RefCell::new(Vec::new());
        let take = |mut found: Found| {
            let mut places = places.borrow_mut();
            if places.len() == MOST_KEPT {
                return Err(Errno::MFILE.into());
            }
            if found.mounted.is_some() {
                // An open file keeps the user from unmounting its file system.
                found.place = File::open("/dev/null")?.into();
            }
            places.push(found);
            Ok(())
        };
        let listed = find(sandbox, &take).ok()?;
        Some(Self {
            places: places.into_inner(),
            blocked,
            listed,
            named,
        })
    }

    /// @brief Tells whether what was found is still what would be found now.
    ///
    /// @return Whether every path of the sandbox leads to what it led to, and no listed
    /// directory has changed.
    ///
    /// @note A change in the same moment as the listing can stay unseen, and so can
    /// something that is mounted later. Then a target cannot use what is new. A hidden
    /// file is never allowed by it: a rule is about a file and not about a name.
    pub(crate) fn is_current(&self) -> bool {
        let stamp = |path: &Path| rustix::fs::lstat(path).ok().map(|stat| Stamp::of(&stat));
        let mut listed = self.listed.iter();
        let mut named = self.named.iter();
        listed.all(|(path, known)| stamp(path) == Some(*known))
            && named.all(|(path, own)| identity(path) == Some(*own))
    }

    /// @brief Makes the rules for one start.
    ///
    /// @param landlock What the kernel has.
    ///
    /// @return A new set, to which the launcher adds what is only of its start.
    ///
    /// @retval `Err(_)` The kernel refuses, or something is not there any more.
    pub(crate) fn rules(&self, landlock: Landlock) -> io::Result<OwnedFd> {
        let rules = Rules::new(landlock.rights(true))?;
        for found in &self.places {
            let Some(path) = &found.mounted else {
                rules.allow_kind(&found.place, found.kind, found.rights)?;
                continue;
            };
            let place = mounts::open(path)?;
            let stat = rustix::fs::fstat(&place)?;
            if !self.blocked.contains(&(stat.st_dev, stat.st_ino)) {
                rules.allow_kind(&place, kind(&stat), found.rights)?;
            }
        }
        Ok(rules.descriptor)
    }
}

/// @brief Tells what a path leads to.
///
/// @param path The path. A link at its end is not followed.
///
/// @return Its file system and its number. `None` if there is nothing.
fn identity(path: &Path) -> Option<(u64, u64)> {
    let stat = rustix::fs::lstat(path).ok()?;
    Some((stat.st_dev, stat.st_ino))
}

/// @brief Finds a device that can be read and written.
///
/// @param take Takes it.
///
/// @param path The device.
///
/// @param numbers The numbers that it has to have.
///
/// @return Nothing, also if there is no such device: then nobody can write in it.
///
/// @retval `Err(_)` The system cannot tell, or it was not taken.
fn find_device(take: &Take<'_>, path: &Path, numbers: (u32, u32)) -> io::Result<()> {
    let place = match mounts::open(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        place => place?,
    };
    let stat = rustix::fs::fstat(&place)?;
    let found = (
        rustix::fs::major(stat.st_rdev),
        rustix::fs::minor(stat.st_rdev),
    );
    // A machine where somebody wrote a file in its place is not a reason to write in
    // that file.
    if kind(&stat).is_char_device() && found == numbers {
        take(Found {
            place,
            kind: kind(&stat),
            rights: READ_FILE | WRITE_FILE | TRUNCATE,
            mounted: None,
        })?;
    }
    Ok(())
}

/// @brief Allows reading everything that is not hidden, without the mounts that hide.
///
/// Landlock cannot deny a directory in one that is allowed. So a directory with
/// something hidden in it is not allowed itself. Each of its other entries is.
///
/// What appears in such a directory later is not allowed, and neither is it if
/// somebody gives one of them another name: a rule stays with its file. The directory
/// itself cannot be listed.
struct Reveal<'order> {
    /// @brief The sandbox.
    sandbox: &'order Sandbox,
    /// @brief Takes what can be read.
    take: &'order Take<'order>,
    /// @brief The file systems and numbers of what is hidden and of the directories
    /// above it, which are never allowed, whatever name leads to them.
    blocked: Vec<(u64, u64)>,
    /// @brief The directories that were listed, as they were before.
    listed: Vec<(PathBuf, Stamp)>,
}

impl<'order> Reveal<'order> {
    /// @brief Finds what is hidden.
    ///
    /// @param sandbox The sandbox.
    ///
    /// @param take Takes what can be read.
    ///
    /// @return What allows the rest.
    ///
    /// @retval `Err(_)` Something of it is not there any more, or has a link in its
    /// path.
    fn new(sandbox: &'order Sandbox, take: &'order Take<'order>) -> Result<Self, Trouble> {
        let mut blocked = Vec::new();
        let above = sandbox.above().map(|path| (path, sandbox.number_of(path)));
        let covering = mounts::entries(sandbox)
            .into_iter()
            .filter(|(_, change, _)| change.covers())
            .map(|(path, _, index)| (path, index));
        for (path, index) in covering.chain(above) {
            let place = mounts::open(path).map_err(about(Confinement::Hide, index))?;
            let stat = rustix::fs::fstat(&place).map_err(about(Confinement::Hide, index))?;
            blocked.push((stat.st_dev, stat.st_ino));
        }
        Ok(Self {
            sandbox,
            take,
            blocked,
            listed: Vec::new(),
        })
    }

    /// @brief Tells whether something in a directory is hidden.
    ///
    /// @param directory The directory.
    ///
    /// @return Whether it is, at any depth.
    fn has_hidden(&self, directory: &Path) -> bool {
        self.sandbox
            .covering()
            .any(|hidden| hidden != directory && hidden.starts_with(directory))
    }

    /// @brief Tells whether a path is the one of something hidden.
    ///
    /// @param path The path.
    ///
    /// @return Whether it is, and not only something in it.
    fn is_hidden(&self, path: &Path) -> bool {
        self.sandbox.covering().any(|hidden| hidden == path)
    }

    /// @brief Allows what is not hidden in a directory that has something hidden.
    ///
    /// @param directory The directory, which is not hidden itself.
    ///
    /// @return Nothing.
    ///
    /// @retval `Err(_)` It has more than [`MOST_ENTRIES`], or the system refuses.
    fn below(&mut self, directory: &Path) -> Result<(), Trouble> {
        let index = self.sandbox.number_of(directory);
        let trouble = || about::<io::Error>(Confinement::Hide, index);
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
        let links = ResolveFlags::NO_SYMLINKS;
        let list = match rustix::fs::openat2(CWD, directory, flags, Mode::empty(), links) {
            Ok(list) => Some(list),
            // The user cannot list it. So nobody knows what else is in it, and nothing
            // of that is allowed.
            Err(Errno::ACCESS) => None,
            Err(error) => return Err(trouble()(error.into())),
        };
        let mut deeper: Vec<PathBuf> = Vec::new();
        if let Some(list) = &list {
            let stat = rustix::fs::fstat(list).map_err(|error| trouble()(error.into()))?;
            let own = Stamp::of(&stat);
            self.listed.push((directory.to_owned(), own));
            let entries = Dir::read_from(list).map_err(|error| trouble()(error.into()))?;
            let mut count = 0_usize;
            for entry in entries {
                let entry = entry.map_err(|error| trouble()(error.into()))?;
                let name = OsStr::from_bytes(entry.file_name().to_bytes());
                if name == "." || name == ".." {
                    continue;
                }
                count += 1;
                if count > MOST_ENTRIES {
                    return Err(about(Confinement::Crowded, index)(Errno::TOOBIG));
                }
                let path = directory.join(name);
                if self.is_hidden(&path) {
                    continue;
                }
                if self.has_hidden(&path) {
                    deeper.push(path);
                } else {
                    self.entry(list, own.own.0, path).map_err(trouble())?;
                }
            }
        } else {
            let above = self.sandbox.above();
            let own =
                above.filter(|path| path.parent() == Some(directory) && !self.is_hidden(path));
            deeper.extend(own.map(Path::to_owned));
        }
        for path in deeper {
            self.below(&path)?;
        }
        Ok(())
    }

    /// @brief Allows one entry of a directory.
    ///
    /// @param directory The directory.
    ///
    /// @param device The file system that the directory is in.
    ///
    /// @param path The path of the entry.
    ///
    /// @return Nothing. A link gets no rule, because what it leads to is what counts,
    /// and neither does an entry that is gone.
    ///
    /// @retval `Err(_)` The system refuses.
    fn entry(&self, directory: &OwnedFd, device: u64, path: PathBuf) -> io::Result<()> {
        let name = path.file_name().unwrap_or_default();
        let flags = OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let place = match rustix::fs::openat(directory, name, flags, Mode::empty()) {
            Err(Errno::NOENT) => return Ok(()),
            place => place?,
        };
        let stat = rustix::fs::fstat(&place)?;
        // Somebody can have given a hidden file another name a moment ago, or a second
        // one long ago.
        let kind = kind(&stat);
        if kind.is_symlink() || self.blocked.contains(&(stat.st_dev, stat.st_ino)) {
            return Ok(());
        }
        (self.take)(Found {
            place,
            kind,
            rights: READS,
            mounted: (stat.st_dev != device).then_some(path),
        })
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::MetadataExt as _;

    use super::*;
    use crate::sandbox::Layers;
    use crate::spawn::{CoreDumps, Launch, Limits, Supervisor};

    /// @brief Gives the Landlock of a version.
    fn version(version: u32) -> Landlock {
        Landlock::new(version).unwrap()
    }

    #[test]
    fn a_version_that_lets_files_be_emptied_is_not_used() {
        for old in 0..Landlock::OLDEST {
            assert_eq!(Landlock::new(old), None);
        }
        assert_eq!(version(3).version(), 3);
    }

    #[test]
    fn every_version_denies_what_the_kernel_documents() {
        // The masks of the first three fields that a kernel with each version accepts,
        // from the table of the documentation. `READS` is of the first one.
        for (abi, files, network, scopes) in [
            (3, 0x7fff, 0, 0),
            (4, 0x7fff, 0b11, 0),
            (5, 0xffff, 0b11, 0),
            (6, 0xffff, 0b11, 0b11),
            (8, 0xffff, 0b11, 0b11),
            (9, 0x1_ffff, 0b11, 0b11),
            (10, 0x1_ffff, 0b1111, 0b11),
            (99, 0x1_ffff, 0b1111, 0b11),
        ] {
            let expected = Rights {
                files,
                network,
                scopes,
            };
            assert_eq!(version(abi).rights(true), expected, "{abi}");
            let files = files & !READS;
            assert_eq!(version(abi).rights(false), Rights { files, ..expected });
        }
    }

    #[test]
    fn what_is_said_follows_the_version() {
        let names = |abi| -> Vec<&str> { version(abi).denials().map(Denial::name).collect() };
        assert_eq!(names(3), ["writes"]);
        assert_eq!(names(4), ["writes", "tcp"]);
        assert_eq!(names(5), ["writes", "tcp", "device_ioctl"]);
        let six = [
            "writes",
            "tcp",
            "device_ioctl",
            "abstract_sockets",
            "signals",
        ];
        assert_eq!(names(6), six);
        assert_eq!(names(8), six);
        assert_eq!(names(9).last(), Some(&"unix_sockets"));
        assert_eq!(names(10).len(), Denial::ALL.len());
        // What is not denied is said too, and both together are everything.
        let lacks = |abi| -> Vec<&str> { version(abi).lacks().map(Denial::name).collect() };
        assert_eq!(lacks(8), ["unix_sockets", "udp"]);
        assert_eq!(lacks(9), ["udp"]);
        assert_eq!(lacks(10), [] as [&str; 0]);
        for abi in 3..12 {
            assert_eq!(names(abi).len() + lacks(abi).len(), Denial::ALL.len());
        }
    }

    #[test]
    fn a_target_creates_no_devices_where_it_can_write() {
        assert_eq!(
            WRITABLE & (MAKE_CHAR | MAKE_BLOCK | IOCTL_DEV | RESOLVE_UNIX),
            0
        );
        assert_eq!(WRITABLE | MAKE_CHAR | MAKE_BLOCK, WRITES);
    }

    #[test]
    fn a_kernel_refuses_a_right_that_it_does_not_know() {
        let rights = Rights {
            files: 1 << 63,
            network: 0,
            scopes: 0,
        };
        let error = Rules::new(rights).unwrap_err();
        assert!(
            // Without Landlock it says that instead.
            matches!(
                error.raw_os_error(),
                Some(libc::EINVAL | libc::ENOSYS | libc::EOPNOTSUPP)
            ),
            "{error}"
        );
    }

    #[test]
    fn a_rule_is_only_for_what_is_in_a_directory_and_is_never_empty() {
        let Some(landlock) = Landlock::of_this_kernel() else {
            return;
        };
        let rules = Rules::new(landlock.rights(true)).unwrap();
        let file = mounts::open(&std::env::current_exe().unwrap()).unwrap();
        // The kernel would refuse the rights of a directory, and none at all.
        rules.allow(&file, READS | WRITABLE).unwrap();
        rules.allow(&file, READ_DIR).unwrap();
        let memory = rustix::fs::memfd_create("rule", rustix::fs::MemfdFlags::CLOEXEC).unwrap();
        let error = rules.allow(&memory, READ_FILE).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::EBADFD));
    }

    #[test]
    fn a_file_in_the_place_of_a_device_is_not_allowed() {
        let found = std::cell::Cell::new(0);
        let take = |device: Found| {
            assert_eq!(device.rights, READ_FILE | WRITE_FILE | TRUNCATE);
            found.set(found.get() + 1);
            Ok(())
        };
        find_device(&take, "/nonexistent".as_ref(), (1, 3)).unwrap();
        assert_eq!(found.get(), 0);
        find_device(&take, "/dev/null".as_ref(), (1, 3)).unwrap();
        assert_eq!(found.get(), 1);
        // It is not what it has to be, so there is no rule and no error.
        find_device(&take, "/dev/zero".as_ref(), (1, 3)).unwrap();
        find_device(&take, "/".as_ref(), (0, 0)).unwrap();
        assert_eq!(found.get(), 1);
    }

    /// @brief Creates a directory with a file in each of `hidden`, `next` and `inner`.
    ///
    /// @param name A name that is unique among the tests.
    ///
    /// @return It, in the directory for temporary files. That one is hidden as a whole, so
    /// what other programs have next to it, and how much that is, changes nothing.
    fn place(name: &str) -> PathBuf {
        let root = std::env::temp_dir().canonicalize().unwrap();
        let root = root.join(format!("landlock-kept-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        for directory in ["hidden", "next", "inner"] {
            fs::create_dir_all(root.join(directory)).unwrap();
            fs::write(root.join(directory).join("file"), "x").unwrap();
        }
        root
    }

    /// @brief Describes a sandbox where Landlock hides something.
    ///
    /// @param root The directory of the test, whose `hidden` is hidden. The rest is shown.
    ///
    /// @return It. `None` where this kernel has no Landlock.
    fn hiding(root: &Path) -> Option<Sandbox> {
        Landlock::of_this_kernel()?;
        let layers = Layers::default().with(Layer::Landlock);
        let mut sandbox = Sandbox::new("/nonexistent".into(), layers, 1, None);
        sandbox.show(root).unwrap();
        sandbox.hide(&root.join("hidden")).unwrap();
        Some(sandbox)
    }

    /// @brief Opens files with rules in place.
    ///
    /// @param rules The rules.
    ///
    /// @param paths The files.
    ///
    /// @return Whether each one can be read.
    fn readable<const COUNT: usize>(rules: OwnedFd, paths: [PathBuf; COUNT]) -> [bool; COUNT] {
        let rules = Rules {
            descriptor: rules,
            files: 0,
        };
        // Only this thread is restricted, and it ends.
        let thread = std::thread::spawn(move || {
            rustix::thread::set_no_new_privs(true).unwrap();
            rules.apply().unwrap();
            paths.map(|path| match File::open(path) {
                Ok(_) => true,
                Err(error) => {
                    assert_eq!(error.raw_os_error(), Some(libc::EACCES));
                    false
                }
            })
        });
        thread.join().unwrap()
    }

    #[test]
    fn what_is_kept_is_what_a_new_search_finds() {
        let root = place("same");
        let Some(mut sandbox) = hiding(&root) else {
            return;
        };
        sandbox.allow_writing(&root.join("inner")).unwrap();
        let place = |found: &Found| {
            let stat = match &found.mounted {
                Some(path) => rustix::fs::lstat(path).unwrap(),
                None => rustix::fs::fstat(&found.place).unwrap(),
            };
            (stat.st_dev, stat.st_ino, found.rights)
        };
        let searched = RefCell::new(Vec::new());
        find(&sandbox, &|found| {
            searched.borrow_mut().push(place(&found));
            Ok(())
        })
        .unwrap();
        let kept = Kept::find(&sandbox).unwrap();
        let mut searched = searched.into_inner();
        let mut places: Vec<_> = kept.places.iter().map(place).collect();
        searched.sort_unstable();
        places.sort_unstable();
        assert_eq!(places, searched);
        // The file systems in others, such as `/proc`, are not kept open.
        let null = rustix::fs::stat("/dev/null").unwrap().st_ino;
        for found in kept.places.iter().filter(|found| found.mounted.is_some()) {
            assert_eq!(rustix::fs::fstat(&found.place).unwrap().st_ino, null);
        }
        assert!(kept.places.iter().any(|found| found.mounted.is_some()));

        for _ in 0..2 {
            assert!(kept.is_current());
            let rules = kept.rules(sandbox.landlock().unwrap()).unwrap();
            let files = ["hidden", "next", "inner"].map(|name| root.join(name).join("file"));
            assert_eq!(readable(rules, files), [false, true, true]);
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_change_is_seen_and_what_is_hidden_is_not_allowed_before_that() {
        type Change = fn(&Path);
        let changes: [(&str, Change); 5] = [
            ("create", |root| fs::write(root.join("new"), "x").unwrap()),
            ("remove", |root| {
                fs::remove_dir_all(root.join("next")).unwrap();
            }),
            ("rename", |root| {
                fs::rename(root.join("hidden"), root.join("found")).unwrap();
            }),
            ("exchange", |root| {
                fs::rename(root.join("next"), root.join("before")).unwrap();
                fs::rename(root.join("hidden"), root.join("next")).unwrap();
                fs::rename(root.join("before"), root.join("hidden")).unwrap();
            }),
            ("above", |root| {
                let other = root.with_extension("other");
                fs::rename(root, &other).unwrap();
                fs::create_dir(root).unwrap();
            }),
        ];
        for (name, change) in changes {
            let root = place(name);
            let secret = root.join("hidden/file");
            let Some(sandbox) = hiding(&root) else {
                return;
            };
            let number = fs::metadata(&secret).unwrap().ino();
            let kept = Kept::find(&sandbox).unwrap();
            // What is in a directory that is allowed is allowed with it.
            fs::write(root.join("next/later"), "x").unwrap();
            assert!(kept.is_current());
            change(&root);
            assert!(!kept.is_current(), "{name}");
            // Wherever it is now, the rules that were found before do not open it.
            let other = root.with_extension("other");
            let places = [
                root.join("hidden/file"),
                root.join("found/file"),
                root.join("next/file"),
                other.join("hidden/file"),
            ];
            let is_it = |path: &PathBuf| fs::metadata(path).is_ok_and(|own| own.ino() == number);
            let path = places.into_iter().find(is_it).unwrap();
            let rules = kept.rules(sandbox.landlock().unwrap()).unwrap();
            assert_eq!(readable(rules, [path]), [false], "{name}");
            fs::remove_dir_all(&root).unwrap();
            let _ = fs::remove_dir_all(other);
        }
    }

    #[test]
    fn what_cannot_be_kept_is_left_to_the_launcher() {
        let root = place("many");
        let Some(sandbox) = hiding(&root) else {
            return;
        };
        let landlock = sandbox.landlock().unwrap();
        for number in 0..MOST_KEPT {
            fs::write(root.join(number.to_string()), "").unwrap();
        }
        assert!(Kept::find(&sandbox).is_none());
        find(&sandbox, &|_| Ok(())).unwrap();
        fs::remove_dir_all(&root).unwrap();
        // Something that was named is gone.
        assert!(Kept::find(&sandbox).is_none());

        let layers = Layers::default().with(Layer::User).with(Layer::Mount);
        let sandbox = Sandbox::new("/nonexistent".into(), layers, 1, None);
        assert!(Kept::find(&sandbox).is_none());

        // A file system that is not there any more, and one in the place of which there is
        // something hidden now.
        let kept = |path: &str, blocked| Kept {
            places: vec![Found {
                place: File::open("/dev/null").unwrap().into(),
                kind: FileType::CharacterDevice,
                rights: READS,
                mounted: Some(path.into()),
            }],
            blocked,
            listed: Vec::new(),
            named: Vec::new(),
        };
        assert!(kept("/nonexistent", Vec::new()).rules(landlock).is_err());
        let file = || [PathBuf::from("/proc/version")];
        let rules = kept("/proc", Vec::new()).rules(landlock).unwrap();
        assert_eq!(readable(rules, file()), [true]);
        let own = identity("/proc".as_ref()).unwrap();
        let rules = kept("/proc", vec![own]).rules(landlock).unwrap();
        assert_eq!(readable(rules, file()), [false]);
    }

    #[test]
    fn the_first_process_of_a_sandbox_keeps_only_what_it_needs() {
        let Some(landlock) = Landlock::of_this_kernel() else {
            return;
        };
        let thread = std::thread::spawn(move || {
            rustix::thread::set_no_new_privs(true).unwrap();
            withdraw(landlock).unwrap();
            assert!(fs::read("/proc/self/status").is_ok());
            assert!(fs::read_dir("/proc").is_ok());
            for denied in [
                fs::read("/etc/passwd").map(drop),
                fs::read_dir("/").map(drop),
                fs::write("/dev/null", "x"),
                fs::write("/proc/self/comm", "x"),
                fs::create_dir(std::env::temp_dir().join("withdraw")),
            ] {
                assert_eq!(denied.unwrap_err().raw_os_error(), Some(libc::EACCES));
            }
            // It has to end what a target left, which is no part of its group.
            let parent = rustix::process::getppid().unwrap();
            rustix::process::test_kill_process(parent).unwrap();
        });
        thread.join().unwrap();
    }

    /// @brief Tries to take over another process, in the three ways that there are.
    ///
    /// @param process Its number.
    ///
    /// @param address A place in its memory that it can write.
    ///
    /// @return What the kernel says to each one, or 0: reading the memory, writing it, and
    /// tracing the process.
    ///
    /// @note The process is traced until this thread ends.
    fn take_over(process: libc::pid_t, address: usize) -> [i32; 3] {
        let mut byte = 0_u8;
        let own = libc::iovec {
            iov_base: (&raw mut byte).cast(),
            iov_len: 1,
        };
        let other = libc::iovec {
            iov_base: std::ptr::with_exposed_provenance_mut(address),
            iov_len: 1,
        };
        let told = |result: i64| {
            if result < 0 {
                io::Error::last_os_error().raw_os_error().unwrap()
            } else {
                0
            }
        };
        // SAFETY: The first list has one place of one byte, which this function owns. The
        // second one is about the memory of the other process, and the kernel checks it.
        let read =
            unsafe { libc::process_vm_readv(process, &raw const own, 1, &raw const other, 1, 0) };
        let read = told(read as i64);
        // SAFETY: As before. The byte is the one that was there, or zero in a process of
        // this test that nobody needs any more.
        let write =
            unsafe { libc::process_vm_writev(process, &raw const own, 1, &raw const other, 1, 0) };
        let write = told(write as i64);
        let none = std::ptr::null_mut::<libc::c_void>();
        // SAFETY: This request reads and writes no memory of this process.
        let trace = unsafe { libc::ptrace(libc::PTRACE_SEIZE, process, none, none) };
        [read, write, told(trace)]
    }

    #[test]
    fn a_confined_process_takes_over_no_other_one() {
        let Some(landlock) = Landlock::of_this_kernel() else {
            return;
        };
        let program = Path::new("/usr/bin/yes");
        let victim = Supervisor::start(Launch {
            program: program.into(),
            args: Vec::new(),
            env: Vec::new(),
            stdin: None,
            stdout: None,
            stderr: File::options()
                .write(true)
                .open("/dev/null")
                .unwrap()
                .into(),
            inherit: Vec::new(),
            core_dumps: CoreDumps::Suppress,
            limits: Limits::default(),
        })
        .unwrap();
        let number = libc::pid_t::try_from(victim.id()).unwrap();
        let maps = || fs::read_to_string(format!("/proc/{number}/maps")).unwrap();
        let stack = || {
            let maps = maps();
            let line = maps.lines().find(|line| line.ends_with("[stack]"))?;
            let (_, rest) = line.split_once('-')?;
            // The last byte. The program was executed if it is not the stack of this one.
            let end = usize::from_str_radix(rest.split_once(' ')?.0, 16).ok()?;
            maps.contains("/usr/bin/").then_some(end - 1)
        };
        let address = std::iter::repeat_with(stack)
            .take(100_000)
            .find_map(|end| end);
        let address = address.unwrap();
        let attack = move |rules: Option<Rules>| {
            let thread = std::thread::spawn(move || {
                if let Some(rules) = rules {
                    rustix::thread::set_no_new_privs(true).unwrap();
                    rules.apply().unwrap();
                }
                take_over(number, address)
            });
            thread.join().unwrap()
        };
        // The rules of an engine. The oldest version gives this too: it is no right that
        // is named.
        for version in [Landlock::OLDEST, landlock.version()] {
            let rules = Rules::new(Landlock::new(version).unwrap().rights(true)).unwrap();
            assert_eq!(attack(Some(rules)), [libc::EPERM; 3], "{version}");
        }
        // It is a child of this process, so nothing else denies it.
        assert_eq!(attack(None), [0; 3]);
    }
}
