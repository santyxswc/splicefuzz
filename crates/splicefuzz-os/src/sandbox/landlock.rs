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

use std::ffi::OsStr;
use std::io;
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};

use rustix::fs::{CWD, Dir, FileType, Mode, OFlags, ResolveFlags};
use rustix::io::Errno;

use super::launcher::alone;
use super::mounts::Change;
use super::order::Order;
use super::{Confinement, Layer, Sandbox, Trouble, about, failed, mounts};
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

/// @brief Builds the rules for a target.
///
/// @param order What was asked for.
///
/// @param inherit What the target gets open. What it can read there it can also open
/// again, through `/proc`.
///
/// @return The rules, which nobody has applied. `None` without [`Layer::Landlock`].
///
/// @retval `Err(_)` A step failed.
///
/// @pre The mounts are made: a rule is about a file and not about a path.
pub(super) fn prepare(order: &Order, inherit: &[OwnedFd]) -> Result<Option<Rules>, Trouble> {
    let sandbox = &order.sandbox;
    if !sandbox.layers.has(Layer::Landlock) {
        return Ok(None);
    }
    let landlock = sandbox.landlock.ok_or(Errno::OPNOTSUPP);
    let landlock = landlock.map_err(failed(Confinement::Landlock))?;
    let mounted = sandbox.layers.has(Layer::Mount);
    let rules = Rules::new(landlock.rights(!mounted)).map_err(failed(Confinement::Rules))?;

    for (path, major, minor) in DEVICES {
        allow_device(&rules, Path::new(path), (major, minor))
            .map_err(failed(Confinement::Allow))?;
    }
    let everything = READS | WRITABLE;
    let allow = |path: &Path, rights| {
        let place = mounts::open(path)?;
        rules.allow(&place, rights)
    };
    let entries = mounts::entries(sandbox);
    for (path, change, index) in &entries {
        // Without the mounts, the temporary directories are the ones of the host.
        if *change == Change::Writable || (*change == Change::Temporary && mounted) {
            allow(path, everything).map_err(about(Confinement::Allow, *index))?;
        }
    }
    if mounted {
        return Ok(Some(rules));
    }

    if let Some(scratch) = &order.scratch {
        allow(scratch, everything).map_err(failed(Confinement::Scratch))?;
    }
    allow(&order.resolved, EXECUTE | READ_FILE).map_err(failed(Confinement::Program))?;
    for descriptor in inherit {
        match rules.allow(descriptor, READ_FILE) {
            Err(error) if error.raw_os_error() == Some(libc::EBADFD) => {}
            result => result.map_err(failed(Confinement::Allow))?,
        }
    }
    let reveal = Reveal::new(sandbox, &rules)?;
    reveal.below(Path::new("/"))?;
    for (path, change, index) in entries {
        if change != Change::Shown {
            continue;
        }
        if reveal.has_hidden(path) {
            reveal.below(path)?;
        } else {
            allow(path, READS).map_err(about(Confinement::Show, index))?;
        }
    }
    Ok(Some(rules))
}

/// @brief Allows a device to be read and written.
///
/// @param rules The rules.
///
/// @param path The device.
///
/// @param numbers The numbers that it has to have.
///
/// @return Nothing, also if there is no such device: then nobody can write in it.
///
/// @retval `Err(_)` The system cannot tell, or refuses.
fn allow_device(rules: &Rules, path: &Path, numbers: (u32, u32)) -> io::Result<()> {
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
        rules.allow_kind(&place, kind(&stat), READ_FILE | WRITE_FILE | TRUNCATE)?;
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
    /// @brief The rules.
    rules: &'order Rules,
    /// @brief The file systems and numbers of what is hidden and of the directories
    /// above it, which are never allowed, whatever name leads to them.
    blocked: Vec<(u64, u64)>,
}

impl<'order> Reveal<'order> {
    /// @brief Finds what is hidden.
    ///
    /// @param sandbox The sandbox.
    ///
    /// @param rules The rules.
    ///
    /// @return What allows the rest.
    ///
    /// @retval `Err(_)` Something of it is not there any more, or has a link in its
    /// path.
    fn new(sandbox: &'order Sandbox, rules: &'order Rules) -> Result<Self, Trouble> {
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
            rules,
            blocked,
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
    fn below(&self, directory: &Path) -> Result<(), Trouble> {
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
                    self.entry(list, name).map_err(trouble())?;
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
    /// @param name The name of the entry.
    ///
    /// @return Nothing. A link gets no rule, because what it leads to is what counts,
    /// and neither does an entry that is gone.
    ///
    /// @retval `Err(_)` The system refuses.
    fn entry(&self, directory: &OwnedFd, name: &OsStr) -> io::Result<()> {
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
        self.rules.allow_kind(&place, kind, READS)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        let Some(landlock) = Landlock::of_this_kernel() else {
            return;
        };
        let rules = Rules::new(landlock.rights(true)).unwrap();
        allow_device(&rules, "/nonexistent".as_ref(), (1, 3)).unwrap();
        allow_device(&rules, "/dev/null".as_ref(), (1, 3)).unwrap();
        // It is not what it has to be, so there is no rule and no error.
        allow_device(&rules, "/dev/zero".as_ref(), (1, 3)).unwrap();
        allow_device(&rules, "/".as_ref(), (0, 0)).unwrap();
    }
}
