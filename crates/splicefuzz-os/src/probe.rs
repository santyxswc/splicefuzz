/*
 * @file probe.rs
 * @brief Facts about the kernel and the host.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

//! @brief Facts about the kernel and the host.
//!
//! Every function gives a value that a program can compare. None of them
//! changes this process, and none waits for anything outside the kernel.

use std::ffi::OsString;
use std::fs;
use std::io;
use std::os::unix::ffi::OsStringExt as _;
use std::path::{Path, PathBuf};

use rustix::io::Errno;
use rustix::process::{PidfdFlags, Resource};
use splicefuzz_core::Signal;

use crate::spawn::Limits;

mod cgroup;

pub use cgroup::{MemoryControl, memory_control};

/// @brief What the kernel does with a core dump.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CorePattern {
    /// @brief It starts a program and gives it the dump. This is the command
    /// line, without the bar.
    Pipe(OsString),
    /// @brief It writes a file with a name of this form.
    File(OsString),
    /// @brief The pattern is empty: there is no dump, or a file named `core`
    /// if the kernel adds the PID.
    Empty,
}

/// @brief Reads what the kernel does with a core dump.
///
/// @return The pattern. It is the one of the host also inside a container.
///
/// @retval `Err(_)` `/proc` is not mounted or hides the setting.
pub fn core_pattern() -> io::Result<CorePattern> {
    fs::read("/proc/sys/kernel/core_pattern").map(|bytes| parse_core_pattern(&bytes))
}

/// @brief Interprets the setting `kernel.core_pattern`.
///
/// @param bytes Contents of the file.
///
/// @return The pattern.
fn parse_core_pattern(bytes: &[u8]) -> CorePattern {
    let line = bytes.strip_suffix(b"\n").unwrap_or(bytes);
    match line {
        [] => CorePattern::Empty,
        [b'|', command @ ..] => CorePattern::Pipe(OsString::from_vec(command.to_vec())),
        pattern => CorePattern::File(OsString::from_vec(pattern.to_vec())),
    }
}

/// @brief Tells whether the hard limit of this process for core dumps is zero.
///
/// It cannot be raised then, not even to the 1 that the kernel takes as an order
/// not to start the program that receives core dumps.
///
/// @return Whether it is.
#[must_use]
pub fn core_limit_is_zero() -> bool {
    rustix::process::getrlimit(Resource::Core).maximum == Some(0)
}

/// @brief Reads the limits that no process without privileges can raise.
///
/// @return The hard limits of this process for what [`Limits`] has. `None` where
/// there is none.
#[must_use]
pub fn hard_limits() -> Limits {
    Limits {
        file_size: rustix::process::getrlimit(Resource::Fsize).maximum,
        address_space: rustix::process::getrlimit(Resource::As).maximum,
    }
}

/// @brief Finds the home directories of the user.
///
/// @return The one in the variable `HOME` and the one in `/etc/passwd`, if they are
/// absolute paths. They can be the same, and need not exist.
#[must_use]
pub fn homes() -> Vec<PathBuf> {
    let known = fs::read("/etc/passwd").unwrap_or_default();
    let known = home_in(&known, rustix::process::getuid().as_raw());
    let named = std::env::var_os("HOME").map(PathBuf::from);
    let homes = named.into_iter().chain(known);
    homes.filter(|home| home.is_absolute()).collect()
}

/// @brief Finds the home of a user in the list of the users.
///
/// @param users What `/etc/passwd` has.
///
/// @param user The number of the user.
///
/// @return The home of the first entry with that number.
fn home_in(users: &[u8], user: u32) -> Option<PathBuf> {
    let user = user.to_string();
    users.split(|byte| *byte == b'\n').find_map(|line| {
        let mut fields = line.split(|byte| *byte == b':');
        let is_it = fields.nth(2)? == user.as_bytes();
        let home = fields.nth(2)?;
        is_it.then(|| OsString::from_vec(home.to_vec()).into())
    })
}

/// @brief Reads the release of the kernel, such as `6.12.3-1-generic`.
///
/// @return The release.
///
/// @retval `Err(_)` `/proc` is not mounted or hides it.
pub fn kernel_release() -> io::Result<String> {
    fs::read_to_string("/proc/sys/kernel/osrelease").map(|text| text.trim_end().to_owned())
}

/// @brief Looks for a sign that this process runs in a container.
///
/// @return The sign, or `None` if there is none. Both are a guess: the kernel
/// has no notion of a container, and anybody can create or remove the signs.
#[must_use]
pub fn container_sign() -> Option<&'static str> {
    container_sign_below(Path::new("/"))
}

/// @brief Looks for the files that container engines leave.
///
/// @param root Root of the file system.
///
/// @return The first sign.
fn container_sign_below(root: &Path) -> Option<&'static str> {
    [
        // Docker, and then Podman.
        ("/.dockerenv", ".dockerenv"),
        ("/run/.containerenv", "run/.containerenv"),
        // systemd copies here what the engine told it.
        ("/run/systemd/container", "run/systemd/container"),
        // Kubernetes, whatever the engine is.
        (
            "/var/run/secrets/kubernetes.io",
            "var/run/secrets/kubernetes.io",
        ),
    ]
    .into_iter()
    .find_map(|(sign, path)| root.join(path).exists().then_some(sign))
}

/// @brief Reads how the frequency of the first processor is chosen.
///
/// @return The name of the governor, or `None` if the host does not have the
/// setting, as in most virtual machines.
///
/// @retval `Err(_)` The setting is there and cannot be read.
pub fn cpu_governor() -> io::Result<Option<String>> {
    optional(fs::read_to_string(
        "/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor",
    ))
}

/// @brief Turns a file that is not there into a missing value.
///
/// @param contents The result of reading it.
///
/// @return The contents without the last line feed.
///
/// @retval `Err(_)` It could not be read for any other reason.
fn optional(contents: io::Result<String>) -> io::Result<Option<String>> {
    match contents {
        Ok(text) => Ok(Some(text.trim_end().to_owned())),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

/// @brief A setting of the kernel that keeps a normal user from using namespaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NamespaceLock {
    /// @brief AppArmor lets a program without a profile create a user namespace, and
    /// gives it no privilege in it. Ubuntu starts like that since 24.04.
    AppArmor,
    /// @brief Only the administrator creates user namespaces. Debian had it as its default.
    Privileged,
    /// @brief There can be no user namespace at all.
    Maximum,
}

impl NamespaceLock {
    /// @brief Every one, in the order in which they are looked for.
    pub const ALL: [Self; 3] = [Self::AppArmor, Self::Privileged, Self::Maximum];

    /// @brief Gives the setting that opens it.
    ///
    /// @return Its name and a value, as `sysctl -w` takes them.
    #[must_use]
    pub const fn opened_by(self) -> &'static str {
        match self {
            Self::AppArmor => "kernel.apparmor_restrict_unprivileged_userns=0",
            Self::Privileged => "kernel.unprivileged_userns_clone=1",
            Self::Maximum => "user.max_user_namespaces=10000",
        }
    }

    /// @brief Gives the value with which it is closed.
    ///
    /// @return The value.
    const fn closed(self) -> &'static str {
        match self {
            Self::AppArmor => "1",
            Self::Privileged | Self::Maximum => "0",
        }
    }
}

/// @brief Looks for a setting that denies namespaces to a normal user.
///
/// @return The first one that does. `None` if there is none, or if it cannot be read:
/// something else can still deny them, such as the filter of a container.
#[must_use]
pub fn namespace_lock() -> Option<NamespaceLock> {
    namespace_lock_below(Path::new("/proc/sys"))
}

/// @brief Looks for a setting that denies namespaces.
///
/// @param root Where the settings are.
///
/// @return The first one that does.
fn namespace_lock_below(root: &Path) -> Option<NamespaceLock> {
    NamespaceLock::ALL.into_iter().find(|lock| {
        let (name, _) = lock.opened_by().split_once('=').unwrap_or_default();
        let value = fs::read_to_string(root.join(name.replace('.', "/")));
        value.is_ok_and(|value| value.trim_end() == lock.closed())
    })
}

/// @brief Tells whether a process can be watched through a descriptor.
///
/// @return `false` if the kernel does not have the call or a filter forbids it.
#[must_use]
pub fn has_pidfd() -> bool {
    rustix::process::pidfd_open(rustix::process::getpid(), PidfdFlags::empty()).is_ok()
}

/// @brief Tells whether a process can adopt the orphans of its descendants.
///
/// @return `false` if the kernel does not have the setting.
#[must_use]
pub fn has_child_subreaper() -> bool {
    rustix::process::child_subreaper().is_ok()
}

/// @brief Asks for the version of Landlock.
///
/// @return The version of its interface, or `None` if the kernel was built
/// without it or started with it disabled.
///
/// @retval `Err(_)` The question was refused, for example by a filter of system
/// calls.
pub fn landlock_abi() -> io::Result<Option<u32>> {
    /// @brief `LANDLOCK_CREATE_RULESET_VERSION`: return the version and create
    /// nothing.
    const VERSION: libc::c_uint = 1;
    // SAFETY: With this flag the call takes a null pointer and a size of zero,
    // reads no memory and creates no descriptor.
    let version = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<libc::c_void>(),
            0_usize,
            VERSION,
        )
    };
    landlock_version(u32::try_from(version).map_err(|_| io::Error::last_os_error()))
}

/// @brief Interprets the answer about Landlock.
///
/// @param answer The version, or the error of the call.
///
/// @return The version, or `None` if the error says that there is no Landlock.
///
/// @retval `Err(_)` Any other error.
fn landlock_version(answer: io::Result<u32>) -> io::Result<Option<u32>> {
    match answer {
        Ok(version) => Ok(Some(version)),
        Err(error)
            if [Errno::NOSYS, Errno::OPNOTSUPP]
                .iter()
                .any(|errno| error.raw_os_error() == Some(errno.raw_os_error())) =>
        {
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

/// @brief Names of the signals 1 to 31, in their order.
const SIGNALS: [&str; 31] = [
    "SIGHUP",
    "SIGINT",
    "SIGQUIT",
    "SIGILL",
    "SIGTRAP",
    "SIGABRT",
    "SIGBUS",
    "SIGFPE",
    "SIGKILL",
    "SIGUSR1",
    "SIGSEGV",
    "SIGUSR2",
    "SIGPIPE",
    "SIGALRM",
    "SIGTERM",
    "SIGSTKFLT",
    "SIGCHLD",
    "SIGCONT",
    "SIGSTOP",
    "SIGTSTP",
    "SIGTTIN",
    "SIGTTOU",
    "SIGURG",
    "SIGXCPU",
    "SIGXFSZ",
    "SIGVTALRM",
    "SIGPROF",
    "SIGWINCH",
    "SIGIO",
    "SIGPWR",
    "SIGSYS",
];

/// @brief Gives the name of a signal.
///
/// The numbers are the generic ones of Linux, which x86-64 and arm64 use.
///
/// @param signal The signal.
///
/// @return The name, or `None` for a real-time signal, which has none.
///
/// @example
///
/// ```
/// use splicefuzz_core::Signal;
/// use splicefuzz_os::probe::signal_name;
///
/// assert_eq!(Signal::new(6).and_then(signal_name), Some("SIGABRT"));
/// assert_eq!(Signal::new(34).and_then(signal_name), None);
/// ```
#[must_use]
pub fn signal_name(signal: Signal) -> Option<&'static str> {
    let index = usize::from(signal.number()).checked_sub(1)?;
    SIGNALS.get(index).copied()
}

#[cfg(test)]
mod tests;
