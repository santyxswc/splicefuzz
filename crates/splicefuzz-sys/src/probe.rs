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

use rustix::io::Errno;
use rustix::process::PidfdFlags;
use splicefuzz_core::Signal;

mod cgroup;
mod namespaces;

pub use cgroup::{MemoryControl, memory_control};
pub use namespaces::{Access, Namespaces, namespaces};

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
/// use splicefuzz_sys::probe::signal_name;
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
