/*
 * @file orphans.rs
 * @brief Finds and kills the processes that a target left to this one.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

//! @brief Finds and kills the processes that a target left to this one.

use std::io;
use std::path::Path;
use std::time::Duration;

use rustix::process::{Pid, PidfdFlags, Signal, WaitId, WaitIdOptions};

use super::{GRACE, await_end};

/// @brief Where the kernel lists the threads of this process.
pub(super) const TASKS: &str = "/proc/self/task";

/// @brief Most rounds of one sweep. Each round reaches one generation deeper,
/// so only a target that keeps creating processes gets this far.
pub(super) const MAX_ROUNDS: usize = 100;

/// @brief Whose numbers `/proc` has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Numbers {
    /// @brief The ones of the PID namespace of this process.
    Own,
    /// @brief The ones of a namespace around it.
    Outside,
}

/// @brief What a sweep found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sweep {
    /// @brief Orphans that were reaped, those that had already ended included.
    pub killed: usize,
    /// @brief Times that the children were listed, at least one.
    pub rounds: usize,
    /// @brief Whether the last round found no orphan. If not, processes of a
    /// target may still be running.
    pub complete: bool,
}

/// @brief Kills and reaps every child that is not registered.
///
/// @param registered The children that this process started. The caller holds
/// the lock, so none is started or reaped meanwhile.
///
/// @param tasks Directory with the threads of this process.
///
/// @param numbers Whose numbers the list has.
///
/// @param max_rounds Most times that the children are listed.
///
/// @return What was found.
///
/// @retval `Err(_)` The children cannot be listed, with the kind
/// [`io::ErrorKind::Unsupported`] if the kernel has no such list, or an orphan
/// cannot be watched.
pub(super) fn sweep(
    registered: &[Pid],
    tasks: impl AsRef<Path>,
    numbers: Numbers,
    max_rounds: usize,
) -> io::Result<Sweep> {
    let mut result = Sweep {
        killed: 0,
        rounds: 0,
        complete: false,
    };
    while result.rounds < max_rounds {
        result.rounds += 1;
        let mut orphans = children(tasks.as_ref())?;
        if numbers == Numbers::Outside {
            for child in &mut orphans {
                *child = inside(*child)?;
            }
        }
        orphans.retain(|child| !registered.contains(child));
        if orphans.is_empty() {
            result.complete = true;
            break;
        }
        // All of them first, so that none has time to react to the end of
        // another.
        for orphan in &orphans {
            // It can only fail if the process has ended, and then it is reaped
            // below. Its PID cannot be in use again until that is done.
            let _ = rustix::process::kill_process(*orphan, Signal::KILL);
        }
        for orphan in orphans {
            if !reap(orphan, GRACE)? {
                return Ok(result);
            }
            result.killed += 1;
        }
    }
    Ok(result)
}

/// @brief Reaps one child that was sent a SIGKILL.
///
/// @param child The child.
///
/// @param grace How long to wait for its end.
///
/// @return Whether it ended in time.
///
/// @retval `Err(_)` It cannot be watched, or it is not a child of this process.
fn reap(child: Pid, grace: Duration) -> io::Result<bool> {
    let pidfd = rustix::process::pidfd_open(child, PidfdFlags::empty())?;
    await_end(&pidfd, grace)?;
    let options = WaitIdOptions::EXITED | WaitIdOptions::NOHANG;
    Ok(rustix::process::waitid(WaitId::Pid(child), options)?.is_some())
}

/// @brief Finds the number of a child in the PID namespace of this process.
///
/// @param outside Its number in `/proc`. It is a child that nobody has reaped, so the
/// number is still its own.
///
/// @return Its number here.
///
/// @retval `Err(_)` The kernel does not say it.
fn inside(outside: Pid) -> io::Result<Pid> {
    let status = std::fs::read(format!("/proc/{}/status", outside.as_raw_nonzero()))?;
    last_number(&status).ok_or_else(|| io::ErrorKind::InvalidData.into())
}

/// @brief Reads the number of a process in its own namespace.
///
/// @param status Its file `status`. The name of the process, which a target chooses,
/// is in a line of its own, where the kernel escapes a line feed.
///
/// @return The number.
fn last_number(status: &[u8]) -> Option<Pid> {
    let mut lines = status.split(|byte| *byte == b'\n');
    let numbers = lines.find_map(|line| line.strip_prefix(b"NSpid:"))?;
    let last = std::str::from_utf8(numbers)
        .ok()?
        .split_whitespace()
        .last()?;
    last.parse().ok().and_then(Pid::from_raw)
}

/// @brief Lists the children of this process.
///
/// @param tasks Directory with the threads of this process. The kernel keeps a
/// list for each thread, and gives an orphan to any of them.
///
/// @return Their PIDs.
///
/// @retval `Err(_)` No thread has a list, or one of them cannot be read.
fn children(tasks: &Path) -> io::Result<Vec<Pid>> {
    let mut found = Vec::new();
    let mut supported = false;
    for thread in std::fs::read_dir(tasks)? {
        match std::fs::read_to_string(thread?.path().join("children")) {
            Ok(list) => {
                supported = true;
                for pid in list.split_ascii_whitespace() {
                    let pid = pid.parse().ok().and_then(Pid::from_raw);
                    found.push(pid.ok_or(io::ErrorKind::InvalidData)?);
                }
            }
            // The thread ended after the directory was listed. The one that is
            // running this has not, so at least one list is there if the kernel
            // was built with them.
            Err(error)
                if error.kind() == io::ErrorKind::NotFound
                    || error.raw_os_error() == Some(libc::ESRCH) => {}
            Err(error) => return Err(error),
        }
    }
    if supported {
        Ok(found)
    } else {
        Err(io::ErrorKind::Unsupported.into())
    }
}

#[cfg(test)]
mod tests;
