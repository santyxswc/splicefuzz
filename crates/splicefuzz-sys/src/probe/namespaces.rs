/*
 * @file namespaces.rs
 * @brief Whether an unprivileged process may create namespaces.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

//! @brief Whether an unprivileged process may create namespaces.

use std::io;
use std::os::unix::process::CommandExt as _;
use std::process::{Command, Stdio};

use rustix::thread::UnshareFlags;

/// @brief Set in the number that the new process sends, to tell its answer from
/// an error of the standard library. Error numbers are below 4096.
const ANSWER: i32 = 1 << 16;

/// @brief A set of namespaces that the confinement of a target needs.
///
/// Every set has a user namespace, which is what gives an unprivileged process
/// the right to create the others.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Namespaces {
    /// @brief Only the user namespace.
    User,
    /// @brief With a PID namespace.
    UserPid,
    /// @brief With a network namespace.
    UserNet,
    /// @brief With a mount namespace.
    UserMount,
}

impl Namespaces {
    /// @brief Every set.
    pub const ALL: [Self; 4] = [Self::User, Self::UserPid, Self::UserNet, Self::UserMount];

    /// @brief Gives the flags of `unshare`.
    ///
    /// @return The flags.
    fn flags(self) -> UnshareFlags {
        UnshareFlags::NEWUSER
            | match self {
                Self::User => UnshareFlags::empty(),
                Self::UserPid => UnshareFlags::NEWPID,
                Self::UserNet => UnshareFlags::NEWNET,
                Self::UserMount => UnshareFlags::NEWNS,
            }
    }
}

/// @brief The answer of the kernel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    /// @brief The namespaces were created.
    ///
    /// @note It does not say that everything is allowed inside them. A
    /// container can allow a mount namespace and refuse a new `/proc` in it.
    Available,
    /// @brief The kernel refused, with this error number.
    Denied(i32),
}

/// @brief Tries to create namespaces, in a process that exists only for that.
///
/// @param wanted The namespaces.
///
/// @return The answer.
///
/// @retval `Err(_)` The question could not be asked: there was no way to create
/// the process.
pub fn namespaces(wanted: Namespaces) -> io::Result<Access> {
    // The kernel refuses a user namespace to a process with several threads,
    // and the change could not be undone. A new process has one thread, but
    // executing a helper there would need a helper. So the step before exec
    // always fails: the standard library sends its error number to this
    // process, reaps the new one, and nothing is ever executed. The number
    // says what `unshare` answered.
    let flags = wanted.flags();
    let ask = move || {
        // SAFETY: Without the flag that separates descriptor tables, `unshare`
        // changes only this process, which has one thread and ends here.
        let answer = match unsafe { rustix::thread::unshare_unsafe(flags) } {
            Ok(()) => 0,
            Err(error) => error.raw_os_error(),
        };
        Err(io::Error::from_raw_os_error(ANSWER | answer))
    };
    let mut command = Command::new("/");
    command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    // SAFETY: The closure makes one system call and allocates nothing, so it
    // may run between fork and exec.
    unsafe { command.pre_exec(ask) };

    // The new process is a child of this one, and a sweep must not see it.
    let _children = crate::spawn::registry();
    interpret(command.status().map(|_| ()))
}

/// @brief Reads the answer from the error of the standard library.
///
/// @param result What came of the command that never executes.
///
/// @return The answer.
///
/// @retval `Err(_)` It is not an answer.
fn interpret(result: io::Result<()>) -> io::Result<Access> {
    let error = result
        .err()
        .unwrap_or_else(|| io::ErrorKind::InvalidData.into());
    match error.raw_os_error() {
        Some(ANSWER) => Ok(Access::Available),
        Some(code) if code & ANSWER != 0 => Ok(Access::Denied(code & !ANSWER)),
        _ => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_new_process_can_answer() {
        let from_child = |code| interpret(Err(io::Error::from_raw_os_error(code)));
        assert_eq!(from_child(ANSWER).unwrap(), Access::Available);
        assert_eq!(
            from_child(ANSWER | libc::EPERM).unwrap(),
            Access::Denied(libc::EPERM)
        );
        // The process could not be created.
        let error = from_child(libc::EAGAIN).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::EAGAIN));
        // Something was executed.
        assert!(interpret(Ok(())).is_err());
    }
}
