/*
 * @file tool.rs
 * @brief Runs a program that the user trusts, such as a compiler.
 * @author Santiago Caicedo
 * @date 2026-12-26
 * @since 0.3.0
 * @copyright Apache-2.0
 */

//! @brief Runs a program that the user trusts, such as a compiler.
//!
//! It is the opposite of [`spawn`](crate::spawn). The program takes the place of
//! this one: it has its environment, its input, its output and its terminal, and
//! no deadline. Only its end is watched, together with the wish of the user to
//! stop.

use std::io;
use std::os::unix::process::ExitStatusExt as _;
use std::process::{Child, ExitStatus};

use rustix::event::{PollFd, PollFlags, Timespec};
use rustix::io::Errno;
use rustix::process::{Pid, PidfdFlags, Signal};

/// @brief How long a request to stop can go unnoticed. A signal interrupts the
/// wait, so this only matters if it arrives just before the wait begins.
const PAUSE: Timespec = Timespec {
    tv_sec: 0,
    tv_nsec: 100_000_000,
};

/// @brief Waits for a program, and passes a request to stop on to it.
///
/// @param child The program. It was started with the standard library.
///
/// @param is_stopped Tells whether the user wants to stop. After the first yes,
/// the program gets one SIGTERM, and the wait goes on until it ends.
///
/// @return How it ended.
///
/// @retval `Err(_)` The system does not let it be watched. It may still be
/// running.
pub fn wait(child: &mut Child, is_stopped: impl Fn() -> bool) -> io::Result<ExitStatus> {
    let pidfd = rustix::process::pidfd_open(Pid::from_child(child), PidfdFlags::empty())?;
    let mut told = false;
    loop {
        if !told && is_stopped() {
            told = true;
            // It can only fail because the program has ended, which is what
            // comes next.
            let _ = rustix::process::pidfd_send_signal(&pidfd, Signal::TERM);
        }
        let mut descriptors = [PollFd::new(&pidfd, PollFlags::IN)];
        match rustix::event::poll(&mut descriptors, Some(&PAUSE)) {
            Ok(0) | Err(Errno::INTR) => {}
            Ok(_) => return child.wait(),
            Err(error) => return Err(error.into()),
        }
    }
}

/// @brief Gives the exit code that a shell would give.
///
/// @param status How a program ended.
///
/// @return Its exit code, or 128 and the number of the signal that ended it.
#[must_use]
pub fn exit_code(status: ExitStatus) -> u8 {
    let code = status
        .code()
        .or_else(|| status.signal()?.checked_add(128))
        .and_then(|code| u8::try_from(code).ok());
    // Linux has no other ending. Whatever it is, it is not a success.
    code.unwrap_or(u8::MAX)
}
