/*
 * @file channel.rs
 * @brief Messages of a fixed size between the fuzzer and a target.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.4.0
 * @copyright Apache-2.0
 */

//! @brief Messages of a fixed size between the fuzzer and a target.
//!
//! There are two pipes, one for each direction. A target can do anything to its
//! ends: fill one, empty the other, leave half a message, or give them to a
//! process that lives on. So nothing here waits without a deadline, and writing
//! does not wait at all.
//!
//! The fuzzer keeps the ends of the target open too. That a pipe was closed then
//! never looks like an event: a write does not raise SIGPIPE, and a read does
//! not find an end that somebody could take for the death of a process. That the
//! target ended is only known from its pidfd.

use std::io;
use std::os::fd::OwnedFd;
use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags};
use rustix::fs::OFlags;
use rustix::io::Errno;

use crate::spawn::{Running, poll_until};

/// @brief Largest write that the kernel never mixes with another one and never
/// does by halves: `PIPE_BUF` on Linux.
const LARGEST: usize = 4096;

/// @brief What came from the target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Received<const LEN: usize> {
    /// @brief The bytes of a message. The target wrote them.
    Message([u8; LEN]),
    /// @brief The target has ended, and there is no other message of it.
    Ended,
    /// @brief The deadline passed.
    TimedOut,
}

/// @brief The two pipes between the fuzzer and one target.
///
/// @tparam LEN Bytes of a message, in both directions. At most `PIPE_BUF`.
///
/// @invariant The two ends of the fuzzer never block, and no other process has
/// them. The kernel keeps that setting apart from the one of the other ends, so
/// the target cannot change it.
///
/// @example
///
/// ```
/// use std::fs::File;
/// use std::io::{Read as _, Write as _};
///
/// use splicefuzz_os::channel::Channel;
///
/// let mut channel = Channel::<4>::new()?;
/// let [control, status] = channel.for_target()?;
///
/// assert!(channel.send(b"ping")?);
/// let mut heard = [0; 4];
/// File::from(control).read_exact(&mut heard)?;
/// assert_eq!(&heard, b"ping");
///
/// File::from(status).write_all(b"pong?")?;
/// assert_eq!(channel.try_receive()?, Some(*b"pong"));
/// // Half a message is none, and it is not lost.
/// assert_eq!(channel.try_receive()?, None);
/// assert_eq!(channel.partial(), 1);
/// # Ok::<(), std::io::Error>(())
/// ```
#[derive(Debug)]
pub struct Channel<const LEN: usize> {
    /// @brief Where the fuzzer writes.
    commands: OwnedFd,
    /// @brief Where the fuzzer reads.
    reports: OwnedFd,
    /// @brief Where the target reads and where it writes.
    of_target: [OwnedFd; 2],
    /// @brief The start of a message whose end has not come.
    buffer: [u8; LEN],
    /// @brief How many bytes of it there are. Less than `LEN`.
    filled: usize,
}

impl<const LEN: usize> Channel<LEN> {
    /// @brief Refuses a length that the kernel could split.
    const FITS: () = assert!(LEN > 0 && LEN <= LARGEST);

    /// @brief Creates the pipes.
    ///
    /// @return The channel, empty. All its descriptors are closed when a program
    /// is executed.
    ///
    /// @retval `Err(_)` There are no descriptors left.
    pub fn new() -> io::Result<Self> {
        let () = Self::FITS;
        let (control, commands) = io::pipe()?;
        let (reports, status) = io::pipe()?;
        let (commands, reports) = (OwnedFd::from(commands), OwnedFd::from(reports));
        for end in [&commands, &reports] {
            let flags = rustix::fs::fcntl_getfl(end)?;
            rustix::fs::fcntl_setfl(end, flags | OFlags::NONBLOCK)?;
        }
        Ok(Self {
            commands,
            reports,
            of_target: [control.into(), status.into()],
            buffer: [0; LEN],
            filled: 0,
        })
    }

    /// @brief Gives the ends of the target.
    ///
    /// @return Duplicates of the end from which it reads and of the one to which
    /// it writes, for [`Launch::inherit`](crate::spawn::Launch::inherit).
    ///
    /// @retval `Err(_)` There are no descriptors left.
    pub fn for_target(&self) -> io::Result<[OwnedFd; 2]> {
        let [control, status] = &self.of_target;
        Ok([control.try_clone()?, status.try_clone()?])
    }

    /// @brief Sends a message, all of it or nothing. It never waits.
    ///
    /// @param message The message.
    ///
    /// @return Whether there was room. A target that reads its messages leaves
    /// room for more than a hundred.
    ///
    /// @retval `Err(_)` The system refuses.
    pub fn send(&self, message: &[u8; LEN]) -> io::Result<bool> {
        loop {
            match rustix::io::write(&self.commands, message) {
                // The kernel does not split a write of this size.
                Ok(written) => return Ok(written == LEN),
                Err(Errno::AGAIN) => return Ok(false),
                Err(Errno::INTR) => {}
                Err(error) => return Err(error.into()),
            }
        }
    }

    /// @brief Takes a message if there is one. It never waits.
    ///
    /// @return The message. `None` if all of it has not come.
    ///
    /// @retval `Err(_)` The pipe cannot be read.
    pub fn try_receive(&mut self) -> io::Result<Option<[u8; LEN]>> {
        loop {
            // It is never at the end: a full message is taken out below.
            let Some(rest) = self.buffer.get_mut(self.filled..) else {
                return Err(io::ErrorKind::InvalidData.into());
            };
            match rustix::io::read(&self.reports, rest) {
                Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
                Ok(count) => self.filled += count,
                Err(Errno::AGAIN) => return Ok(None),
                Err(Errno::INTR) => {}
                Err(error) => return Err(error.into()),
            }
            if self.filled >= LEN {
                self.filled = 0;
                return Ok(Some(self.buffer));
            }
        }
    }

    /// @brief Waits for a message.
    ///
    /// @param target The process whose end ends the wait too. What it wrote
    /// before its end comes first.
    ///
    /// @param timeout How long to wait, however many bytes come meanwhile.
    ///
    /// @return What came.
    ///
    /// @retval `Err(_)` The system does not let the pipe or the process be
    /// watched.
    pub fn receive(&mut self, target: &Running, timeout: Duration) -> io::Result<Received<LEN>> {
        // Without a deadline if it is beyond what the clock can count.
        let deadline = Instant::now().checked_add(timeout);
        loop {
            let mut descriptors = [
                PollFd::new(&self.reports, PollFlags::IN),
                PollFd::new(target.pidfd(), PollFlags::IN),
            ];
            let happened = poll_until(&mut descriptors, deadline)?;
            let ended = !descriptors[1].revents().is_empty();
            // Also after its end was seen, for what it wrote just before.
            if let Some(message) = self.try_receive()? {
                return Ok(Received::Message(message));
            }
            if ended {
                return Ok(Received::Ended);
            }
            if !happened {
                return Ok(Received::TimedOut);
            }
        }
    }

    /// @brief Tells how much there is of a message whose end has not come.
    ///
    /// @return The number of bytes.
    #[must_use]
    pub fn partial(&self) -> usize {
        self.filled
    }
}

#[cfg(test)]
mod tests {
    use std::fs::File;
    use std::io::{Read as _, Write as _};

    use super::*;
    use crate::memfd::CappedCapture;
    use crate::spawn::{CoreDumps, Launch, Limits, Supervisor};

    /// @brief Far more than any of these waits needs.
    const LONG: Duration = Duration::from_secs(120);

    /// @brief Starts a shell with the end for the reports as its standard output.
    fn shell(channel: &Channel<4>, text: &str) -> Running {
        let [control, status] = channel.for_target().unwrap();
        let launch = Launch {
            program: "/bin/sh".into(),
            args: vec!["-c".into(), text.into()],
            env: Vec::new(),
            stdin: Some(control),
            stdout: Some(status),
            stderr: CappedCapture::new(4096).unwrap().writer().unwrap(),
            inherit: Vec::new(),
            core_dumps: CoreDumps::Suppress,
            limits: Limits::default(),
        };
        Supervisor::install().unwrap().spawn(launch).unwrap()
    }

    #[test]
    fn a_target_that_does_not_read_blocks_nobody() {
        let channel = Channel::<4>::new().unwrap();
        let mut sent = 0;
        while channel.send(b"text").unwrap() {
            sent += 1;
        }
        assert!(sent > 100);
        let [control, _] = channel.for_target().unwrap();
        let mut heard = vec![0; sent * 4];
        File::from(control).read_exact(&mut heard).unwrap();
        assert!(channel.send(b"text").unwrap());
    }

    #[test]
    fn what_was_written_before_the_end_comes_before_the_end() {
        let mut channel = Channel::new().unwrap();
        let running = shell(&channel, "printf onetwo; printf 33");
        for expected in [b"onet", b"wo33"] {
            let received = channel.receive(&running, LONG).unwrap();
            assert_eq!(received, Received::Message(*expected));
        }
        assert_eq!(channel.receive(&running, LONG).unwrap(), Received::Ended);
        assert_eq!(channel.partial(), 0);
    }

    #[test]
    fn closing_the_pipes_is_no_event() {
        let mut channel = Channel::new().unwrap();
        let running = shell(&channel, "printf ab; exec sleep 1000 <&- >&-");
        let received = channel.receive(&running, Duration::from_millis(300));
        assert_eq!(received.unwrap(), Received::TimedOut);
        assert!(channel.send(b"text").unwrap());
        // The half message can only be late, and is not lost.
        while channel.partial() < 2 {
            let short = Duration::from_millis(10);
            assert_eq!(
                channel.receive(&running, short).unwrap(),
                Received::TimedOut
            );
        }
        let [_, status] = channel.for_target().unwrap();
        File::from(status).write_all(b"cd").unwrap();
        let received = channel.receive(&running, LONG).unwrap();
        assert_eq!(received, Received::Message(*b"abcd"));
    }
}
