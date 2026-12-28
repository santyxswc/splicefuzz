/*
 * @file link.rs
 * @brief What the launcher tells the fuzzer.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.8.0
 * @copyright Apache-2.0
 */

//! @brief What the launcher tells the fuzzer.
//!
//! The two ends are a pair of connected sockets. The target never has the one of the
//! launcher: it is closed when the program is executed, and the target can neither
//! trace the processes that have it nor open their descriptors. So nothing that a
//! target does looks like a message.

use std::io::{self, Read as _, Write as _};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::time::Duration;

use super::{Confinement, Layer, Trouble};

/// @brief Bytes of a message.
const LEN: usize = 16;

/// @brief Asks process 1 to end what the target left.
pub(super) const SWEEP: u8 = b's';

/// @brief How a target ended, as its parent saw it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Ending {
    /// @brief It exited with this code.
    Code(u8),
    /// @brief This signal ended it.
    Signal(u8),
}

/// @brief A message of the launcher.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Message {
    /// @brief The program was executed. This is its PID in its own namespace.
    Started(u32),
    /// @brief A step of the confinement failed, and nothing was executed.
    Failed(Trouble),
    /// @brief The last process before the program failed, with this number of
    /// [`Failure`](crate::spawn).
    Refused(i32),
    /// @brief The target ended, and no process of the namespace is left.
    Ended(Ending),
    /// @brief What was left was looked for.
    Swept {
        /// @brief How many processes were ended.
        killed: u32,
        /// @brief How often they were listed.
        rounds: u32,
        /// @brief Whether none is left.
        complete: bool,
    },
    /// @brief Whether a layer works here.
    Tried(Layer, Option<Trouble>),
}

impl Message {
    /// @brief Writes the message.
    ///
    /// @return Its bytes.
    fn encode(self) -> [u8; LEN] {
        let (kind, small, index, first, second) = match self {
            Self::Started(pid) => (1, 0, 0, pid, 0),
            Self::Failed(trouble) => (
                2,
                trouble.step as u8,
                trouble.index,
                trouble.errno.cast_unsigned(),
                0,
            ),
            Self::Refused(code) => (3, 0, 0, code.cast_unsigned(), 0),
            Self::Ended(Ending::Code(code)) => (4, code, 0, 0, 0),
            Self::Ended(Ending::Signal(number)) => (5, number, 0, 0, 0),
            Self::Swept {
                killed,
                rounds,
                complete,
            } => (6, u8::from(complete), 0, killed, rounds),
            Self::Tried(layer, None) => (7, 0, layer as u16, 0, 0),
            Self::Tried(layer, Some(trouble)) => (
                8,
                trouble.step as u8,
                layer as u16,
                trouble.errno.cast_unsigned(),
                0,
            ),
        };
        let head = u32::from_le_bytes([kind, small, 0, 0]) | u32::from(index) << 16;
        let whole = [head, first, second, 0]
            .into_iter()
            .rev()
            .fold(0_u128, |whole, part| whole << 32 | u128::from(part));
        whole.to_le_bytes()
    }

    /// @brief Reads a message.
    ///
    /// @param bytes The bytes.
    ///
    /// @return The message, or `None` if the launcher does not write such bytes.
    fn decode(bytes: [u8; LEN]) -> Option<Self> {
        let [kind, small, low, high, rest @ ..] = bytes;
        let index = u16::from_le_bytes([low, high]);
        let (first, rest) = rest.split_first_chunk()?;
        let first = u32::from_le_bytes(*first);
        let second = u32::from_le_bytes(*rest.first_chunk()?);
        let trouble = |index| {
            Some(Trouble {
                step: *Confinement::ALL.get(usize::from(small))?,
                index,
                errno: first.cast_signed(),
            })
        };
        let layer = || Layer::ALL.get(usize::from(index)).copied();
        let message = match kind {
            1 => Self::Started(first),
            2 => Self::Failed(trouble(index)?),
            3 => Self::Refused(first.cast_signed()),
            4 => Self::Ended(Ending::Code(small)),
            5 => Self::Ended(Ending::Signal(small)),
            6 => Self::Swept {
                killed: first,
                rounds: second,
                complete: small == 1,
            },
            7 => Self::Tried(layer()?, None),
            8 => Self::Tried(layer()?, Some(trouble(0)?)),
            _ => return None,
        };
        (message.encode() == bytes).then_some(message)
    }
}

/// @brief One end of the connection.
#[derive(Debug)]
pub(crate) struct Link(UnixStream);

impl Link {
    /// @brief Creates both ends.
    ///
    /// @return The one of the fuzzer, and a descriptor for the launcher.
    ///
    /// @retval `Err(_)` There are no descriptors left.
    pub(crate) fn pair() -> io::Result<(Self, OwnedFd)> {
        let (ours, theirs) = UnixStream::pair()?;
        Ok((Self(ours), theirs.into()))
    }

    /// @brief Takes the end of the launcher.
    ///
    /// @param descriptor The descriptor.
    ///
    /// @return The end.
    pub(super) fn from_descriptor(descriptor: OwnedFd) -> Self {
        Self(descriptor.into())
    }

    /// @brief Gives the socket, to wait for it together with others.
    ///
    /// @return The socket.
    pub(super) const fn socket(&self) -> &UnixStream {
        &self.0
    }

    /// @brief Sends a message.
    ///
    /// @param message The message.
    ///
    /// @return Nothing.
    ///
    /// @retval `Err(_)` Nobody reads it.
    pub(super) fn send(&self, message: Message) -> io::Result<()> {
        (&self.0).write_all(&message.encode())
    }

    /// @brief Waits for a message.
    ///
    /// @param timeout How long. It is not zero.
    ///
    /// @return The message. `None` if every process that had the other end closed it
    /// or ended.
    ///
    /// @retval `Err(_)` Nothing came in time, or it is no message.
    pub(crate) fn receive(&self, timeout: Duration) -> io::Result<Option<Message>> {
        self.0.set_read_timeout(Some(timeout))?;
        let mut bytes = [0; LEN];
        match (&self.0).read_exact(&mut bytes) {
            Ok(()) => Message::decode(bytes)
                .map(Some)
                .ok_or_else(|| io::ErrorKind::InvalidData.into()),
            Err(error)
                if [io::ErrorKind::UnexpectedEof, io::ErrorKind::ConnectionReset]
                    .contains(&error.kind()) =>
            {
                Ok(None)
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                Err(io::ErrorKind::TimedOut.into())
            }
            Err(error) => Err(error),
        }
    }

    /// @brief Asks process 1 to end what the target left, and waits for it.
    ///
    /// @param timeout How long to wait.
    ///
    /// @return What it found, as in [`Message::Swept`].
    ///
    /// @retval `Err(_)` It did not answer.
    pub(crate) fn sweep(&self, timeout: Duration) -> io::Result<(u32, u32, bool)> {
        (&self.0).write_all(&[SWEEP])?;
        match self.receive(timeout)? {
            Some(Message::Swept {
                killed,
                rounds,
                complete,
            }) => Ok((killed, rounds, complete)),
            Some(_) => Err(io::ErrorKind::InvalidData.into()),
            None => Err(io::ErrorKind::BrokenPipe.into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_message_survives_the_trip_and_nothing_else_is_one() {
        let trouble = Trouble {
            step: Confinement::Wait,
            index: 513,
            errno: libc::EPERM,
        };
        let plain = Trouble {
            index: 0,
            ..trouble
        };
        let messages = [
            Message::Started(2),
            Message::Failed(trouble),
            Message::Refused(-5),
            Message::Ended(Ending::Code(255)),
            Message::Ended(Ending::Signal(6)),
            Message::Swept {
                killed: 3,
                rounds: 2,
                complete: true,
            },
            Message::Tried(Layer::Processes, None),
            Message::Tried(Layer::Proc, Some(plain)),
        ];
        let (ours, theirs) = Link::pair().unwrap();
        let theirs = Link::from_descriptor(theirs);
        for message in messages {
            theirs.send(message).unwrap();
            let second = Duration::from_secs(1);
            assert_eq!(ours.receive(second).unwrap(), Some(message));
            // Any other last byte makes it something else.
            let mut bytes = message.encode();
            bytes[LEN - 1] = 1;
            assert_eq!(Message::decode(bytes), None);
        }
        for kind in [0, 9, 255] {
            let mut bytes = [0; LEN];
            bytes[0] = kind;
            assert_eq!(Message::decode(bytes), None);
        }
        // A step and a layer that do not exist.
        for (kind, place) in [(2, 1), (7, 2), (8, 2)] {
            let mut bytes = [0; LEN];
            bytes[0] = kind;
            bytes[place] = 200;
            assert_eq!(Message::decode(bytes), None);
        }
    }

    #[test]
    fn silence_an_end_and_noise_are_told_apart() {
        let (ours, theirs) = Link::pair().unwrap();
        let theirs = Link::from_descriptor(theirs);
        let short = Duration::from_millis(1);
        let error = ours.receive(short).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        (&theirs.0).write_all(&[9; LEN]).unwrap();
        let error = ours.receive(short).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);

        theirs.send(Message::Started(1)).unwrap();
        let error = ours.sweep(short).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        drop(theirs);
        assert_eq!(ours.receive(short).unwrap(), None);
        assert!(ours.sweep(short).is_err());
    }
}
