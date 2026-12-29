/*
 * @file message.rs
 * @brief What the fuzzer and its auxiliary process tell each other.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.8.0
 * @copyright Apache-2.0
 */

//! @brief What the fuzzer and its auxiliary process tell each other.
//!
//! Each message is one packet of [`LEN`] bytes. There are three requests, and none of
//! them has a path, a name, an argument or a PID in it. Whoever reads a message writes it
//! again and compares, so there is one way to write each, and every other packet is
//! garbage.

use std::io::{self, IoSlice, IoSliceMut};
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use rustix::net::{
    AddressFamily, RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags,
    SendAncillaryBuffer, SendAncillaryMessage, SendFlags, SocketFlags, SocketType,
};
use splicefuzz_core::Signal;

use crate::spawn::Exit;

/// @brief Bytes of a message.
pub(super) const LEN: usize = 16;

/// @brief Most descriptors that can go with a message.
pub(super) const MOST_DESCRIPTORS: usize = 16;

/// @brief What the fuzzer asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Request {
    /// @brief To start what this template says. The descriptors go with it.
    Start(u32),
    /// @brief To end the start with this number.
    Kill(u32),
    /// @brief To end what targets left.
    Sweep,
}

/// @brief Why nothing was started.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub(super) enum Refusal {
    /// @brief As many are alive as may be.
    Busy,
    /// @brief There is no temporary directory for the target.
    Scratch,
    /// @brief There is no process.
    Process,
    /// @brief The launcher could not be executed, or not protected. The number is the
    /// one of a [`Failure`](crate::spawn::Failure).
    Launcher,
}

impl Refusal {
    /// @brief Every one, in the order of their numbers.
    const ALL: [Self; 4] = [Self::Busy, Self::Scratch, Self::Process, Self::Launcher];
}

/// @brief What the auxiliary process says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Answer {
    /// @brief It has its templates, and takes no other.
    Ready,
    /// @brief A launcher was started. Its descriptor goes with this.
    Started {
        /// @brief The number of the start, which only means something here.
        number: u32,
        /// @brief The PID of the launcher, to show it.
        pid: u32,
    },
    /// @brief Nothing was started, with the error number of the system.
    Refused(Refusal, i32),
    /// @brief A launcher ended, and is reaped. [`Exit::TimedOut`] is what the fuzzer
    /// asked for.
    Ended(u32, Exit),
    /// @brief How it ended is not known, with the error number of the system.
    Lost(u32, i32),
    /// @brief What was left was looked for.
    Swept {
        /// @brief How many processes were ended.
        killed: u32,
        /// @brief How often they were listed.
        rounds: u32,
        /// @brief Whether none is left.
        complete: bool,
    },
    /// @brief It could not be looked for, with the error number of the system.
    NotSwept(i32),
}

/// @brief Writes a message.
///
/// @param kind Which one.
///
/// @param small A small number.
///
/// @param first A number.
///
/// @param second Another one.
///
/// @return The bytes.
fn pack(kind: u8, small: u8, first: u32, second: u32) -> [u8; LEN] {
    let head = u32::from_le_bytes([kind, small, 0, 0]);
    let whole = [head, first, second, 0]
        .into_iter()
        .rev()
        .fold(0_u128, |whole, part| whole << 32 | u128::from(part));
    whole.to_le_bytes()
}

/// @brief Takes a message apart.
///
/// @param bytes The bytes.
///
/// @return What [`pack`] was given, if it wrote them.
fn unpack(bytes: [u8; LEN]) -> (u8, u8, u32, u32) {
    let [kind, small, ..] = bytes;
    let whole = u128::from_le_bytes(bytes);
    let part = |place: u32| u32::try_from(whole >> (32 * place) & u128::from(u32::MAX));
    let part = |place| part(place).unwrap_or_default();
    (kind, small, part(1), part(2))
}

/// @brief A message of one of the two sides.
pub(super) trait Message: Sized + Copy {
    /// @brief Writes it.
    ///
    /// @return Its bytes.
    fn encode(self) -> [u8; LEN];

    /// @brief Reads one.
    ///
    /// @param bytes The bytes.
    ///
    /// @return It, or `None` if this side does not write such bytes.
    fn decode(bytes: [u8; LEN]) -> Option<Self>;
}

impl Message for Request {
    fn encode(self) -> [u8; LEN] {
        match self {
            Self::Start(template) => pack(1, 0, template, 0),
            Self::Kill(number) => pack(2, 0, number, 0),
            Self::Sweep => pack(3, 0, 0, 0),
        }
    }

    fn decode(bytes: [u8; LEN]) -> Option<Self> {
        let (kind, _, first, _) = unpack(bytes);
        let request = match kind {
            1 => Self::Start(first),
            2 => Self::Kill(first),
            3 => Self::Sweep,
            _ => return None,
        };
        (request.encode() == bytes).then_some(request)
    }
}

impl Message for Answer {
    fn encode(self) -> [u8; LEN] {
        match self {
            Self::Ready => pack(16, 0, 0, 0),
            Self::Started { number, pid } => pack(17, 0, number, pid),
            Self::Refused(why, errno) => pack(18, why as u8, errno.cast_unsigned(), 0),
            Self::Ended(number, Exit::Code(code)) => pack(19, code, number, 0),
            Self::Ended(number, Exit::Signal(signal)) => pack(20, signal.number(), number, 0),
            Self::Ended(number, Exit::TimedOut) => pack(21, 0, number, 0),
            Self::Lost(number, errno) => pack(22, 0, number, errno.cast_unsigned()),
            Self::Swept {
                killed,
                rounds,
                complete,
            } => pack(23, u8::from(complete), killed, rounds),
            Self::NotSwept(errno) => pack(24, 0, errno.cast_unsigned(), 0),
        }
    }

    fn decode(bytes: [u8; LEN]) -> Option<Self> {
        let (kind, small, first, second) = unpack(bytes);
        let answer = match kind {
            16 => Self::Ready,
            17 => Self::Started {
                number: first,
                pid: second,
            },
            18 => Self::Refused(*Refusal::ALL.get(usize::from(small))?, first.cast_signed()),
            19 => Self::Ended(first, Exit::Code(small)),
            20 => Self::Ended(first, Exit::Signal(Signal::new(small)?)),
            21 => Self::Ended(first, Exit::TimedOut),
            22 => Self::Lost(first, second.cast_signed()),
            23 => Self::Swept {
                killed: first,
                rounds: second,
                complete: small == 1,
            },
            24 => Self::NotSwept(first.cast_signed()),
            _ => return None,
        };
        (answer.encode() == bytes).then_some(answer)
    }
}

/// @brief Creates the two ends of a connection that keeps packets apart.
///
/// @return The ends.
///
/// @retval `Err(_)` There are no descriptors left.
pub(super) fn pair() -> io::Result<(OwnedFd, OwnedFd)> {
    let flags = SocketFlags::CLOEXEC;
    Ok(rustix::net::socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        flags,
        None,
    )?)
}

/// @brief Sends a message.
///
/// @param socket One end.
///
/// @param message The message.
///
/// @param descriptors What goes with it. The other side gets copies.
///
/// @return Nothing.
///
/// @retval `Err(_)` Nobody reads it, or there are too many descriptors.
pub(super) fn send(
    socket: impl AsFd,
    message: impl Message,
    descriptors: &[BorrowedFd<'_>],
) -> io::Result<()> {
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(MOST_DESCRIPTORS))];
    let mut ancillary = SendAncillaryBuffer::new(&mut space);
    // The space can hold one more than it was asked for.
    if descriptors.len() > MOST_DESCRIPTORS
        || !descriptors.is_empty() && !ancillary.push(SendAncillaryMessage::ScmRights(descriptors))
    {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let bytes = message.encode();
    let parts = [IoSlice::new(&bytes)];
    let sent = rustix::io::retry_on_intr(|| {
        rustix::net::sendmsg(&socket, &parts, &mut ancillary, SendFlags::NOSIGNAL)
    })?;
    if sent == LEN {
        Ok(())
    } else {
        Err(io::ErrorKind::WriteZero.into())
    }
}

/// @brief Waits for a message.
///
/// @param socket One end.
///
/// @return The message and what came with it. `None` if nobody has the other end.
///
/// @retval `Err(_)` It is no message of the other side, and what came with it is closed.
pub(super) fn receive<M: Message>(socket: impl AsFd) -> io::Result<Option<(M, Vec<OwnedFd>)>> {
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(MOST_DESCRIPTORS))];
    let mut ancillary = RecvAncillaryBuffer::new(&mut space);
    // One more, so that a longer packet does not look like one that fits.
    let mut bytes = [0; LEN + 1];
    let received = loop {
        let mut parts = [IoSliceMut::new(&mut bytes)];
        let flags = RecvFlags::CMSG_CLOEXEC;
        match rustix::net::recvmsg(&socket, &mut parts, &mut ancillary, flags) {
            Err(rustix::io::Errno::INTR) => {}
            Err(rustix::io::Errno::CONNRESET) => return Ok(None),
            received => break received?,
        }
    };
    let mut descriptors = Vec::new();
    for message in ancillary.drain() {
        if let RecvAncillaryMessage::ScmRights(rights) = message {
            descriptors.extend(rights);
        }
    }
    if received.bytes == 0 {
        return Ok(None);
    }
    let cut = ReturnFlags::TRUNC | ReturnFlags::CTRUNC;
    let whole = !received.flags.intersects(cut) && descriptors.len() <= MOST_DESCRIPTORS;
    let message = bytes
        .first_chunk()
        .filter(|_| whole && received.bytes == LEN)
        .and_then(|bytes| M::decode(*bytes));
    message
        .map(|message| Some((message, descriptors)))
        .ok_or_else(|| io::ErrorKind::InvalidData.into())
}

#[cfg(test)]
mod tests {
    use std::fmt::Debug;

    use super::*;

    /// @brief Checks that a message is read as it was written, and nothing near it is.
    fn survives<M: Message + PartialEq + Debug>(message: M) {
        let bytes = message.encode();
        assert_eq!(M::decode(bytes), Some(message));
        // Nobody uses these.
        for place in [2, 3, 12, 15] {
            let mut bytes = bytes;
            bytes[place] = 1;
            assert_eq!(M::decode(bytes), None, "{message:?}");
        }
    }

    #[test]
    fn a_message_survives_the_trip_and_nothing_else_is_one() {
        for request in [Request::Start(3), Request::Kill(u32::MAX), Request::Sweep] {
            survives(request);
            assert_eq!(Answer::decode(request.encode()), None);
        }
        let mut answers = vec![
            Answer::Ready,
            Answer::Started { number: 7, pid: 9 },
            Answer::Ended(1, Exit::Code(255)),
            Answer::Ended(2, Exit::Signal(Signal::new(6).unwrap())),
            Answer::Ended(3, Exit::TimedOut),
            Answer::Lost(4, libc::ETIMEDOUT),
            Answer::Swept {
                killed: 1,
                rounds: 2,
                complete: true,
            },
            Answer::NotSwept(-1),
        ];
        answers.extend(Refusal::ALL.map(|why| Answer::Refused(why, 5)));
        for answer in answers {
            survives(answer);
            assert_eq!(Request::decode(answer.encode()), None);
        }
        // A field that a message does not have.
        assert_eq!(Request::decode(pack(3, 0, 1, 0)), None);
        assert_eq!(Request::decode(pack(1, 1, 0, 0)), None);
        for kind in [0, 4, 15, 25, 255] {
            assert_eq!(Request::decode(pack(kind, 0, 0, 0)), None);
            assert_eq!(Answer::decode(pack(kind, 0, 0, 0)), None);
        }
        assert_eq!(Answer::decode(pack(18, 4, 0, 0)), None);
        assert_eq!(Answer::decode(pack(20, 200, 0, 0)), None);
    }

    #[test]
    fn descriptors_travel_and_too_many_do_not() {
        let (ours, theirs) = pair().unwrap();
        let some = [ours.as_fd(); MOST_DESCRIPTORS];
        send(&ours, Request::Start(0), &some).unwrap();
        let (request, received) = receive::<Request>(&theirs).unwrap().unwrap();
        assert_eq!(request, Request::Start(0));
        assert_eq!(received.len(), MOST_DESCRIPTORS);
        drop(received);
        let many = [ours.as_fd(); MOST_DESCRIPTORS + 1];
        assert!(send(&ours, Request::Start(0), &many).is_err());
        drop(ours);
        assert!(receive::<Request>(&theirs).unwrap().is_none());
        assert!(send(&theirs, Answer::Ready, &[]).is_err());
    }
}
