/*
 * @file channel.rs
 * @brief The messages between the fuzzer and the runtime.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.4.0
 * @copyright Apache-2.0
 */

//! @brief The messages between the fuzzer and the runtime.
//!
//! The fuzzer writes a [`Command`] on one pipe and reads a [`Report`] on the
//! other. All have the same size and the same fields, and a field that a kind
//! does not use is zero, so each message has one form and anything else is
//! refused. [`Dialogue`] says which report may come after which command.
//!
//! A report was written by a target that is hostile (ADR 0009). It can be false
//! and still have the right form: what a [`Dialogue`] accepts is an answer to
//! what was asked, and not a proof of what happened.

use core::error::Error;
use core::fmt;

use splicefuzz_core::Signal;

use crate::layout::{
    CAPABILITIES, CAPABILITY_DRIVER, COMMAND_EXIT, COMMAND_MODE, COMMAND_RETIRE, COMMAND_RUN,
    COMMAND_SPAWN, MESSAGE_CAPABILITIES_AT, MESSAGE_GENERATION_AT, MESSAGE_GUARDS_AT,
    MESSAGE_ITERATION_AT, MESSAGE_KIND_AT, MESSAGE_LEN, MESSAGE_MAGIC, MESSAGE_MAGIC_AT,
    MESSAGE_VALUE_AT, MODE_PERSISTENT, MODE_SINGLE, REFUSAL_COMMAND, REFUSAL_FORK, REFUSAL_INPUT,
    REFUSAL_LENGTH, REFUSAL_MEMORY, REFUSAL_MODE, REFUSAL_WAIT, REPORT_DONE, REPORT_ENDED,
    REPORT_HELLO, REPORT_REFUSED, REPORT_STARTED, VERSION,
};
use crate::read::{u32_at, u64_at};

mod dialogue;

pub use dialogue::{Dialogue, Event, Misuse, Violation};

/// @brief Position of the field that no kind uses.
const RESERVED_AT: usize = 36;

/// @brief How the children of a forkserver are used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// @brief Each child runs one input and ends by itself.
    Single,
    /// @brief A child runs inputs until it is told to end. The program needs
    /// the driver.
    Persistent,
}

/// @brief What the fuzzer asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Command {
    /// @brief Answers the hello: how the children are going to be used.
    Mode {
        /// @brief The mode.
        mode: Mode,
        /// @brief Whether the input is in the input region, which only a program
        /// with the driver reads.
        driver: bool,
    },
    /// @brief Create a child.
    Spawn {
        /// @brief Number of the child.
        generation: u64,
        /// @brief Bytes of the input in its region. Zero if it is not there.
        len: u32,
    },
    /// @brief Run one input, in a persistent child.
    Run {
        /// @brief Number of the child.
        generation: u64,
        /// @brief Number of the input.
        iteration: u64,
        /// @brief Bytes of the input in its region.
        len: u32,
    },
    /// @brief The persistent child ends.
    Retire {
        /// @brief Number of the child.
        generation: u64,
    },
    /// @brief The forkserver ends.
    Exit,
}

/// @brief Why the runtime cannot go on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// @brief The program cannot do the mode.
    Mode,
    /// @brief There is no usable input region.
    Input,
    /// @brief The input is longer than its region.
    Length,
    /// @brief A command is not one, or came when it could not.
    Command,
    /// @brief The system creates no process.
    Fork,
    /// @brief The system gives no memory.
    Memory,
    /// @brief The end of the child cannot be seen.
    Wait,
}

impl Refusal {
    /// @brief Every refusal with its number.
    const ALL: [(u32, Self); 7] = [
        (REFUSAL_MODE, Self::Mode),
        (REFUSAL_INPUT, Self::Input),
        (REFUSAL_LENGTH, Self::Length),
        (REFUSAL_COMMAND, Self::Command),
        (REFUSAL_FORK, Self::Fork),
        (REFUSAL_MEMORY, Self::Memory),
        (REFUSAL_WAIT, Self::Wait),
    ];

    /// @brief Gives the number of a refusal.
    ///
    /// @return The number, which is never zero.
    fn number(self) -> u32 {
        Self::ALL
            .iter()
            .find(|(_, refusal)| *refusal == self)
            .map_or(0, |(number, _)| *number)
    }
}

impl fmt::Display for Refusal {
    /// @brief Writes the reason.
    ///
    /// @param f Destination.
    ///
    /// @return The result of writing.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Mode => "it cannot be used in this mode",
            Self::Input => "it has no memory from which to read the input",
            Self::Length => "the input is longer than the memory for it",
            Self::Command => "it did not understand a command",
            Self::Fork => "it could not create a process",
            Self::Memory => "it could not get memory",
            Self::Wait => "it could not wait for its child",
        })
    }
}

/// @brief How a child ended, according to the forkserver.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum End {
    /// @brief It exited with this code.
    Code(u8),
    /// @brief This signal ended it.
    Signal(Signal),
}

impl End {
    /// @brief Reads a status as `waitpid` gives it on Linux.
    ///
    /// @param status The status.
    ///
    /// @return How the process ended, or `None` if the status is not the one of
    /// a process that has ended.
    ///
    /// @example
    ///
    /// ```
    /// use splicefuzz_core::Signal;
    /// use splicefuzz_proto::channel::End;
    ///
    /// assert_eq!(End::from_wait_status(0x0300), Some(End::Code(3)));
    /// // SIGSEGV, with a core dump.
    /// let signal = Signal::new(11).map(End::Signal);
    /// assert_eq!(End::from_wait_status(0x8b), signal);
    /// // A process that was stopped.
    /// assert_eq!(End::from_wait_status(0x137f), None);
    /// ```
    #[must_use]
    pub fn from_wait_status(status: u32) -> Option<Self> {
        let [low, code, 0, 0] = status.to_le_bytes() else {
            return None;
        };
        match (low, code) {
            (0, code) => Some(Self::Code(code)),
            (low, 0) => Signal::new(low & 0x7f).map(Self::Signal),
            _ => None,
        }
    }
}

/// @brief What the runtime says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Report {
    /// @brief The forkserver is there. It is the first message.
    Hello {
        /// @brief How many guards the program has.
        guards: u32,
        /// @brief Whether it has the driver for `LLVMFuzzerTestOneInput`.
        driver: bool,
    },
    /// @brief The runtime cannot go on, and ends.
    Refused(Refusal),
    /// @brief The child was created.
    Started {
        /// @brief Number of the child.
        generation: u64,
        /// @brief Its process, according to the target. **It is only something
        /// to print:** no signal may ever be sent to it.
        pid: u32,
    },
    /// @brief The persistent child has run the input.
    Done {
        /// @brief Number of the child.
        generation: u64,
        /// @brief Number of the input.
        iteration: u64,
    },
    /// @brief The child has ended.
    Ended {
        /// @brief Number of the child.
        generation: u64,
        /// @brief Its status, as `waitpid` gives it.
        status: u32,
    },
}

/// @brief Why some bytes are not a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum MessageError {
    /// @brief There are more or fewer bytes than a message has.
    Length {
        /// @brief How many there are.
        len: usize,
    },
    /// @brief There is no magic number.
    NoMagic,
    /// @brief The kind is not one of this direction.
    Kind {
        /// @brief The kind.
        kind: u32,
    },
    /// @brief A hello has another version of the protocol.
    Version {
        /// @brief The version.
        found: u32,
    },
    /// @brief A field has a value that it cannot have in this kind.
    Field {
        /// @brief The kind.
        kind: u32,
        /// @brief Position of the field.
        at: usize,
    },
}

impl fmt::Display for MessageError {
    /// @brief Writes the reason.
    ///
    /// @param f Destination.
    ///
    /// @return The result of writing.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Length { len } => {
                write!(f, "a message has {MESSAGE_LEN} bytes, and there are {len}")
            }
            Self::NoMagic => f.write_str("the bytes are not a message"),
            Self::Kind { kind } => write!(f, "there is no message of the kind {kind}"),
            Self::Version { found } => write!(
                f,
                "the program speaks version {found} of the protocol, and this is version {VERSION}"
            ),
            Self::Field { kind, at } => write!(
                f,
                "a message of the kind {kind} has an impossible value at its byte {at}"
            ),
        }
    }
}

impl Error for MessageError {}

/// @brief The fields of a message, without their meaning.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct Fields {
    /// @brief Its kind.
    kind: u32,
    /// @brief The child.
    generation: u64,
    /// @brief The input.
    iteration: u64,
    /// @brief The number whose meaning depends on the kind.
    value: u32,
    /// @brief The number of guards.
    guards: u32,
    /// @brief The capabilities.
    capabilities: u32,
}

impl Fields {
    /// @brief Reads the fields.
    ///
    /// @param bytes The message.
    ///
    /// @return The fields.
    ///
    /// @retval `Err(MessageError::Length { .. })` It has another size.
    ///
    /// @retval `Err(MessageError::NoMagic)` It does not start like a message.
    ///
    /// @retval `Err(MessageError::Field { .. })` The field that nobody uses has
    /// something.
    fn read(bytes: &[u8]) -> Result<Self, MessageError> {
        let length = MessageError::Length { len: bytes.len() };
        if bytes.len() != MESSAGE_LEN {
            return Err(length);
        }
        let short = |at| u32_at(bytes, at).ok_or(length);
        let long = |at| u64_at(bytes, at).ok_or(length);
        if short(MESSAGE_MAGIC_AT)? != MESSAGE_MAGIC {
            return Err(MessageError::NoMagic);
        }
        let kind = short(MESSAGE_KIND_AT)?;
        if short(RESERVED_AT)? != 0 {
            return Err(MessageError::Field {
                kind,
                at: RESERVED_AT,
            });
        }
        Ok(Self {
            kind,
            generation: long(MESSAGE_GENERATION_AT)?,
            iteration: long(MESSAGE_ITERATION_AT)?,
            value: short(MESSAGE_VALUE_AT)?,
            guards: short(MESSAGE_GUARDS_AT)?,
            capabilities: short(MESSAGE_CAPABILITIES_AT)?,
        })
    }

    /// @brief Writes the fields.
    ///
    /// @return The message.
    fn write(self) -> [u8; MESSAGE_LEN] {
        let fields = MESSAGE_MAGIC
            .to_ne_bytes()
            .into_iter()
            .chain(self.kind.to_ne_bytes())
            .chain(self.generation.to_ne_bytes())
            .chain(self.iteration.to_ne_bytes())
            .chain(self.value.to_ne_bytes())
            .chain(self.guards.to_ne_bytes())
            .chain(self.capabilities.to_ne_bytes());
        // The field that nobody uses is the last one, and stays zero.
        let mut bytes = [0; MESSAGE_LEN];
        for (to, from) in bytes.iter_mut().zip(fields) {
            *to = from;
        }
        bytes
    }

    /// @brief Refuses a message with something in a field that its kind does not
    /// use.
    ///
    /// @param used What the fields are allowed to be: the same message, with
    /// zeros in the others.
    ///
    /// @return Nothing.
    ///
    /// @retval `Err(MessageError::Field { .. })` There is something else.
    fn only(&self, used: &Self) -> Result<(), MessageError> {
        let fields = [
            (MESSAGE_GENERATION_AT, self.generation == used.generation),
            (MESSAGE_ITERATION_AT, self.iteration == used.iteration),
            (MESSAGE_VALUE_AT, self.value == used.value),
            (MESSAGE_GUARDS_AT, self.guards == used.guards),
            (
                MESSAGE_CAPABILITIES_AT,
                self.capabilities == used.capabilities,
            ),
        ];
        match fields.iter().find(|(_, equal)| !equal) {
            Some((at, _)) => Err(self.wrong(*at)),
            None => Ok(()),
        }
    }

    /// @brief Describes a field with an impossible value.
    ///
    /// @param at Its position.
    ///
    /// @return The error.
    fn wrong(&self, at: usize) -> MessageError {
        MessageError::Field {
            kind: self.kind,
            at,
        }
    }

    /// @brief Reads the capabilities.
    ///
    /// @return Whether the driver is one of them.
    ///
    /// @retval `Err(MessageError::Field { .. })` One is not defined.
    fn driver(&self) -> Result<bool, MessageError> {
        if self.capabilities & !CAPABILITIES != 0 {
            return Err(self.wrong(MESSAGE_CAPABILITIES_AT));
        }
        Ok(self.capabilities & CAPABILITY_DRIVER != 0)
    }
}

/// @brief Gives the capabilities as a number.
///
/// @param driver Whether the driver is one.
///
/// @return The number.
fn capabilities(driver: bool) -> u32 {
    if driver { CAPABILITY_DRIVER } else { 0 }
}

impl Command {
    /// @brief Writes the command as the runtime reads it.
    ///
    /// @return The bytes.
    #[must_use]
    pub fn encode(self) -> [u8; MESSAGE_LEN] {
        self.fields().write()
    }

    /// @brief Reads a command. Only a runtime does that, and the tests.
    ///
    /// @param bytes The message.
    ///
    /// @return The command.
    ///
    /// @retval `Err(_)` It is not one.
    pub fn decode(bytes: &[u8]) -> Result<Self, MessageError> {
        let fields = Fields::read(bytes)?;
        let Fields {
            kind,
            generation,
            iteration,
            value,
            ..
        } = fields;
        let command = match kind {
            COMMAND_MODE => Self::Mode {
                mode: match value {
                    MODE_SINGLE => Mode::Single,
                    MODE_PERSISTENT => Mode::Persistent,
                    _ => return Err(fields.wrong(MESSAGE_VALUE_AT)),
                },
                driver: fields.driver()?,
            },
            COMMAND_SPAWN => Self::Spawn {
                generation,
                len: value,
            },
            COMMAND_RUN => Self::Run {
                generation,
                iteration,
                len: value,
            },
            COMMAND_RETIRE => Self::Retire { generation },
            COMMAND_EXIT => Self::Exit,
            _ => return Err(MessageError::Kind { kind }),
        };
        fields.only(&command.fields())?;
        Ok(command)
    }

    /// @brief Gives the fields.
    ///
    /// @return The fields. Those without a meaning are zero.
    fn fields(self) -> Fields {
        let none = Fields::default();
        match self {
            Self::Mode { mode, driver } => Fields {
                kind: COMMAND_MODE,
                value: match mode {
                    Mode::Single => MODE_SINGLE,
                    Mode::Persistent => MODE_PERSISTENT,
                },
                capabilities: capabilities(driver),
                ..none
            },
            Self::Spawn { generation, len } => Fields {
                kind: COMMAND_SPAWN,
                generation,
                value: len,
                ..none
            },
            Self::Run {
                generation,
                iteration,
                len,
            } => Fields {
                kind: COMMAND_RUN,
                generation,
                iteration,
                value: len,
                ..none
            },
            Self::Retire { generation } => Fields {
                kind: COMMAND_RETIRE,
                generation,
                ..none
            },
            Self::Exit => Fields {
                kind: COMMAND_EXIT,
                ..none
            },
        }
    }
}

impl Report {
    /// @brief Writes the report as a runtime does. The fuzzer never needs it.
    ///
    /// @return The bytes.
    #[must_use]
    pub fn encode(self) -> [u8; MESSAGE_LEN] {
        self.fields().write()
    }

    /// @brief Reads what the runtime wrote.
    ///
    /// @param bytes A private copy of the message.
    ///
    /// @return The report. Every number in it can be a lie.
    ///
    /// @retval `Err(MessageError::Length { .. })` It has another size.
    ///
    /// @retval `Err(MessageError::NoMagic)` It is no message.
    ///
    /// @retval `Err(MessageError::Kind { .. })` It is no report.
    ///
    /// @retval `Err(MessageError::Version { .. })` It is a hello of another
    /// version.
    ///
    /// @retval `Err(MessageError::Field { .. })` A field has a value that it
    /// cannot have.
    ///
    /// @example
    ///
    /// ```
    /// use splicefuzz_proto::channel::{MessageError, Report};
    ///
    /// let done = Report::Done { generation: 1, iteration: 7 };
    /// assert_eq!(Report::decode(&done.encode()), Ok(done));
    /// assert_eq!(Report::decode(&[0; 40]), Err(MessageError::NoMagic));
    /// ```
    pub fn decode(bytes: &[u8]) -> Result<Self, MessageError> {
        let fields = Fields::read(bytes)?;
        let Fields {
            kind,
            generation,
            iteration,
            value,
            guards,
            ..
        } = fields;
        let report = match kind {
            REPORT_HELLO => {
                // Before anything else of it: the rest can have another meaning
                // in another version.
                if value != VERSION {
                    return Err(MessageError::Version { found: value });
                }
                Self::Hello {
                    guards,
                    driver: fields.driver()?,
                }
            }
            REPORT_REFUSED => Self::Refused(
                Refusal::ALL
                    .iter()
                    .find(|(number, _)| *number == value)
                    .map(|(_, refusal)| *refusal)
                    .ok_or(fields.wrong(MESSAGE_VALUE_AT))?,
            ),
            REPORT_STARTED => Self::Started {
                generation,
                pid: value,
            },
            REPORT_DONE => Self::Done {
                generation,
                iteration,
            },
            REPORT_ENDED => Self::Ended {
                generation,
                status: value,
            },
            _ => return Err(MessageError::Kind { kind }),
        };
        fields.only(&report.fields())?;
        Ok(report)
    }

    /// @brief Names the kind.
    ///
    /// @return A word.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Hello { .. } => "hello",
            Self::Refused(_) => "refused",
            Self::Started { .. } => "started",
            Self::Done { .. } => "done",
            Self::Ended { .. } => "ended",
        }
    }

    /// @brief Gives the fields.
    ///
    /// @return The fields. Those without a meaning are zero.
    fn fields(self) -> Fields {
        let none = Fields::default();
        match self {
            Self::Hello { guards, driver } => Fields {
                kind: REPORT_HELLO,
                value: VERSION,
                guards,
                capabilities: capabilities(driver),
                ..none
            },
            Self::Refused(refusal) => Fields {
                kind: REPORT_REFUSED,
                value: refusal.number(),
                ..none
            },
            Self::Started { generation, pid } => Fields {
                kind: REPORT_STARTED,
                generation,
                value: pid,
                ..none
            },
            Self::Done {
                generation,
                iteration,
            } => Fields {
                kind: REPORT_DONE,
                generation,
                iteration,
                ..none
            },
            Self::Ended { generation, status } => Fields {
                kind: REPORT_ENDED,
                generation,
                value: status,
                ..none
            },
        }
    }
}
