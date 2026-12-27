/*
 * @file dialogue.rs
 * @brief Which message may come after which, on the side of the fuzzer.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.4.0
 * @copyright Apache-2.0
 */

//! @brief Which message may come after which, on the side of the fuzzer.

use core::error::Error;
use core::fmt;

use super::{Command, End, MessageError, Mode, Refusal, Report};

/// @brief What the fuzzer is waiting for, or may ask for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    /// @brief The forkserver was started and has not said hello.
    Launched {
        /// @brief The guards that the program has to announce.
        guards: u32,
    },
    /// @brief The forkserver waits for the mode.
    Greeted {
        /// @brief Whether the program has the driver.
        driver: bool,
    },
    /// @brief The forkserver waits for a command, and has no child.
    Idle(Mode),
    /// @brief A child was asked for.
    Starting(Mode),
    /// @brief A child runs its only input.
    Single,
    /// @brief A persistent child waits for a command.
    Waiting,
    /// @brief A persistent child runs an input.
    Busy,
    /// @brief A persistent child was told to end.
    Retiring,
    /// @brief Nothing is said any more.
    Over,
}

impl State {
    /// @brief Describes the state.
    ///
    /// @return Words that follow "while".
    const fn words(self) -> &'static str {
        match self {
            Self::Launched { .. } => "the hello was expected",
            Self::Greeted { .. } => "no mode was chosen",
            Self::Idle(_) => "there was no child",
            Self::Starting(_) => "a child was being created",
            Self::Single => "a child ran its input",
            Self::Waiting => "the child had no input",
            Self::Busy => "the child ran an input",
            Self::Retiring => "the child had to end",
            Self::Over => "the session was over",
        }
    }
}

/// @brief What a report means, once it is the one that was due.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    /// @brief The forkserver is there.
    Greeted {
        /// @brief Whether the program has the driver.
        driver: bool,
    },
    /// @brief The child exists.
    Started {
        /// @brief The process that the target says it is. Only for the log.
        pid: u32,
    },
    /// @brief The persistent child has run the input.
    Done,
    /// @brief The child has ended.
    Ended(End),
}

/// @brief How the target broke the protocol.
///
/// None of these is a verdict about an input. The messages have only numbers
/// from the target and words of this crate, so they are safe to print.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Violation {
    /// @brief What it wrote is no report.
    Message(MessageError),
    /// @brief The hello has another number of guards than the greeting.
    OtherGuards {
        /// @brief The number in the hello.
        found: u32,
        /// @brief The number in the greeting.
        expected: u32,
    },
    /// @brief The report cannot come now.
    Unexpected {
        /// @brief Its kind.
        report: &'static str,
        /// @brief What was going on.
        during: &'static str,
    },
    /// @brief The report is about another child.
    Generation {
        /// @brief The child in the report.
        found: u64,
        /// @brief The one that is alive.
        expected: u64,
    },
    /// @brief The report is about another input.
    Iteration {
        /// @brief The input in the report.
        found: u64,
        /// @brief The one that was given.
        expected: u64,
    },
    /// @brief The status is not one of a process that has ended.
    Status {
        /// @brief The status.
        status: u32,
    },
    /// @brief The runtime says that it cannot go on. It is the only one of these
    /// that a target without bad intentions causes.
    Refused(Refusal),
}

impl fmt::Display for Violation {
    /// @brief Writes the reason.
    ///
    /// @param f Destination.
    ///
    /// @return The result of writing.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Message(error) => error.fmt(f),
            Self::OtherGuards { found, expected } => write!(
                f,
                "the program has {found} guards now, and it announced {expected}"
            ),
            Self::Unexpected { report, during } => {
                write!(f, "a message `{report}` came while {during}")
            }
            Self::Generation { found, expected } => write!(
                f,
                "a message is about the child {found}, and the current one is {expected}"
            ),
            Self::Iteration { found, expected } => write!(
                f,
                "a message is about the input {found}, and the current one is {expected}"
            ),
            Self::Status { status } => {
                write!(f, "{status:#x} is not the status of a process that ended")
            }
            Self::Refused(refusal) => write!(f, "the program cannot go on: {refusal}"),
        }
    }
}

impl Error for Violation {}

/// @brief Why the caller cannot send a command now. Nothing changes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Misuse {
    /// @brief The command cannot be sent in this state.
    OutOfTurn {
        /// @brief What is going on.
        during: &'static str,
    },
    /// @brief The program has no driver, and the persistent mode needs it.
    NoDriver,
    /// @brief The numbers for children or for inputs are used up.
    Exhausted,
}

impl fmt::Display for Misuse {
    /// @brief Writes the reason.
    ///
    /// @param f Destination.
    ///
    /// @return The result of writing.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OutOfTurn { during } => write!(f, "that cannot be asked while {during}"),
            Self::NoDriver => f.write_str(
                "the persistent mode needs a program with `LLVMFuzzerTestOneInput`, linked with \
                 the driver of `splicefuzz cc`",
            ),
            Self::Exhausted => f.write_str("there are no numbers left"),
        }
    }
}

impl Error for Misuse {}

/// @brief The conversation with one forkserver, as the fuzzer sees it.
///
/// It has no input or output and no clock. A function for each command says
/// what to send, and [`Dialogue::receive`] says what a report means or how it
/// breaks the protocol. After a violation, nothing is accepted any more.
///
/// @invariant A report about another child or another input than the current ones
/// is never an [`Event`].
///
/// @example
///
/// ```
/// use splicefuzz_proto::channel::{Dialogue, Event, Mode, Report, Violation};
///
/// let mut dialogue = Dialogue::new(29);
/// dialogue.receive(Report::Hello { guards: 29, driver: true })?;
/// dialogue.choose(Mode::Persistent)?;
/// dialogue.spawn(0)?;
/// dialogue.receive(Report::Started { generation: 1, pid: 1234 })?;
/// dialogue.run(5)?;
/// let done = Report::Done { generation: 1, iteration: 1 };
/// assert_eq!(dialogue.receive(done), Ok(Event::Done));
///
/// // The same answer again is no answer to the next input.
/// dialogue.run(5)?;
/// let expected = Violation::Iteration { found: 1, expected: 2 };
/// assert_eq!(dialogue.receive(done), Err(expected));
/// # Ok::<(), Box<dyn core::error::Error>>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dialogue {
    /// @brief What is going on.
    state: State,
    /// @brief Whether the input is in the input region.
    driver: bool,
    /// @brief Number of the last child. The first one is 1.
    generation: u64,
    /// @brief Number of the last input of that child. The first one is 1.
    iteration: u64,
}

impl Dialogue {
    /// @brief Starts a conversation with a forkserver that was just started.
    ///
    /// @param guards How many guards the program announced in the greeting.
    ///
    /// @return The conversation. The hello comes next.
    #[must_use]
    pub const fn new(guards: u32) -> Self {
        Self {
            state: State::Launched { guards },
            driver: false,
            generation: 0,
            iteration: 0,
        }
    }

    /// @brief Judges a report.
    ///
    /// @param report The report.
    ///
    /// @return What it means.
    ///
    /// @retval `Err(_)` It breaks the protocol. The conversation is over.
    pub fn receive(&mut self, report: Report) -> Result<Event, Violation> {
        let judged = self.judge(report);
        self.state = match judged {
            Ok((state, _)) => state,
            Err(_) => State::Over,
        };
        judged.map(|(_, event)| event)
    }

    /// @brief Says what a report leads to.
    ///
    /// @param report The report.
    ///
    /// @return The next state, and what the report means.
    ///
    /// @retval `Err(_)` It breaks the protocol.
    fn judge(&self, report: Report) -> Result<(State, Event), Violation> {
        match (self.state, report) {
            (State::Over, _) => Err(self.unexpected(report)),
            (_, Report::Refused(refusal)) => Err(Violation::Refused(refusal)),
            (State::Launched { guards: expected }, Report::Hello { guards, driver }) => {
                if guards == expected {
                    Ok((State::Greeted { driver }, Event::Greeted { driver }))
                } else {
                    Err(Violation::OtherGuards {
                        found: guards,
                        expected,
                    })
                }
            }
            (State::Starting(mode), Report::Started { generation, pid }) => {
                self.check_generation(generation)?;
                let next = match mode {
                    Mode::Single => State::Single,
                    Mode::Persistent => State::Waiting,
                };
                Ok((next, Event::Started { pid }))
            }
            (
                State::Busy,
                Report::Done {
                    generation,
                    iteration,
                },
            ) => {
                self.check_generation(generation)?;
                if iteration != self.iteration {
                    return Err(Violation::Iteration {
                        found: iteration,
                        expected: self.iteration,
                    });
                }
                Ok((State::Waiting, Event::Done))
            }
            (
                State::Single | State::Waiting | State::Busy | State::Retiring,
                Report::Ended { generation, status },
            ) => {
                self.check_generation(generation)?;
                let end = End::from_wait_status(status).ok_or(Violation::Status { status })?;
                let mode = match self.state {
                    State::Single => Mode::Single,
                    _ => Mode::Persistent,
                };
                Ok((State::Idle(mode), Event::Ended(end)))
            }
            _ => Err(self.unexpected(report)),
        }
    }

    /// @brief Describes a report that cannot come now.
    ///
    /// @param report The report.
    ///
    /// @return The violation.
    const fn unexpected(&self, report: Report) -> Violation {
        Violation::Unexpected {
            report: report.name(),
            during: self.state.words(),
        }
    }

    /// @brief Refuses a report about another child.
    ///
    /// @param found The child in the report.
    ///
    /// @return Nothing.
    ///
    /// @retval `Err(Violation::Generation { .. })` It is not the current one.
    fn check_generation(&self, found: u64) -> Result<(), Violation> {
        if found == self.generation {
            Ok(())
        } else {
            Err(Violation::Generation {
                found,
                expected: self.generation,
            })
        }
    }

    /// @brief Chooses how the children are going to be used.
    ///
    /// @param mode The mode.
    ///
    /// @return What to send.
    ///
    /// @retval `Err(Misuse::NoDriver)` The program cannot do it.
    ///
    /// @retval `Err(Misuse::OutOfTurn { .. })` It is not the moment.
    pub fn choose(&mut self, mode: Mode) -> Result<Command, Misuse> {
        let State::Greeted { driver } = self.state else {
            return Err(self.out_of_turn());
        };
        if mode == Mode::Persistent && !driver {
            return Err(Misuse::NoDriver);
        }
        self.driver = driver;
        self.state = State::Idle(mode);
        Ok(Command::Mode { mode, driver })
    }

    /// @brief Asks for a child.
    ///
    /// @param len Bytes of the input. They are only sent if the child finds its
    /// input in the region and runs it at once.
    ///
    /// @return What to send.
    ///
    /// @retval `Err(Misuse::OutOfTurn { .. })` No mode was chosen, or a child is
    /// alive.
    ///
    /// @retval `Err(Misuse::Exhausted)` There were 2^64 children.
    pub fn spawn(&mut self, len: u32) -> Result<Command, Misuse> {
        let State::Idle(mode) = self.state else {
            return Err(self.out_of_turn());
        };
        self.generation = self.generation.checked_add(1).ok_or(Misuse::Exhausted)?;
        self.iteration = 0;
        self.state = State::Starting(mode);
        let in_region = self.driver && mode == Mode::Single;
        Ok(Command::Spawn {
            generation: self.generation,
            len: if in_region { len } else { 0 },
        })
    }

    /// @brief Gives an input to the persistent child.
    ///
    /// @param len Bytes of the input.
    ///
    /// @return What to send.
    ///
    /// @retval `Err(Misuse::OutOfTurn { .. })` No persistent child is waiting.
    ///
    /// @retval `Err(Misuse::Exhausted)` It had 2^64 inputs.
    pub fn run(&mut self, len: u32) -> Result<Command, Misuse> {
        if self.state != State::Waiting {
            return Err(self.out_of_turn());
        }
        self.iteration = self.iteration.checked_add(1).ok_or(Misuse::Exhausted)?;
        self.state = State::Busy;
        Ok(Command::Run {
            generation: self.generation,
            iteration: self.iteration,
            len,
        })
    }

    /// @brief Tells the persistent child to end.
    ///
    /// @return What to send.
    ///
    /// @retval `Err(Misuse::OutOfTurn { .. })` No persistent child is waiting.
    pub fn retire(&mut self) -> Result<Command, Misuse> {
        if self.state != State::Waiting {
            return Err(self.out_of_turn());
        }
        self.state = State::Retiring;
        Ok(Command::Retire {
            generation: self.generation,
        })
    }

    /// @brief Tells the forkserver to end. Nothing is said after it.
    ///
    /// @return What to send.
    ///
    /// @retval `Err(Misuse::OutOfTurn { .. })` It has a child, and reads no
    /// command until that one has ended, or it waits for the mode.
    pub fn exit(&mut self) -> Result<Command, Misuse> {
        let State::Idle(_) = self.state else {
            return Err(self.out_of_turn());
        };
        self.state = State::Over;
        Ok(Command::Exit)
    }

    /// @brief Tells whether a child is alive, as far as the reports say.
    ///
    /// @return Whether one was asked for and has not ended.
    #[must_use]
    pub const fn has_child(&self) -> bool {
        matches!(
            self.state,
            State::Starting(_) | State::Single | State::Waiting | State::Busy | State::Retiring
        )
    }

    /// @brief Gives the number of the last child.
    ///
    /// @return The number. Zero if there was none.
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// @brief Gives how many inputs the last child was given one by one.
    ///
    /// @return The number of the last one. Zero if there was none.
    #[must_use]
    pub const fn iteration(&self) -> u64 {
        self.iteration
    }

    /// @brief Describes a command that cannot be sent now.
    ///
    /// @return The error.
    const fn out_of_turn(&self) -> Misuse {
        Misuse::OutOfTurn {
            during: self.state.words(),
        }
    }
}
