/*
 * @file channel.rs
 * @brief Fuzzes the messages of a target and the order in which they are accepted.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.4.0
 * @copyright Apache-2.0
 */

//! @brief Fuzzes the messages of a target and the order in which they are
//! accepted.
//!
//! The bytes are a list of steps. A step is a command of the fuzzer, a message of
//! 40 bytes that is taken as it is, or a message that is nearly right: a field of
//! the expected answer is changed. Besides the absence of panics, it asserts that
//! a message has one form, that only an answer to the last command about the
//! current child and the current input is accepted, that nothing is accepted
//! after a violation, and that every reason is printable ASCII.

#![no_main]

use std::fmt::Display;

use libfuzzer_sys::fuzz_target;
use splicefuzz_proto::channel::{Command, Dialogue, Event, Misuse, Mode, Report};
use splicefuzz_proto::layout::MESSAGE_LEN;

/// @brief The guards that the target announced.
const GUARDS: u32 = 5;

/// @brief What the fuzzer knows without the help of the dialogue.
#[derive(Debug, Default)]
struct Model {
    /// @brief The last child that was asked for.
    generation: u64,
    /// @brief The last input that it was given.
    iteration: u64,
    /// @brief The command that has no answer.
    owed: Option<Command>,
    /// @brief Whether a child was announced and has not ended.
    child: bool,
    /// @brief Whether there was a violation.
    over: bool,
}

/// @brief Asserts that a value is displayed as printable ASCII.
///
/// @param value Anything that is printed.
fn check_shown(value: &impl Display) {
    let shown = value.to_string();
    assert!(
        shown.bytes().all(|byte| (0x20..=0x7e).contains(&byte)),
        "{shown:?}"
    );
}

impl Model {
    /// @brief Asserts that a command could be given, and remembers it.
    ///
    /// @param asked What the dialogue said.
    fn ask(&mut self, asked: Result<Command, Misuse>) {
        let command = match asked {
            Ok(command) => command,
            Err(misuse) => return check_shown(&misuse),
        };
        assert!(!self.over && self.owed.is_none());
        assert_eq!(Command::decode(&command.encode()), Ok(command));
        assert!(Report::decode(&command.encode()).is_err());
        match command {
            Command::Mode { .. } => return,
            Command::Spawn { generation, .. } => {
                assert!(!self.child && generation == self.generation + 1);
                self.generation = generation;
                self.iteration = 0;
            }
            Command::Run {
                generation,
                iteration,
                ..
            } => {
                assert!(self.child && generation == self.generation);
                assert_eq!(iteration, self.iteration + 1);
                self.iteration = iteration;
            }
            Command::Retire { generation } => {
                assert!(self.child && generation == self.generation);
            }
            Command::Exit => {
                assert!(!self.child);
                self.over = true;
            }
        }
        self.owed = Some(command);
    }

    /// @brief Gives a message to the dialogue, and asserts that it is only
    /// accepted if it is due.
    ///
    /// @param dialogue The dialogue.
    ///
    /// @param bytes The message.
    fn hear(&mut self, dialogue: &mut Dialogue, bytes: &[u8]) {
        let report = match Report::decode(bytes) {
            Ok(report) => report,
            Err(error) => return check_shown(&error),
        };
        assert_eq!(report.encode(), bytes);
        let event = match dialogue.receive(report) {
            Ok(event) => event,
            Err(violation) => {
                self.over = true;
                return check_shown(&violation);
            }
        };
        assert!(!self.over);
        match (report, event) {
            (Report::Hello { guards, .. }, Event::Greeted { .. }) => assert_eq!(guards, GUARDS),
            (Report::Started { generation, .. }, Event::Started { .. }) => {
                assert!(matches!(self.owed, Some(Command::Spawn { .. })));
                assert_eq!(generation, self.generation);
                self.child = true;
            }
            (
                Report::Done {
                    generation,
                    iteration,
                },
                Event::Done,
            ) => {
                assert!(matches!(self.owed, Some(Command::Run { .. })));
                assert_eq!((generation, iteration), (self.generation, self.iteration));
            }
            (Report::Ended { generation, .. }, Event::Ended(_)) => {
                assert!(self.child);
                assert_eq!(generation, self.generation);
                self.child = false;
            }
            _ => panic!("{report:?} was taken for {event:?}"),
        }
        self.owed = None;
    }
}

fuzz_target!(|bytes: &[u8]| {
    let mut dialogue = Dialogue::new(GUARDS);
    let mut model = Model::default();
    let mut rest = bytes;
    while let Some((step, after)) = rest.split_first() {
        rest = after;
        let (generation, iteration) = (model.generation, model.iteration);
        let near = match step % 12 {
            0 => {
                model.ask(dialogue.choose(Mode::Single));
                continue;
            }
            1 => {
                model.ask(dialogue.choose(Mode::Persistent));
                continue;
            }
            2 => {
                model.ask(dialogue.spawn(7));
                continue;
            }
            3 => {
                model.ask(dialogue.run(7));
                continue;
            }
            4 => {
                model.ask(dialogue.retire());
                continue;
            }
            5 => {
                model.ask(dialogue.exit());
                continue;
            }
            6 => {
                let Some((message, after)) = rest.split_at_checked(MESSAGE_LEN) else {
                    model.hear(&mut dialogue, rest);
                    break;
                };
                rest = after;
                model.hear(&mut dialogue, message);
                continue;
            }
            7 => Report::Hello {
                guards: GUARDS,
                driver: step & 0x80 != 0,
            },
            8 => Report::Started { generation, pid: 1 },
            9 => Report::Done {
                generation,
                iteration,
            },
            10 => Report::Ended {
                generation,
                status: 0,
            },
            _ => Report::Ended {
                generation,
                status: 11,
            },
        };
        // The next two bytes say what is wrong with it. Zero is nothing.
        let mut message = near.encode();
        if let Some(([at, value], after)) = rest.split_first_chunk() {
            rest = after;
            if let Some(byte) = message.get_mut(usize::from(*at)) {
                *byte ^= *value;
            }
        }
        model.hear(&mut dialogue, &message);
    }
});
