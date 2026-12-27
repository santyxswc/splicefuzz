/*
 * @file channel.rs
 * @brief The messages, and the order in which the fuzzer accepts them.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.4.0
 * @copyright Apache-2.0
 */

//! @brief The messages, and the order in which the fuzzer accepts them.

use splicefuzz_core::Signal;
use splicefuzz_proto::channel::*;
use splicefuzz_proto::layout::*;

/// @brief One command of each kind.
const COMMANDS: [Command; 6] = [
    Command::Mode {
        mode: Mode::Single,
        driver: false,
    },
    Command::Mode {
        mode: Mode::Persistent,
        driver: true,
    },
    Command::Spawn {
        generation: 1,
        len: 5,
    },
    Command::Run {
        generation: 1,
        iteration: u64::MAX,
        len: u32::MAX,
    },
    Command::Retire {
        generation: 1 << 40,
    },
    Command::Exit,
];

/// @brief One report of each kind.
const REPORTS: [Report; 5] = [
    Report::Hello {
        guards: 29,
        driver: true,
    },
    Report::Refused(Refusal::Memory),
    Report::Started {
        generation: 1,
        pid: 1234,
    },
    Report::Done {
        generation: 1,
        iteration: 1 << 40,
    },
    Report::Ended {
        generation: 1,
        status: 0x8b,
    },
];

/// @brief Changes a field of 4 bytes.
///
/// @param bytes The message.
///
/// @param at Position of the field.
///
/// @param value What goes there.
///
/// @return The result.
fn with(mut bytes: [u8; MESSAGE_LEN], at: usize, value: u32) -> [u8; MESSAGE_LEN] {
    bytes[at..at + 4].copy_from_slice(&value.to_ne_bytes());
    bytes
}

#[test]
fn every_message_is_read_back_and_only_in_its_direction() {
    for command in COMMANDS {
        let bytes = command.encode();
        assert_eq!(Command::decode(&bytes), Ok(command));
        // So a target that sends back what it reads says nothing.
        assert!(matches!(
            Report::decode(&bytes),
            Err(MessageError::Kind { .. })
        ));
    }
    for report in REPORTS {
        let bytes = report.encode();
        assert_eq!(Report::decode(&bytes), Ok(report));
        assert!(matches!(
            Command::decode(&bytes),
            Err(MessageError::Kind { .. })
        ));
    }
    for (number, refusal) in [
        (REFUSAL_MODE, Refusal::Mode),
        (REFUSAL_INPUT, Refusal::Input),
        (REFUSAL_LENGTH, Refusal::Length),
        (REFUSAL_COMMAND, Refusal::Command),
        (REFUSAL_FORK, Refusal::Fork),
        (REFUSAL_MEMORY, Refusal::Memory),
        (REFUSAL_WAIT, Refusal::Wait),
    ] {
        let bytes = Report::Refused(refusal).encode();
        assert_eq!(with(bytes, MESSAGE_VALUE_AT, number), bytes);
        assert_eq!(Report::decode(&bytes), Ok(Report::Refused(refusal)));
    }
}

#[test]
fn a_message_has_only_one_form() {
    // Whatever byte changes, it is refused or it says something else, and what
    // is read is written again with the same bytes.
    let messages = COMMANDS
        .map(Command::encode)
        .into_iter()
        .chain(REPORTS.map(Report::encode));
    for bytes in messages {
        for at in 0..MESSAGE_LEN {
            for value in [0, 1, 2, 0x7f, 0x80, 0xff] {
                let mut changed = bytes;
                changed[at] = value;
                if let Ok(report) = Report::decode(&changed) {
                    assert_eq!(report.encode(), changed);
                }
                if let Ok(command) = Command::decode(&changed) {
                    assert_eq!(command.encode(), changed);
                }
            }
        }
    }
}

#[test]
fn bytes_that_are_no_message_are_refused() {
    let [hello, refused, started, done, ended] = REPORTS.map(Report::encode);
    let field = |kind, at| MessageError::Field { kind, at };
    for (bytes, expected) in [
        (&[][..], MessageError::Length { len: 0 }),
        (&hello[..39], MessageError::Length { len: 39 }),
        (&[0; 41], MessageError::Length { len: 41 }),
        (&[0; 40], MessageError::NoMagic),
        (&[0xff; 40], MessageError::NoMagic),
        (
            &with(hello, MESSAGE_MAGIC_AT, MESSAGE_MAGIC + 1),
            MessageError::NoMagic,
        ),
        (
            &with(hello, MESSAGE_KIND_AT, 21),
            MessageError::Kind { kind: 21 },
        ),
        // The version counts before anything else of a hello.
        (
            &with(with(hello, MESSAGE_VALUE_AT, 9), MESSAGE_CAPABILITIES_AT, 8),
            MessageError::Version { found: 9 },
        ),
        (
            &with(hello, MESSAGE_CAPABILITIES_AT, 3),
            field(REPORT_HELLO, MESSAGE_CAPABILITIES_AT),
        ),
        (
            &with(hello, MESSAGE_GENERATION_AT, 1),
            field(REPORT_HELLO, MESSAGE_GENERATION_AT),
        ),
        (
            &with(refused, MESSAGE_VALUE_AT, 0),
            field(REPORT_REFUSED, MESSAGE_VALUE_AT),
        ),
        (
            &with(refused, MESSAGE_VALUE_AT, 8),
            field(REPORT_REFUSED, MESSAGE_VALUE_AT),
        ),
        (
            &with(started, MESSAGE_ITERATION_AT + 4, 1),
            field(REPORT_STARTED, MESSAGE_ITERATION_AT),
        ),
        (
            &with(done, MESSAGE_VALUE_AT, 1),
            field(REPORT_DONE, MESSAGE_VALUE_AT),
        ),
        (
            &with(ended, MESSAGE_GUARDS_AT, 1),
            field(REPORT_ENDED, MESSAGE_GUARDS_AT),
        ),
        (&with(ended, 36, 1), field(REPORT_ENDED, 36)),
    ] {
        assert_eq!(Report::decode(bytes), Err(expected));
    }
    let mode = COMMANDS[0].encode();
    for value in [0, 3] {
        assert_eq!(
            Command::decode(&with(mode, MESSAGE_VALUE_AT, value)),
            Err(field(COMMAND_MODE, MESSAGE_VALUE_AT))
        );
    }
}

#[test]
fn only_the_status_of_a_process_that_ended_is_an_end() {
    let signal = |number| Some(End::Signal(Signal::new(number).unwrap()));
    for (status, expected) in [
        (0, Some(End::Code(0))),
        (0xff00, Some(End::Code(255))),
        (9, signal(9)),
        (0x8b, signal(11)),
        (64, signal(64)),
        // No signal has this number, and a core dump needs one.
        (0x7f, None),
        (0x80, None),
        // Stopped, continued, and what no kernel gives.
        (0x137f, None),
        (0xffff, None),
        (0x0109, None),
        (0x1_0000, None),
        (u32::MAX, None),
    ] {
        assert_eq!(End::from_wait_status(status), expected, "{status:#x}");
    }
}

/// @brief Gives a conversation in which the target has greeted.
///
/// @param driver Whether it has the driver.
///
/// @return The conversation, without a mode.
fn greeted(driver: bool) -> Dialogue {
    let mut dialogue = Dialogue::new(29);
    let hello = Report::Hello { guards: 29, driver };
    assert_eq!(dialogue.receive(hello), Ok(Event::Greeted { driver }));
    dialogue
}

#[test]
fn a_child_for_one_input_starts_and_ends() {
    for (driver, sent) in [(true, 5), (false, 0)] {
        let mut dialogue = greeted(driver);
        let mode = Mode::Single;
        assert_eq!(dialogue.choose(mode), Ok(Command::Mode { mode, driver }));
        for generation in 1..=3 {
            // Without the driver the input is in a file, and no length is sent.
            let len = sent;
            assert_eq!(dialogue.spawn(5), Ok(Command::Spawn { generation, len }));
            assert!(dialogue.has_child());
            assert!(matches!(dialogue.spawn(5), Err(Misuse::OutOfTurn { .. })));
            assert!(matches!(dialogue.exit(), Err(Misuse::OutOfTurn { .. })));
            let started = Report::Started { generation, pid: 1 };
            assert_eq!(dialogue.receive(started), Ok(Event::Started { pid: 1 }));
            assert!(matches!(dialogue.run(5), Err(Misuse::OutOfTurn { .. })));
            let status = 0x0300;
            let ended = Report::Ended { generation, status };
            assert_eq!(dialogue.receive(ended), Ok(Event::Ended(End::Code(3))));
            assert!(!dialogue.has_child());
        }
        assert_eq!(dialogue.exit(), Ok(Command::Exit));
        assert!(dialogue.spawn(5).is_err());
    }
}

#[test]
fn a_persistent_child_runs_many_inputs_and_retires() {
    let mut dialogue = greeted(true);
    assert!(dialogue.spawn(0).is_err());
    dialogue.choose(Mode::Persistent).unwrap();
    assert!(dialogue.choose(Mode::Single).is_err());
    for generation in 1..=2 {
        let len = 0;
        assert_eq!(dialogue.spawn(5), Ok(Command::Spawn { generation, len }));
        dialogue
            .receive(Report::Started { generation, pid: 9 })
            .unwrap();
        for iteration in 1..=3 {
            assert_eq!(
                dialogue.run(7),
                Ok(Command::Run {
                    generation,
                    iteration,
                    len: 7
                })
            );
            assert!(dialogue.retire().is_err());
            let done = Report::Done {
                generation,
                iteration,
            };
            assert_eq!(dialogue.receive(done), Ok(Event::Done));
        }
        assert_eq!(
            (dialogue.generation(), dialogue.iteration()),
            (generation, 3)
        );
        assert_eq!(dialogue.retire(), Ok(Command::Retire { generation }));
        let status = 0;
        let ended = Report::Ended { generation, status };
        assert_eq!(dialogue.receive(ended), Ok(Event::Ended(End::Code(0))));
    }
}

#[test]
fn a_program_without_the_driver_is_not_persistent() {
    let mut dialogue = greeted(false);
    assert_eq!(dialogue.choose(Mode::Persistent), Err(Misuse::NoDriver));
    assert!(dialogue.choose(Mode::Single).is_ok());
}

/// @brief Everything that a target can say about three children and three inputs.
///
/// @return The reports.
fn all_reports() -> Vec<Report> {
    let mut reports = vec![Report::Refused(Refusal::Fork)];
    for guards in [28, 29] {
        reports.push(Report::Hello {
            guards,
            driver: true,
        });
    }
    for generation in 0..3 {
        reports.push(Report::Started { generation, pid: 1 });
        for status in [0, 11, 0x137f] {
            reports.push(Report::Ended { generation, status });
        }
        for iteration in 0..3 {
            reports.push(Report::Done {
                generation,
                iteration,
            });
        }
    }
    reports
}

/// @brief A command that the fuzzer can ask for.
type Ask = fn(&mut Dialogue) -> Result<Command, Misuse>;

/// @brief Tries everything after a conversation, and everything after that.
///
/// @param dialogue The conversation.
///
/// @param owed Whether an answer is due: commands that were sent and have none.
///
/// @param depth How many more steps to try.
///
/// @return How many reports were accepted.
fn explore(dialogue: &Dialogue, owed: bool, depth: usize) -> usize {
    if depth == 0 {
        return 0;
    }
    let mut accepted = 0;
    for report in all_reports() {
        let mut next = dialogue.clone();
        if let Ok(event) = next.receive(report) {
            accepted += 1;
            match (report, event) {
                (Report::Hello { guards: 29, .. }, Event::Greeted { .. }) => {}
                (Report::Started { generation, .. }, Event::Started { .. }) => {
                    assert!(owed && generation == dialogue.generation());
                }
                (
                    Report::Done {
                        generation,
                        iteration,
                    },
                    Event::Done,
                ) => {
                    assert!(owed);
                    assert_eq!(generation, dialogue.generation());
                    assert_eq!(iteration, dialogue.iteration());
                }
                (Report::Ended { generation, status }, Event::Ended(_)) => {
                    assert!(dialogue.has_child() && !next.has_child());
                    assert_eq!(generation, dialogue.generation());
                    assert_ne!(status, 0x137f);
                }
                _ => panic!("{report:?} was taken for {event:?}"),
            }
            // A child for one input owes its end from its start on, and
            // that end is checked by `has_child` above.
            accepted += explore(&next, false, depth - 1);
        } else {
            // It is over, whatever comes.
            for report in all_reports() {
                let after = next.receive(report);
                assert!(matches!(after, Err(Violation::Unexpected { .. })));
            }
            assert!(next.spawn(1).is_err() && next.run(1).is_err());
            assert!(next.retire().is_err() && next.exit().is_err());
        }
    }
    let commands: [Ask; 6] = [
        |dialogue| dialogue.choose(Mode::Single),
        |dialogue| dialogue.choose(Mode::Persistent),
        |dialogue| dialogue.spawn(1),
        |dialogue| dialogue.run(1),
        Dialogue::retire,
        Dialogue::exit,
    ];
    for ask in commands {
        let mut next = dialogue.clone();
        if ask(&mut next).is_ok() {
            assert!(!owed, "two commands without an answer: {dialogue:?}");
            let owed = next.has_child();
            accepted += explore(&next, owed, depth - 1);
        } else {
            assert_eq!(next, *dialogue, "a refused command changed something");
        }
    }
    accepted
}

#[test]
fn no_order_of_messages_gets_an_old_answer_accepted() {
    // Twelve steps are enough for a second child with a second input.
    let accepted = explore(&Dialogue::new(29), false, 12);
    assert!(accepted > 100, "{accepted}");
}

#[test]
fn every_violation_says_what_was_wrong() {
    let [hello, refused, started, done, ended] = REPORTS;
    let after = |steps: &[Report], last: Report| {
        let mut dialogue = greeted(true);
        dialogue.choose(Mode::Persistent).unwrap();
        dialogue.spawn(0).unwrap();
        for step in steps {
            dialogue.receive(*step).unwrap();
        }
        if !steps.is_empty() {
            dialogue.run(1).unwrap();
        }
        dialogue.receive(last).unwrap_err().to_string()
    };
    let mut fresh = Dialogue::new(30);
    assert_eq!(
        fresh.receive(hello).unwrap_err().to_string(),
        "the program has 29 guards now, and it announced 30"
    );
    for (found, expected) in [
        (
            after(&[], done),
            "a message `done` came while a child was being created",
        ),
        (
            after(&[], refused),
            "the program cannot go on: it could not get memory",
        ),
        (
            after(&[started], done),
            "a message is about the input 1099511627776, and the current one is 1",
        ),
        (
            after(
                &[started],
                Report::Ended {
                    generation: 2,
                    status: 0,
                },
            ),
            "a message is about the child 2, and the current one is 1",
        ),
        (
            after(
                &[started],
                Report::Ended {
                    generation: 1,
                    status: 0x137f,
                },
            ),
            "0x137f is not the status of a process that ended",
        ),
    ] {
        assert_eq!(found, expected);
    }
    let mut ended_twice = greeted(true);
    ended_twice.choose(Mode::Single).unwrap();
    assert_eq!(
        ended_twice.receive(ended).unwrap_err().to_string(),
        "a message `ended` came while there was no child"
    );
}

#[test]
fn every_error_can_be_read_by_a_person() {
    let kind = REPORT_DONE;
    for (error, words) in [
        (MessageError::Length { len: 3 }, "40 bytes, and there are 3"),
        (MessageError::NoMagic, "the bytes are not a message"),
        (MessageError::Kind { kind: 99 }, "the kind 99"),
        (
            MessageError::Version { found: 7 },
            "speaks version 7 of the protocol, and this is version 2",
        ),
        (
            MessageError::Field { kind, at: 24 },
            "of the kind 19 has an impossible value at its byte 24",
        ),
    ] {
        assert!(error.to_string().contains(words), "{error}");
        assert_eq!(Violation::Message(error).to_string(), error.to_string());
    }
    assert!(Misuse::NoDriver.to_string().contains("splicefuzz cc"));
    assert!(Misuse::Exhausted.to_string().contains("no numbers left"));
    let early = Dialogue::new(1).spawn(1).unwrap_err();
    assert_eq!(
        early.to_string(),
        "that cannot be asked while the hello was expected"
    );
    let reasons = [
        Refusal::Mode,
        Refusal::Input,
        Refusal::Length,
        Refusal::Command,
        Refusal::Fork,
        Refusal::Memory,
        Refusal::Wait,
    ]
    .map(|refusal| refusal.to_string());
    for (index, reason) in reasons.iter().enumerate() {
        assert!(!reason.is_empty() && !reasons[..index].contains(reason));
    }
}
