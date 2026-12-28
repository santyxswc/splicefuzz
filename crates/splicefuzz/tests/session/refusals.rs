/*
 * @file refusals.rs
 * @brief What the runtime does with commands that no session sends.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.4.0
 * @copyright Apache-2.0
 */

//! @brief What the runtime does with commands that no session sends.
//!
//! The tests write the commands by hand, over the pipes of a real runtime.

use std::os::fd::{AsRawFd as _, OwnedFd};

use splicefuzz_e2e::program;
use splicefuzz_os::channel::{Channel, Received};
use splicefuzz_os::memfd::CappedCapture;
use splicefuzz_os::shared::InputRegion;
use splicefuzz_os::spawn::{CoreDumps, Exit, Launch, Limits, Running, Supervisor};
use splicefuzz_proto::channel::{Command, Mode, Refusal, Report};
use splicefuzz_proto::layout::{
    CONTROL_VARIABLE, INPUT_VARIABLE, MESSAGE_KIND_AT, MESSAGE_LEN, STATUS_VARIABLE,
};

use crate::support::LONG;

/// @brief A runtime with nobody between it and the test.
struct Bare {
    /// @brief The forkserver.
    running: Running,
    /// @brief Its pipes.
    channel: Channel<MESSAGE_LEN>,
    /// @brief Its standard error.
    capture: CappedCapture,
}

impl Bare {
    /// @brief Starts a program without a coverage region, and reads the hello.
    ///
    /// @param name The program.
    ///
    /// @param region Size of the input region, if it gets one.
    ///
    /// @return The program, which waits for its mode.
    fn start(name: &str, region: Option<usize>) -> Self {
        let channel = Channel::new().unwrap();
        let [control, status] = channel.for_target().unwrap();
        let mut shared = vec![(CONTROL_VARIABLE, control), (STATUS_VARIABLE, status)];
        if let Some(len) = region {
            let region = InputRegion::new(len).unwrap();
            shared.push((INPUT_VARIABLE, region.descriptor().unwrap()));
        }
        let env = shared.iter().map(|(name, descriptor)| {
            let number = descriptor.as_raw_fd().to_string();
            ((*name).into(), number.into())
        });
        let env = env.collect();
        let capture = CappedCapture::new(4096).unwrap();
        let launch = Launch {
            program: program(name),
            args: Vec::new(),
            env,
            stdin: None,
            stdout: None,
            stderr: capture.writer().unwrap(),
            inherit: shared
                .into_iter()
                .map(|(_, end)| end)
                .collect::<Vec<OwnedFd>>(),
            core_dumps: CoreDumps::Suppress,
            limits: Limits::default(),
        };
        let running = Supervisor::install().unwrap().spawn(launch).unwrap();
        let mut bare = Self {
            running,
            channel,
            capture,
        };
        assert!(matches!(bare.hear(), Report::Hello { .. }));
        bare
    }

    /// @brief Sends a command.
    ///
    /// @param command The command.
    fn say(&self, command: Command) {
        assert!(self.channel.send(&command.encode()).unwrap());
    }

    /// @brief Waits for a report.
    ///
    /// @return The report.
    fn hear(&mut self) -> Report {
        match self.channel.receive(&self.running, LONG).unwrap() {
            Received::Message(bytes) => Report::decode(&bytes).unwrap(),
            other => panic!("{other:?}"),
        }
    }

    /// @brief Asserts that the runtime refuses to go on, and ends.
    ///
    /// @param refusal The reason that it has to give.
    fn expect_refusal(mut self, refusal: Refusal) {
        assert_eq!(self.hear(), Report::Refused(refusal));
        assert_eq!(self.running.wait(LONG).unwrap(), Exit::Code(1));
        assert_eq!(self.capture.contents().unwrap(), b"");
    }
}

/// @brief The mode of a session with a harness.
///
/// @param mode How its children are used.
///
/// @return The command.
fn harness(mode: Mode) -> Command {
    Command::Mode { mode, driver: true }
}

#[test]
fn a_mode_that_the_program_cannot_do_is_refused() {
    for (name, mode, driver) in [
        ("session-main", Mode::Persistent, false),
        ("session-main", Mode::Persistent, true),
        // It would wait for an input that comes from somewhere else.
        ("session-main", Mode::Single, true),
        ("harness", Mode::Single, false),
    ] {
        let bare = Bare::start(name, Some(4096));
        bare.say(Command::Mode { mode, driver });
        bare.expect_refusal(Refusal::Mode);
    }
}

#[test]
fn a_harness_needs_the_input_region() {
    let bare = Bare::start("harness", None);
    bare.say(harness(Mode::Persistent));
    bare.expect_refusal(Refusal::Input);
}

#[test]
fn an_input_that_is_longer_than_its_region_is_refused() {
    let bare = Bare::start("harness", Some(100));
    bare.say(harness(Mode::Single));
    bare.say(Command::Spawn {
        generation: 1,
        len: 101,
    });
    bare.expect_refusal(Refusal::Length);

    let mut bare = Bare::start("harness", Some(100));
    bare.say(harness(Mode::Persistent));
    let generation = 1;
    bare.say(Command::Spawn { generation, len: 0 });
    assert!(matches!(bare.hear(), Report::Started { generation: 1, .. }));
    let iteration = 1;
    let len = 101;
    bare.say(Command::Run {
        generation,
        iteration,
        len,
    });
    // The child refuses, and the forkserver only sees how it ended.
    assert_eq!(bare.hear(), Report::Refused(Refusal::Length));
    let status = 0x100;
    assert_eq!(bare.hear(), Report::Ended { generation, status });
    bare.say(Command::Exit);
    assert_eq!(bare.running.wait(LONG).unwrap(), Exit::Code(0));
}

#[test]
fn a_command_that_cannot_come_now_is_refused() {
    let first = Bare::start("harness", Some(100));
    first.say(Command::Spawn {
        generation: 1,
        len: 0,
    });
    first.expect_refusal(Refusal::Command);

    let twice = Bare::start("harness", Some(100));
    twice.say(harness(Mode::Single));
    twice.say(harness(Mode::Single));
    twice.expect_refusal(Refusal::Command);

    for (at, value) in [(0, 0), (MESSAGE_KIND_AT, 99)] {
        let garbage = Bare::start("harness", Some(100));
        garbage.say(harness(Mode::Single));
        let mut bytes = Command::Exit.encode();
        bytes[at..at + 4].copy_from_slice(&u32::to_ne_bytes(value));
        assert!(garbage.channel.send(&bytes).unwrap());
        garbage.expect_refusal(Refusal::Command);
    }

    // A persistent child gets a command for another one.
    let mut other = Bare::start("harness", Some(100));
    other.say(harness(Mode::Persistent));
    let generation = 7;
    other.say(Command::Spawn { generation, len: 0 });
    assert!(matches!(
        other.hear(),
        Report::Started { generation: 7, .. }
    ));
    other.say(Command::Retire { generation: 6 });
    assert_eq!(other.hear(), Report::Refused(Refusal::Command));
}

#[test]
fn a_command_for_a_child_that_has_ended_is_dropped() {
    let mut bare = Bare::start("harness", Some(100));
    bare.say(harness(Mode::Persistent));
    for generation in 1..=3 {
        bare.say(Command::Spawn { generation, len: 0 });
        assert!(matches!(bare.hear(), Report::Started { .. }));
        bare.say(Command::Retire { generation });
        let status = 0;
        assert_eq!(bare.hear(), Report::Ended { generation, status });
        // Both are late.
        bare.say(Command::Retire { generation });
        bare.say(Command::Run {
            generation,
            iteration: 1,
            len: 0,
        });
    }
    bare.say(Command::Exit);
    assert_eq!(bare.running.wait(LONG).unwrap(), Exit::Code(0));
}

#[test]
fn the_end_of_the_control_pipe_ends_everything() {
    let mut bare = Bare::start("harness", Some(100));
    bare.say(harness(Mode::Persistent));
    let generation = 1;
    bare.say(Command::Spawn { generation, len: 0 });
    assert!(matches!(bare.hear(), Report::Started { .. }));
    // As when the fuzzer is gone. The child reads the end of the pipe, and then
    // the forkserver does. Either can also find that nobody reads its report.
    drop(bare.channel);
    let exit = bare.running.wait(LONG).unwrap();
    assert_ne!(exit, Exit::TimedOut);
}
