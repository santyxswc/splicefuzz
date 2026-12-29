/*
 * @file session.rs
 * @brief A target that stays alive between two inputs.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.4.0
 * @copyright Apache-2.0
 */

//! @brief A target that stays alive between two inputs.
//!
//! The runtime in the target is its forkserver: it creates a child when it is
//! told to. `docs/protocol.md` has the messages. What is here adds the deadlines,
//! the processes and the memory to the rules of
//! [`Dialogue`], and has three states with a type each:
//! [`Launched`], [`Greeted`] and [`Session`]. A session has a mode, which is a
//! type too, so a child for many inputs cannot be asked of one that has a child
//! for each.
//!
//! The target is hostile (ADR 0009). Its messages are not evidence: they say
//! what to do next, and which outcome the target claims. The number that it gives
//! for a child is never used to send a signal. To end one, all of the target is
//! killed, through the one process that this process started.

use std::ffi::OsString;
use std::fmt;
use std::io;
use std::marker::PhantomData;
use std::num::NonZeroU32;
use std::os::fd::OwnedFd;
use std::time::{Duration, Instant};

use splicefuzz_core::coverage::{Raw, Trace};
use splicefuzz_engine::ComparisonLog;
use splicefuzz_os::channel::{Channel, Received};
use splicefuzz_os::memfd::{CappedCapture, InputFile};
use splicefuzz_os::sandbox::Sandbox;
use splicefuzz_os::shared::InputRegion;
use splicefuzz_os::spawn::{CoreDumps, Exit, Plan, Running, Supervisor, Sweep};
use splicefuzz_proto::channel::{Command, Dialogue, End, Event, Misuse, Mode, Report, Violation};
use splicefuzz_proto::layout::{
    CONTROL_VARIABLE, INPUT_VARIABLE, LOG_VARIABLE, MAP_VARIABLE, MESSAGE_LEN, STATUS_VARIABLE,
};
use thiserror::Error;

use crate::comparison_log::LogRegion;
use crate::coverage::{CoverageMap, TargetGuards};
use crate::fork_exec::{
    ExecError, SanitizerPolicy, Step, TargetCommand, check_capture, descriptor, during, environment,
};
use crate::limits::ResourceLimits;

/// @brief Inputs of one persistent child between two searches for processes that
/// it left. There is another search whenever a child ends.
pub const SWEEP_INTERVAL: u32 = 100;

/// @brief Longest wait for the status of a process that has already ended.
const REAPING: Duration = Duration::from_secs(10);

/// @brief How to start a target that stays alive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionSettings {
    /// @brief How long the target may take for anything that is not an input: to
    /// start, to create a child, and to end one that was told to.
    pub startup: Duration,
    /// @brief Most bytes of an input for a target with the driver. The memory is
    /// reserved, and only used for what is written.
    pub input_capacity: u32,
    /// @brief Most bytes that are kept of the standard error of one input.
    pub capture_capacity: u64,
    /// @brief Its environment, as in [`Settings::env`](crate::Settings::env).
    pub env: Vec<(OsString, OsString)>,
    /// @brief Whether it may leave a core dump.
    pub core_dumps: CoreDumps,
    /// @brief What to do about the options of the sanitizers.
    pub sanitizers: SanitizerPolicy,
    /// @brief Whether the target gets the memory for the comparison log. It has to be
    /// built with it, as [`TargetGuards::has_log`] says. It records nothing before
    /// it is asked to.
    pub has_log: bool,
    /// @brief How much it may use. Each child inherits it, and has it for itself.
    pub limits: ResourceLimits,
    /// @brief Where it runs. `None` is where this process runs.
    pub sandbox: Option<Sandbox>,
    /// @brief After how many inputs [`Forkserver`](crate::Forkserver) and
    /// [`Persistent`](crate::Persistent) start the target again in a new sandbox, with
    /// new temporary files. `None` is never. It changes nothing without a PID
    /// namespace of its own if nothing is hidden either.
    pub restart: Option<NonZeroU32>,
}

/// @brief The variables of the memory and the pipes that every session shares with its
/// target.
const SHARED: [&str; 4] = [
    MAP_VARIABLE,
    CONTROL_VARIABLE,
    STATUS_VARIABLE,
    INPUT_VARIABLE,
];

/// @brief Lists the variables of the protocol for a start.
///
/// @param has_log Whether the target gets the comparison log.
///
/// @return Their names, in the order of the descriptors.
fn variables(has_log: bool) -> Vec<&'static str> {
    let log = has_log.then_some(LOG_VARIABLE);
    SHARED.into_iter().chain(log).collect()
}

impl Default for SessionSettings {
    /// @brief Gives ten seconds to start, 1 MiB for an input and for the standard
    /// error, an empty environment, no core dumps, the options of the sanitizers,
    /// no comparison log, no limits, and no sandbox.
    ///
    /// @return The settings.
    fn default() -> Self {
        Self {
            startup: Duration::from_secs(10),
            input_capacity: 1 << 20,
            capture_capacity: 1 << 20,
            env: Vec::new(),
            core_dumps: CoreDumps::default(),
            sanitizers: SanitizerPolicy::default(),
            has_log: false,
            limits: ResourceLimits::default(),
            sandbox: None,
            restart: None,
        }
    }
}

/// @brief What happened to an input, as far as the target says.
///
/// A timeout is the only one of these that the fuzzer sees by itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// @brief The persistent child ran it and can take another one.
    Done,
    /// @brief The child ended while it had the input.
    Ended(End),
    /// @brief It was running at the deadline. The target was killed, and the
    /// session is over.
    TimedOut,
    /// @brief The persistent child had ended before, after its last answer. The
    /// input was not run, and this is no verdict about it.
    EndedBefore(End),
}

/// @brief What happened, and how long it took.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Run {
    /// @brief What happened.
    pub outcome: Outcome,
    /// @brief The time from before the first message until the last one. For a
    /// child of its own, it has the creation of the child.
    pub elapsed: Duration,
}

/// @brief What the fuzzer was waiting for, apart from the end of an input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Wait {
    /// @brief The first message.
    Hello,
    /// @brief The creation of a child.
    Child,
    /// @brief The end of a child that was told to end.
    Retirement,
    /// @brief The end of the target, which was told to end.
    Exit,
}

impl fmt::Display for Wait {
    /// @brief Writes what did not come.
    ///
    /// @param f Destination.
    ///
    /// @return The result of writing.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Hello => "say hello",
            Self::Child => "create a process",
            Self::Retirement => "end its process",
            Self::Exit => "end",
        })
    }
}

/// @brief Why a session cannot go on, or did not do what it was asked.
///
/// None of these is a verdict about an input. After every one of them the target
/// is dead, except after [`SessionError::Misuse`] and
/// [`SessionError::InputTooLong`], which change nothing.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum SessionError {
    /// @brief The target could not be started.
    #[error(transparent)]
    Start(#[from] ExecError),
    /// @brief The target broke the protocol.
    #[error("the target broke the protocol: {0}")]
    Violation(Violation),
    /// @brief The target wrote a part of a message and nothing more.
    #[error("the target broke the protocol: it wrote {len} bytes of a message and no more")]
    Truncated {
        /// @brief How many bytes came.
        len: usize,
    },
    /// @brief The target reads nothing, and there is no room for a command.
    #[error("the target broke the protocol: it does not read its commands")]
    ControlFull,
    /// @brief The deadline passed for something that is not an input.
    #[error("the target did not {0} in time")]
    NoAnswer(Wait),
    /// @brief The forkserver ended, and it was not told to.
    #[error("the main process of the target ended by itself ({})", describe(*.0))]
    ServerEnded(End),
    /// @brief The input does not fit in the memory for it.
    #[error("the input has {len} bytes, and there is room for {capacity}")]
    InputTooLong {
        /// @brief Its length.
        len: usize,
        /// @brief The room.
        capacity: u32,
    },
    /// @brief The caller asked for something that cannot be done now.
    #[error(transparent)]
    Misuse(#[from] Misuse),
    /// @brief A child ended before it took its first input.
    #[error("a process of the target ended before it took an input ({})", describe(*.0))]
    ChildEnded(End),
    /// @brief The target was started several times in a row, and it did not work.
    #[error("the target cannot be started again, after {attempts} attempts in a row")]
    Restarts {
        /// @brief How often it was tried.
        attempts: u32,
        /// @brief Why the last attempt failed.
        source: Box<SessionError>,
    },
    /// @brief The target was killed by an earlier timeout or error.
    #[error("the session is over")]
    Over,
    /// @brief The system failed.
    #[error("cannot {step}")]
    System {
        /// @brief What was being done.
        step: Step,
        /// @brief The reason.
        source: io::Error,
    },
}

/// @brief Describes an end.
///
/// @param end The end.
///
/// @return A few words.
fn describe(end: End) -> String {
    match end {
        End::Code(code) => format!("exit code {code}"),
        End::Signal(signal) => format!("signal {}", signal.number()),
    }
}

/// @brief Names the step in which the system failed.
///
/// @param step The step.
///
/// @return A function that wraps the error.
fn failed(step: Step) -> impl FnOnce(io::Error) -> SessionError {
    move |source| SessionError::System { step, source }
}

/// @brief The target and all that it shares with the fuzzer.
#[derive(Debug)]
struct Live {
    /// @brief The forkserver. `None` once it was killed.
    running: Option<Running>,
    /// @brief The pipes.
    channel: Channel<MESSAGE_LEN>,
    /// @brief What was said.
    dialogue: Dialogue,
    /// @brief Where the target counts.
    map: CoverageMap,
    /// @brief Whether there may be counts that nobody took.
    counted: bool,
    /// @brief Where the target records what it compares, if it has the log.
    log: Option<LogRegion>,
    /// @brief Whether it has to.
    wanted: bool,
    /// @brief The input of a target with the driver.
    region: InputRegion,
    /// @brief The input of any other.
    file: InputFile,
    /// @brief Whether the target has the driver.
    driver: bool,
    /// @brief The standard error.
    capture: CappedCapture,
    /// @brief The end of the target of the standard error.
    writer: OwnedFd,
    /// @brief Kills what the target leaves.
    supervisor: Supervisor,
    /// @brief What the last search found.
    sweep: Option<Sweep>,
    /// @brief Inputs since the last search.
    unswept: u32,
    /// @brief The process that the target says its child is.
    claimed: Option<u32>,
    /// @brief Deadline of what is not an input.
    startup: Duration,
    /// @brief Most bytes of an input in the region.
    capacity: u32,
}

impl Live {
    /// @brief Gives an error if the target is dead.
    ///
    /// @return Nothing.
    ///
    /// @retval `Err(SessionError::Over)` It is.
    fn alive(&self) -> Result<(), SessionError> {
        self.running.as_ref().map(|_| ()).ok_or(SessionError::Over)
    }

    /// @brief Kills the target with everything that it left.
    ///
    /// @return Nothing.
    ///
    /// @retval `Err(_)` Something could not be ended or searched for.
    fn kill(&mut self) -> Result<(), SessionError> {
        let ended = match self.running.take() {
            Some(running) => running.wait(Duration::ZERO).map(|_| ()),
            None => return Ok(()),
        };
        // Its children are children of this process now.
        let swept = self.sweep();
        ended.map_err(failed(Step::Wait))?;
        swept.map(|_| ())
    }

    /// @brief Kills the target after an error that does not let it go on.
    ///
    /// @tparam T What the operation gives.
    ///
    /// @param result How the operation ended.
    ///
    /// @return The same. An error while killing does not hide the first one.
    ///
    /// @retval `Err(_)` The operation failed.
    fn settle<T>(&mut self, result: Result<T, SessionError>) -> Result<T, SessionError> {
        let harmless = matches!(
            result,
            Ok(_) | Err(SessionError::Misuse(_) | SessionError::InputTooLong { .. })
        );
        if !harmless {
            let _ = self.kill();
        }
        result
    }

    /// @brief Ends the processes that left the target.
    ///
    /// @return Whether none is left.
    ///
    /// @retval `Err(_)` They cannot be searched for.
    fn sweep(&mut self) -> Result<bool, SessionError> {
        self.unswept = 0;
        self.sweep = None;
        // A target in a namespace of its own leaves nothing to this process while it
        // is alive, and everything is dead when it is.
        let sweep = match &self.running {
            Some(running) => self.supervisor.reap_orphans_of(running),
            None => self.supervisor.reap_orphans(),
        };
        let sweep = sweep.map_err(failed(Step::Sweep))?;
        self.sweep = Some(sweep);
        Ok(sweep.complete)
    }

    /// @brief Sweeps, and kills the target if something is left that could
    /// disturb the next input.
    ///
    /// @return Nothing.
    ///
    /// @retval `Err(_)` The system failed.
    fn sweep_or_end(&mut self) -> Result<(), SessionError> {
        if self.sweep()? { Ok(()) } else { self.kill() }
    }

    /// @brief Judges a message.
    ///
    /// @param bytes The message.
    ///
    /// @return What it means.
    ///
    /// @retval `Err(SessionError::Violation(_))` It breaks the protocol.
    fn judge(&mut self, bytes: &[u8; MESSAGE_LEN]) -> Result<Event, SessionError> {
        Report::decode(bytes)
            .map_err(Violation::Message)
            .and_then(|report| self.dialogue.receive(report))
            .map_err(SessionError::Violation)
    }

    /// @brief Waits for what the target has to say next.
    ///
    /// @param timeout How long.
    ///
    /// @return What it says. `None` if it said nothing in time.
    ///
    /// @retval `Err(_)` It broke the protocol, or its forkserver ended.
    fn next(&mut self, timeout: Duration) -> Result<Option<Event>, SessionError> {
        let running = self.running.as_ref().ok_or(SessionError::Over)?;
        let received = self
            .channel
            .receive(running, timeout)
            .map_err(failed(Step::Talk))?;
        match received {
            Received::Message(bytes) => self.judge(&bytes).map(Some),
            Received::Ended => Err(self.server_ended()),
            Received::TimedOut => match self.channel.partial() {
                0 => Ok(None),
                len => Err(SessionError::Truncated { len }),
            },
        }
    }

    /// @brief Reaps a forkserver that has ended.
    ///
    /// @return The error that says how.
    fn server_ended(&mut self) -> SessionError {
        let Some(running) = self.running.take() else {
            return SessionError::Over;
        };
        let exit = running.wait(REAPING);
        // How the forkserver ended says more than a search that failed.
        let _ = self.sweep();
        match exit {
            Ok(Exit::Code(code)) => SessionError::ServerEnded(End::Code(code)),
            Ok(Exit::Signal(signal)) => SessionError::ServerEnded(End::Signal(signal)),
            // Its descriptor said that it had ended, so this does not happen.
            Ok(Exit::TimedOut) => SessionError::NoAnswer(Wait::Exit),
            Err(source) => SessionError::System {
                step: Step::Wait,
                source,
            },
        }
    }

    /// @brief Sends a command.
    ///
    /// @param command The command.
    ///
    /// @return Nothing.
    ///
    /// @retval `Err(SessionError::ControlFull)` There is no room.
    fn send(&self, command: Command) -> Result<(), SessionError> {
        match self.channel.send(&command.encode()) {
            Ok(true) => Ok(()),
            Ok(false) => Err(SessionError::ControlFull),
            Err(source) => Err(failed(Step::Talk)(source)),
        }
    }

    /// @brief Looks at what the target said since the last answer. It should be
    /// nothing, or that its child has ended.
    ///
    /// Without this, a report that was written too early could pass for the
    /// answer to a command that comes after it.
    ///
    /// @return How the child ended, if it did.
    ///
    /// @retval `Err(_)` There is something else.
    fn pending(&mut self) -> Result<Option<End>, SessionError> {
        let mut end = None;
        while let Some(bytes) = self.channel.try_receive().map_err(failed(Step::Talk))? {
            if let Event::Ended(found) = self.judge(&bytes)? {
                end = Some(found);
            }
        }
        match self.channel.partial() {
            0 => Ok(end),
            len => Err(SessionError::Truncated { len }),
        }
    }

    /// @brief Puts an input where the target reads it, and leaves nothing of the
    /// last one in the counts and in the standard error.
    ///
    /// @param input The input.
    ///
    /// @return Its length in the region, or zero if it is in the file.
    ///
    /// @retval `Err(SessionError::InputTooLong { .. })` It does not fit. Nothing
    /// was changed.
    fn prepare(&mut self, input: &[u8]) -> Result<u32, SessionError> {
        let len = if self.driver {
            let too_long = || SessionError::InputTooLong {
                len: input.len(),
                capacity: self.capacity,
            };
            let len = u32::try_from(input.len()).map_err(|_| too_long())?;
            self.region.fill(input).map_err(|_| too_long())?;
            len
        } else {
            self.file.replace(input).map_err(failed(Step::Input))?;
            0
        };
        self.capture
            .restart(&self.writer)
            .map_err(failed(Step::Capture))?;
        if self.counted {
            self.map.discard().map_err(failed(Step::Share))?;
        }
        self.counted = true;
        // Nobody runs an input now, and the message that starts this one has not
        // been sent.
        if let Some(log) = &mut self.log {
            log.prepare(self.wanted).map_err(failed(Step::Share))?;
        }
        Ok(len)
    }

    /// @brief Asks for a child and waits until it exists.
    ///
    /// @param len Length of the input in the region.
    ///
    /// @return Nothing.
    ///
    /// @retval `Err(_)` It cannot be asked for now, or it did not come.
    fn create(&mut self, len: u32) -> Result<(), SessionError> {
        let command = self.dialogue.spawn(len)?;
        self.claimed = None;
        self.send(command)?;
        match self.next(self.startup)? {
            Some(Event::Started { pid }) => {
                self.claimed = Some(pid);
                Ok(())
            }
            // The dialogue accepts nothing else here.
            _ => Err(SessionError::NoAnswer(Wait::Child)),
        }
    }

    /// @brief Waits until the input was run.
    ///
    /// @param timeout How long it may run.
    ///
    /// @return What happened. After a timeout the target is dead.
    ///
    /// @retval `Err(_)` The target broke the protocol, or the system failed.
    fn finish(&mut self, timeout: Duration) -> Result<Outcome, SessionError> {
        match self.next(timeout)? {
            Some(Event::Done) => {
                self.unswept = self.unswept.saturating_add(1);
                if self.unswept >= SWEEP_INTERVAL {
                    self.sweep_or_end()?;
                }
                Ok(Outcome::Done)
            }
            Some(Event::Ended(end)) => {
                self.sweep_or_end()?;
                Ok(Outcome::Ended(end))
            }
            _ => {
                self.kill()?;
                Ok(Outcome::TimedOut)
            }
        }
    }

    /// @brief Runs an input in a child of its own.
    ///
    /// @param input The input.
    ///
    /// @param timeout How long it may run.
    ///
    /// @return What happened.
    ///
    /// @retval `Err(_)` Nothing can be said about the input.
    fn run_single(&mut self, input: &[u8], timeout: Duration) -> Result<Run, SessionError> {
        self.alive()?;
        // With no child, anything that is there is a violation.
        self.pending()?;
        let len = self.prepare(input)?;
        let start = Instant::now();
        self.create(len)?;
        let outcome = self.finish(timeout)?;
        Ok(Run {
            outcome,
            elapsed: start.elapsed(),
        })
    }

    /// @brief Runs an input in the persistent child.
    ///
    /// @param input The input.
    ///
    /// @param timeout How long it may run.
    ///
    /// @return What happened.
    ///
    /// @retval `Err(_)` Nothing can be said about the input.
    fn run_persistent(&mut self, input: &[u8], timeout: Duration) -> Result<Run, SessionError> {
        self.alive()?;
        let start = Instant::now();
        if let Some(end) = self.pending()? {
            self.sweep_or_end()?;
            return Ok(Run {
                outcome: Outcome::EndedBefore(end),
                elapsed: start.elapsed(),
            });
        }
        if !self.dialogue.has_child() {
            // It says why there is none.
            self.dialogue.run(0)?;
        }
        let len = self.prepare(input)?;
        let start = Instant::now();
        let command = self.dialogue.run(len)?;
        self.send(command)?;
        let outcome = self.finish(timeout)?;
        Ok(Run {
            outcome,
            elapsed: start.elapsed(),
        })
    }

    /// @brief Creates a persistent child.
    ///
    /// @return Nothing.
    ///
    /// @retval `Err(_)` There is one already, or it did not come.
    fn spawn(&mut self) -> Result<(), SessionError> {
        self.alive()?;
        self.pending()?;
        self.create(0)
    }

    /// @brief Ends the persistent child.
    ///
    /// @return How it ended.
    ///
    /// @retval `Err(_)` There is none, or it did not end.
    fn retire(&mut self) -> Result<End, SessionError> {
        self.alive()?;
        let end = if let Some(end) = self.pending()? {
            end
        } else {
            let command = self.dialogue.retire()?;
            self.send(command)?;
            match self.next(self.startup)? {
                Some(Event::Ended(end)) => end,
                _ => return Err(SessionError::NoAnswer(Wait::Retirement)),
            }
        };
        self.sweep_or_end()?;
        Ok(end)
    }

    /// @brief Tells the target to end, and waits until it has.
    ///
    /// @return Nothing.
    ///
    /// @retval `Err(_)` It did not end as it was told. It is dead anyway.
    fn close(&mut self) -> Result<(), SessionError> {
        self.alive()?;
        self.pending()?;
        if self.dialogue.has_child() {
            self.retire()?;
            // The search after it can have ended everything.
            if self.running.is_none() {
                return Ok(());
            }
        }
        let command = self.dialogue.exit()?;
        self.send(command)?;
        let running = self.running.take().ok_or(SessionError::Over)?;
        let exit = running.wait(self.startup);
        self.sweep()?;
        match exit.map_err(failed(Step::Wait))? {
            Exit::Code(0) => Ok(()),
            Exit::Code(code) => Err(SessionError::ServerEnded(End::Code(code))),
            Exit::Signal(signal) => Err(SessionError::ServerEnded(End::Signal(signal))),
            Exit::TimedOut => Err(SessionError::NoAnswer(Wait::Exit)),
        }
    }
}

impl Drop for Live {
    /// @brief Kills the target with everything that it left.
    fn drop(&mut self) {
        let _ = self.kill();
    }
}

/// @brief A target that was started and has not said anything.
///
/// Dropping it kills the target, as with [`Greeted`] and [`Session`].
#[derive(Debug)]
#[must_use = "dropping it kills the target"]
pub struct Launched {
    /// @brief The target.
    live: Live,
}

impl Launched {
    /// @brief Starts a target.
    ///
    /// @param command The target. It has to be built with `splicefuzz cc`.
    ///
    /// @param guards How many guards it has, as
    /// [`ForkExec::guards`](crate::ForkExec::guards) says.
    ///
    /// @param settings How to start it.
    ///
    /// @return The target, which has not answered.
    ///
    /// @retval `Err(SessionError::Start(_))` The environment or a limit is wrong, or
    /// the program cannot be started.
    ///
    /// @retval `Err(SessionError::System { .. })` There are no descriptors or no
    /// memory left, or the capacity for inputs is zero.
    ///
    /// @warning What [`ForkExec`](crate::ForkExec) says about other children of
    /// this process, and [`Supervisor::spawn`] about the thread that calls this,
    /// applies here too.
    pub fn start(
        command: &TargetCommand,
        guards: u32,
        settings: SessionSettings,
    ) -> Result<Self, SessionError> {
        check_capture(&settings.limits, settings.capture_capacity)?;
        let env = environment(settings.env, &settings.sanitizers, &settings.limits)?;
        let supervisor = Supervisor::install()
            .map_err(during(Step::Supervise))?
            .within(settings.sandbox);
        let channel = Channel::new().map_err(failed(Step::Talk))?;
        let known = TargetGuards {
            has_log: settings.has_log,
            ..TargetGuards::announced(guards)
        };
        let mut map = CoverageMap::new(known).map_err(failed(Step::Share))?;
        let mut log = if settings.has_log {
            Some(LogRegion::new().map_err(failed(Step::Share))?)
        } else {
            None
        };
        let capacity = usize::try_from(settings.input_capacity).unwrap_or(usize::MAX);
        let region = InputRegion::new(capacity).map_err(failed(Step::Input))?;
        let file = InputFile::new().map_err(failed(Step::Input))?;
        let capture =
            CappedCapture::new(settings.capture_capacity).map_err(failed(Step::Capture))?;
        let writer = capture.writer().map_err(failed(Step::Capture))?;

        let reader = file.reader().map_err(failed(Step::Input))?;
        let [control, status] = channel.for_target().map_err(failed(Step::Talk))?;
        // In the order of [`SHARED`].
        let mut shared = vec![
            descriptor(map.prepare().map_err(failed(Step::Share))?)?,
            control,
            status,
            region.descriptor().map_err(failed(Step::Input))?,
        ];
        if let Some(log) = &mut log {
            shared.push(descriptor(
                log.prepare(false).map_err(failed(Step::Share))?,
            )?);
        }
        let stderr = writer.try_clone().map_err(failed(Step::Capture))?;
        let variables = variables(settings.has_log);
        let plan = command.plan(&env, &variables, settings.core_dumps, &settings.limits);
        let running = supervisor
            .spawn(TargetCommand::connect(plan, reader, stderr, shared))
            .map_err(|source| ExecError::Start {
                program: command.program.clone(),
                source,
            })?;
        Ok(Self {
            live: Live {
                running: Some(running),
                channel,
                dialogue: Dialogue::new(guards),
                map,
                counted: false,
                log,
                wanted: false,
                region,
                file,
                driver: false,
                capture,
                writer,
                supervisor,
                sweep: None,
                unswept: 0,
                claimed: None,
                startup: settings.startup,
                capacity: settings.input_capacity,
            },
        })
    }

    /// @brief Describes the starts of a target with these settings, for a process that
    /// has to know them before.
    ///
    /// @param command The target.
    ///
    /// @param settings How to start it. Whether it has the comparison log does not
    /// matter: the target says so later.
    ///
    /// @return The starts, with and without the log.
    ///
    /// @retval `Err(_)` The environment is wrong, as in [`Launched::start`].
    pub fn plans(
        command: &TargetCommand,
        settings: &SessionSettings,
    ) -> Result<Vec<Plan>, ExecError> {
        let env = environment(settings.env.clone(), &settings.sanitizers, &settings.limits)?;
        let plan = |has_log| {
            let variables = variables(has_log);
            command.plan(&env, &variables, settings.core_dumps, &settings.limits)
        };
        Ok([false, true].map(plan).into())
    }

    /// @brief Waits for the hello.
    ///
    /// @return The target, which waits for its mode.
    ///
    /// @retval `Err(SessionError::NoAnswer(Wait::Hello))` It said nothing in time.
    /// It may not be built with `splicefuzz cc`.
    ///
    /// @retval `Err(SessionError::ServerEnded(_))` It ended first. A program
    /// without a forkserver does that.
    ///
    /// @retval `Err(SessionError::Violation(_))` It has another version or another
    /// number of guards, or what it said is no hello.
    pub fn greet(mut self) -> Result<Greeted, SessionError> {
        let heard = self.live.next(self.live.startup);
        match self.live.settle(heard)? {
            Some(Event::Greeted { driver }) => {
                self.live.driver = driver;
                Ok(Greeted { live: self.live })
            }
            // The dialogue accepts nothing else here. The drop kills it.
            _ => Err(SessionError::NoAnswer(Wait::Hello)),
        }
    }
}

/// @brief A target that said hello and waits for its mode.
///
/// It takes no input before it has one:
///
/// ```compile_fail,E0599
/// fn run(mut greeted: splicefuzz_exec::Greeted) {
///     let _ = greeted.run(b"input", std::time::Duration::from_secs(1));
/// }
/// ```
///
/// With a mode it does:
///
/// ```
/// fn run(greeted: splicefuzz_exec::Greeted) {
///     let mut session = greeted.forking().unwrap();
///     let _ = session.run(b"input", std::time::Duration::from_secs(1));
/// }
/// ```
#[derive(Debug)]
#[must_use = "dropping it kills the target"]
pub struct Greeted {
    /// @brief The target.
    live: Live,
}

impl Greeted {
    /// @brief Tells whether the target has the driver.
    ///
    /// @return Whether it says so. Without it there is no persistent mode.
    #[must_use]
    pub fn has_driver(&self) -> bool {
        self.live.driver
    }

    /// @brief Chooses a child for each input.
    ///
    /// @return The session.
    ///
    /// @retval `Err(_)` The target does not read.
    pub fn forking(self) -> Result<Session<Forking>, SessionError> {
        self.choose(Mode::Single)
    }

    /// @brief Chooses children that run many inputs.
    ///
    /// @return The session, without a child.
    ///
    /// @retval `Err(SessionError::Misuse(Misuse::NoDriver))` The target cannot do
    /// it. It is killed.
    ///
    /// @retval `Err(_)` The target does not read.
    pub fn persistent(self) -> Result<Session<Persisting>, SessionError> {
        self.choose(Mode::Persistent)
    }

    /// @brief Chooses a mode.
    ///
    /// @tparam M The type of the mode.
    ///
    /// @param mode The same mode.
    ///
    /// @return The session.
    ///
    /// @retval `Err(_)` The target cannot do it or does not read. The drop kills
    /// it.
    fn choose<M>(mut self, mode: Mode) -> Result<Session<M>, SessionError> {
        self.live.pending()?;
        let command = self.live.dialogue.choose(mode)?;
        self.live.send(command)?;
        Ok(Session {
            live: self.live,
            mode: PhantomData,
        })
    }
}

/// @brief The mode with a child for each input.
#[derive(Debug, Clone, Copy)]
pub enum Forking {}

/// @brief The mode with children that run many inputs.
#[derive(Debug, Clone, Copy)]
pub enum Persisting {}

/// @brief A target that takes inputs.
///
/// After a timeout or an error of the target, the target is dead and the session
/// is over: every call gives [`SessionError::Over`], and only what the last input
/// left can still be asked for. Another session can be started then.
///
/// @tparam M [`Forking`] or [`Persisting`].
///
/// @example
///
/// ```no_run
/// use std::time::Duration;
///
/// use splicefuzz_core::coverage::Trace;
/// use splicefuzz_exec::{
///     CoverageMode, ForkExec, Launched, Outcome, SessionSettings, Settings, TargetCommand,
/// };
///
/// let command = TargetCommand { program: "./harness".into(), args: Vec::new() };
/// let coverage = CoverageMode::Guards { maximum: 1 << 20 };
/// let asked = ForkExec::new(command.clone(), Settings { coverage, ..Settings::default() })?;
/// let guards = asked.guards().map_or(0, |known| known.guards);
///
/// let settings = SessionSettings::default();
/// let mut session = Launched::start(&command, guards, settings)?.greet()?.persistent()?;
/// session.spawn()?;
/// let mut trace = Trace::new();
/// for input in [&b"one"[..], b"two"] {
///     let run = session.run(input, Duration::from_secs(1))?;
///     session.collect(&mut trace)?;
///     if run.outcome != Outcome::Done {
///         break;
///     }
/// }
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Debug)]
#[must_use = "dropping it kills the target"]
pub struct Session<M> {
    /// @brief The target.
    live: Live,
    /// @brief The mode, which has no value.
    mode: PhantomData<M>,
}

impl Session<Forking> {
    /// @brief Runs an input in a new child.
    ///
    /// @param input The input.
    ///
    /// @param timeout How long it may run, counted from the moment when the child
    /// exists.
    ///
    /// @return What happened: [`Outcome::Ended`] or [`Outcome::TimedOut`].
    ///
    /// @retval `Err(SessionError::InputTooLong { .. })` It was not run, and the
    /// session goes on.
    ///
    /// @retval `Err(_)` Nothing can be said about the input, and the session is
    /// over.
    pub fn run(&mut self, input: &[u8], timeout: Duration) -> Result<Run, SessionError> {
        let result = self.live.run_single(input, timeout);
        self.live.settle(result)
    }
}

impl Session<Persisting> {
    /// @brief Creates a child, which waits for inputs.
    ///
    /// @return Nothing.
    ///
    /// @retval `Err(SessionError::Misuse(_))` There is one already.
    ///
    /// @retval `Err(_)` There is none, and the session is over.
    pub fn spawn(&mut self) -> Result<(), SessionError> {
        let result = self.live.spawn();
        self.live.settle(result)
    }

    /// @brief Runs an input in the child.
    ///
    /// @param input The input.
    ///
    /// @param timeout How long it may run.
    ///
    /// @return What happened. After [`Outcome::Ended`] and
    /// [`Outcome::EndedBefore`] there is no child, and another one can be
    /// created.
    ///
    /// @retval `Err(SessionError::Misuse(_))` There is no child.
    ///
    /// @retval `Err(SessionError::InputTooLong { .. })` It was not run, and the
    /// session goes on.
    ///
    /// @retval `Err(_)` Nothing can be said about the input, and the session is
    /// over.
    ///
    /// @warning The child keeps its memory from one input to the next. If it ends,
    /// an earlier input can be the reason, or a thread of it. Only a run in a new
    /// process says what an input does.
    pub fn run(&mut self, input: &[u8], timeout: Duration) -> Result<Run, SessionError> {
        let result = self.live.run_persistent(input, timeout);
        self.live.settle(result)
    }

    /// @brief Ends the child.
    ///
    /// @return How it ended. A child that does what it is told exits with 0.
    ///
    /// @retval `Err(SessionError::Misuse(_))` There is none.
    ///
    /// @retval `Err(_)` It did not end in time, and the session is over.
    pub fn retire(&mut self) -> Result<End, SessionError> {
        let result = self.live.retire();
        self.live.settle(result)
    }
}

impl<M> Session<M> {
    /// @brief Takes what the last input reached.
    ///
    /// It works after every outcome and after an error. The next input starts
    /// from zero, also if nobody takes the counts of this one.
    ///
    /// @param\[out\] trace Receives the counts. It gets the length of the map.
    ///
    /// @return Nothing.
    ///
    /// @retval `Err(SessionError::System { .. })` The system failed.
    ///
    /// @note The counts are what the target wrote, and a persistent child is still
    /// alive. If it has other threads, they can go on counting.
    pub fn collect(&mut self, trace: &mut Trace<Raw>) -> Result<(), SessionError> {
        trace.reset(self.live.map.positions());
        self.live.counted = false;
        self.live
            .map
            .collect(trace, true)
            .map_err(failed(Step::Share))
    }

    /// @brief Asks the target to tell what it compares, from the next input on.
    ///
    /// @param wanted Whether the comparisons are wanted.
    pub fn log_comparisons(&mut self, wanted: bool) {
        self.live.wanted = wanted;
    }

    /// @brief Reads what the target compared during the last input. It works after
    /// every outcome.
    ///
    /// @return What it says. [`ComparisonLog::Unsupported`] if it was asked for and
    /// the session has no log.
    ///
    /// @retval `Err(SessionError::System { .. })` The system failed.
    ///
    /// @note A persistent child has stopped recording before it says that it is
    /// done. Its other threads can still be writing a record, and the fuzzer judges
    /// a copy.
    pub fn comparisons(&mut self) -> Result<ComparisonLog, SessionError> {
        match &mut self.live.log {
            Some(log) => log.collect(true).map_err(failed(Step::Share)),
            None if self.live.wanted => Ok(ComparisonLog::Unsupported),
            None => Ok(ComparisonLog::NotAsked),
        }
    }

    /// @brief Reads what the target wrote to its standard error during the last
    /// input.
    ///
    /// @return The bytes, up to the capacity. Zeros at the end are lost.
    ///
    /// @retval `Err(SessionError::System { .. })` They cannot be read.
    pub fn diagnostics(&self) -> Result<Vec<u8>, SessionError> {
        self.live.capture.contents().map_err(failed(Step::Capture))
    }

    /// @brief Tells whether the session can go on.
    ///
    /// @return Whether the target was not killed and did not end, as far as is
    /// known.
    #[must_use]
    pub fn is_alive(&self) -> bool {
        self.live.running.is_some()
    }

    /// @brief Gives the main process of the target, which this process started.
    ///
    /// @return Its PID, which in a sandbox is the one of the launcher. `None` once the
    /// session is over.
    #[must_use]
    pub fn server_pid(&self) -> Option<u32> {
        self.live.running.as_ref().map(Running::id)
    }

    /// @brief Gives the process that the target says its last child is.
    ///
    /// @return The number, only to print it or to compare it with the one in a
    /// report.
    ///
    /// @warning The target can say any number, such as the one of this process.
    /// Never send a signal to it.
    #[must_use]
    pub fn claimed_pid(&self) -> Option<u32> {
        self.live.claimed
    }

    /// @brief Tells what the last search for processes found.
    ///
    /// @return The processes that had left the target and were killed. `None` if
    /// there was no search, or the last one failed.
    #[must_use]
    pub fn last_sweep(&self) -> Option<Sweep> {
        self.live.sweep
    }

    /// @brief Tells what is known about the guards of the target.
    ///
    /// @return The number, and what the traces until now said about others.
    #[must_use]
    pub fn guards(&self) -> TargetGuards {
        self.live.map.guards()
    }

    /// @brief Kills the target with everything that it left.
    ///
    /// @return Nothing, also if it was dead. [`Session::last_sweep`] says whether
    /// something is left.
    ///
    /// @retval `Err(_)` Something could not be ended or searched for.
    pub fn kill(&mut self) -> Result<(), SessionError> {
        self.live.kill()
    }

    /// @brief Ends the target without killing it.
    ///
    /// @return Nothing. It exited with 0.
    ///
    /// @retval `Err(SessionError::Over)` It was dead.
    ///
    /// @retval `Err(_)` It did not do what it was told, and was killed.
    pub fn close(mut self) -> Result<(), SessionError> {
        self.live.close()
    }
}
