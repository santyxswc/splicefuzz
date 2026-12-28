/*
 * @file served.rs
 * @brief Executors for a target that stays alive.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.4.0
 * @copyright Apache-2.0
 */

//! @brief Executors for a target that stays alive.
//!
//! [`Forkserver`] and [`Persistent`] put a [`Session`] behind the port of the
//! engine. A session ends with every timeout and with every error of the target,
//! so they start another one when the next input comes. It has its own memory,
//! and what a process of the old one still writes is seen by nobody.
//!
//! What they say about an input is what processes of the target said. It is good
//! enough for an input that completes. A crash or a timeout is only a finding
//! after [`Confirming`](crate::Confirming) has asked a new process.

use std::mem;
use std::num::NonZeroU32;
use std::time::Duration;

use splicefuzz_core::coverage::{Raw, Trace};
use splicefuzz_core::{Signal, Verdict};
use splicefuzz_engine::{ComparisonLog, Evidence, Execution, Executor, Standing};
use splicefuzz_os::sandbox::Layer;
use splicefuzz_proto::channel::End;

use crate::confirm::{Attempt, Candidate, Mortal};
use crate::coverage::TargetGuards;
use crate::fork_exec::TargetCommand;
use crate::limits::ResourceLimits;
use crate::session::{
    Forking, Greeted, Launched, Outcome, Persisting, Run, Session, SessionError, SessionSettings,
};

/// @brief Inputs before the last one that [`Persistent`] remembers of a child.
pub const REMEMBERED: usize = 8;

/// @brief What both executors have.
///
/// @tparam M The mode of the sessions.
#[derive(Debug)]
struct Served<M> {
    /// @brief The target.
    command: TargetCommand,
    /// @brief How to start it.
    settings: SessionSettings,
    /// @brief How long an input may run.
    timeout: Duration,
    /// @brief What the target said about its guards, in every session.
    guards: TargetGuards,
    /// @brief The session. It can be over, and then it is only there for what the
    /// last input left.
    session: Option<Session<M>>,
    /// @brief What the last input wrote to the standard error.
    diagnostics: Vec<u8>,
    /// @brief Whether the last search left no process.
    quiet: bool,
    /// @brief Whether the comparisons are wanted.
    wanted: bool,
    /// @brief What the last input made the target compare.
    comparisons: ComparisonLog,
    /// @brief Inputs since the target was started.
    ran: u32,
}

impl<M> Served<M> {
    /// @brief Prepares an executor. Nothing is started.
    ///
    /// @param command The target.
    ///
    /// @param guards How many guards it has.
    ///
    /// @param timeout How long an input may run.
    ///
    /// @param settings How to start it.
    ///
    /// @return The executor.
    fn new(
        command: TargetCommand,
        guards: u32,
        timeout: Duration,
        settings: SessionSettings,
    ) -> Self {
        Self {
            command,
            timeout,
            guards: TargetGuards {
                has_log: settings.has_log,
                ..TargetGuards::announced(guards)
            },
            settings,
            session: None,
            diagnostics: Vec::new(),
            quiet: true,
            wanted: false,
            comparisons: ComparisonLog::NotAsked,
            ran: 0,
        }
    }

    /// @brief Gives the number of positions of the map.
    ///
    /// @return One more than there are guards.
    fn positions(&self) -> usize {
        usize::try_from(self.guards.guards)
            .unwrap_or(usize::MAX)
            .saturating_add(1)
    }

    /// @brief Forgets what the last input left.
    ///
    /// @param\[out\] trace Gets the length of the map, and no counts.
    fn forget(&mut self, trace: &mut Trace<Raw>) {
        self.diagnostics.clear();
        self.comparisons = ComparisonLog::NotAsked;
        trace.reset(self.positions());
    }

    /// @brief Starts a session if there is none that can go on.
    ///
    /// @param choose Chooses its mode.
    ///
    /// @return Whether there is a new one.
    ///
    /// @retval `Err(_)` The target cannot be started, or it said something else
    /// than it should. There is no session.
    fn revive(
        &mut self,
        choose: impl FnOnce(Greeted) -> Result<Session<M>, SessionError>,
    ) -> Result<bool, SessionError> {
        if self.session.as_ref().is_some_and(Session::is_alive) {
            return Ok(false);
        }
        // The old one ends first, and with it all of its processes.
        self.session = None;
        self.ran = 0;
        let launched = Launched::start(&self.command, self.guards.guards, self.settings.clone())?;
        self.session = Some(choose(launched.greet()?)?);
        Ok(true)
    }

    /// @brief Ends the target if it ran as many inputs as one sandbox may, so that the
    /// next one gets a new one. Processes are looked for after each input, but the
    /// files that a target leaves in its temporary directories stay.
    fn renew(&mut self) {
        let sandbox = self.settings.sandbox.as_ref();
        let own = sandbox.is_some_and(|sandbox| sandbox.layers().has(Layer::Pid));
        let due = self
            .settings
            .restart
            .is_some_and(|most| self.ran >= most.get());
        if own && due {
            self.session = None;
        }
    }

    /// @brief Ends the session, if it goes on.
    ///
    /// @return Whether nothing is left of it. `None` if there was none.
    fn stop(&mut self) -> Option<bool> {
        let session = self.session.as_mut().filter(|session| session.is_alive())?;
        let ended = session.kill().is_ok();
        Some(ended && session.last_sweep().is_some_and(|sweep| sweep.complete))
    }

    /// @brief Gives the session.
    ///
    /// @return It.
    ///
    /// @retval `Err(SessionError::Over)` There is none.
    fn session(&mut self) -> Result<&mut Session<M>, SessionError> {
        self.session.as_mut().ok_or(SessionError::Over)
    }

    /// @brief Gives the session for an input, which it asks for the comparisons if
    /// they are wanted.
    ///
    /// @return The session.
    ///
    /// @retval `Err(SessionError::Over)` There is none.
    fn ready(&mut self) -> Result<&mut Session<M>, SessionError> {
        let wanted = self.wanted;
        self.ran = self.ran.saturating_add(1);
        let session = self.session()?;
        session.log_comparisons(wanted);
        Ok(session)
    }

    /// @brief Keeps what the last input left.
    ///
    /// @param\[out\] trace Receives the counts.
    ///
    /// @return Nothing.
    ///
    /// @retval `Err(_)` The system failed.
    fn collect(&mut self, trace: &mut Trace<Raw>) -> Result<(), SessionError> {
        let session = self.session()?;
        session.collect(trace)?;
        let comparisons = session.comparisons()?;
        let guards = session.guards();
        self.comparisons = comparisons;
        self.guards = self.guards.joined(guards);
        self.listen()
    }

    /// @brief Reads the standard error of the last input, and what is known about
    /// the processes that were left.
    ///
    /// @return Nothing.
    ///
    /// @retval `Err(_)` The system failed.
    fn listen(&mut self) -> Result<(), SessionError> {
        let session = self.session()?;
        let quiet = session.last_sweep().is_none_or(|sweep| sweep.complete);
        self.diagnostics = session.diagnostics()?;
        self.quiet = quiet;
        Ok(())
    }
}

/// @brief Turns what happened to an input into a verdict.
///
/// @param run What happened.
///
/// @param limits What the target may use.
///
/// @return The execution.
///
/// @retval `Err(SessionError::ChildEnded(_))` The input was not run.
fn judge(run: Run, limits: &ResourceLimits) -> Result<Execution, SessionError> {
    let verdict = match run.outcome {
        // The driver exits with 0 if every input was run.
        Outcome::Done => Verdict::Completed { exit_code: 0 },
        Outcome::Ended(End::Code(exit_code)) => Verdict::Completed { exit_code },
        Outcome::Ended(End::Signal(signal)) => limits.judge(signal),
        Outcome::TimedOut => Verdict::TimedOut,
        Outcome::EndedBefore(end) => return Err(SessionError::ChildEnded(end)),
    };
    Ok(Execution::firm(verdict, run.elapsed))
}

/// @brief Runs each input in a new child of a target that was started once.
///
/// The child is a copy of the target as it was before its `main`, so it does what
/// a new process does, without the time to start one. The target has to be built
/// with `splicefuzz cc`.
///
/// @warning What [`ForkExec`](crate::ForkExec) says about the other children of
/// this process applies here too.
///
/// @example
///
/// ```no_run
/// use std::time::Duration;
///
/// use splicefuzz_core::coverage::Trace;
/// use splicefuzz_engine::Executor as _;
/// use splicefuzz_exec::{Forkserver, SessionSettings, TargetCommand};
///
/// let command = TargetCommand { program: "./target".into(), args: Vec::new() };
/// // The number comes from `ForkExec::guards`.
/// let guards = 120;
/// let settings = SessionSettings::default();
/// let mut executor = Forkserver::new(command, guards, Duration::from_secs(1), settings);
/// let execution = executor.run(b"input", &mut Trace::new())?;
/// println!("{:?}", execution.verdict);
/// # Ok::<(), splicefuzz_exec::SessionError>(())
/// ```
#[derive(Debug)]
pub struct Forkserver {
    /// @brief The target and its session.
    served: Served<Forking>,
}

impl Forkserver {
    /// @brief Prepares an executor. The target is started with the first input.
    ///
    /// @param command The target.
    ///
    /// @param guards How many guards it has, as
    /// [`ForkExec::guards`](crate::ForkExec::guards) says.
    ///
    /// @param timeout How long an input may run.
    ///
    /// @param settings How to start it.
    ///
    /// @return The executor. The length of its map never changes.
    #[must_use]
    pub fn new(
        command: TargetCommand,
        guards: u32,
        timeout: Duration,
        settings: SessionSettings,
    ) -> Self {
        Self {
            served: Served::new(command, guards, timeout, settings),
        }
    }

    /// @brief Gives the process that this process started.
    ///
    /// @return Its PID, or `None` if none is alive, as far as is known.
    #[must_use]
    pub fn server_pid(&self) -> Option<u32> {
        self.served.session.as_ref().and_then(Session::server_pid)
    }
}

impl Mortal for Forkserver {
    /// @brief Starts the target if it is not alive.
    ///
    /// @return Nothing.
    ///
    /// @retval `Err(_)` It cannot be started, or it broke the protocol.
    fn revive(&mut self) -> Result<(), SessionError> {
        self.served.renew();
        self.served.revive(Greeted::forking).map(|_| ())
    }
}

impl Candidate for Forkserver {
    /// @brief Runs an input in a new child.
    ///
    /// @param input The input.
    ///
    /// @param\[out\] trace Receives the counts of the child.
    ///
    /// @return [`Attempt::Claimed`].
    ///
    /// @retval `Err(_)` Nothing can be said about the input.
    fn attempt(&mut self, input: &[u8], trace: &mut Trace<Raw>) -> Result<Attempt, SessionError> {
        self.run(input, trace).map(Attempt::Claimed)
    }

    /// @brief Tells what is known about the guards.
    ///
    /// @return The number, and what the inputs until now said about others.
    fn guards(&self) -> Option<TargetGuards> {
        Some(self.served.guards)
    }

    /// @brief Tells whether the last search for processes ended all of them.
    ///
    /// @return Whether it did.
    fn is_quiet(&self) -> bool {
        self.served.quiet
    }

    /// @brief Kills the target, if it is alive.
    ///
    /// @return Whether nothing is left. `None` if it was not.
    fn stop(&mut self) -> Option<bool> {
        self.served.stop()
    }
}

impl Executor for Forkserver {
    type Error = SessionError;

    /// @brief Gives the length of the map.
    ///
    /// @return One more than the target has guards.
    fn map_len(&self) -> usize {
        self.served.positions()
    }

    /// @brief Runs an input in a new child, after starting the target if it is not
    /// alive.
    ///
    /// @param input The input.
    ///
    /// @param\[out\] trace Receives the counts of the child.
    ///
    /// @return The verdict, and the time from before the child is created.
    fn run(&mut self, input: &[u8], trace: &mut Trace<Raw>) -> Result<Execution, SessionError> {
        self.served.forget(trace);
        self.revive()?;
        let timeout = self.served.timeout;
        let run = self.served.ready()?.run(input, timeout)?;
        self.served.collect(trace)?;
        judge(run, &self.served.settings.limits)
    }

    /// @brief Gives what the child wrote to its standard error.
    ///
    /// @return The bytes, up to the capacity. Zeros at the end are lost.
    fn diagnostics(&self) -> &[u8] {
        &self.served.diagnostics
    }

    /// @brief Gives what the child wrote. It ran nothing before.
    ///
    /// @return The evidence.
    fn evidence(&self) -> Evidence<'_> {
        Evidence {
            diagnostics: &self.served.diagnostics,
            earlier: &[],
        }
    }

    /// @brief Changes how long an input may run.
    ///
    /// @param timeout The deadline.
    fn set_timeout(&mut self, timeout: Duration) {
        self.served.timeout = timeout;
    }

    /// @brief Asks the target to tell what it compares, from the next input on.
    ///
    /// @param wanted Whether the comparisons are wanted.
    fn log_comparisons(&mut self, wanted: bool) {
        self.served.wanted = wanted;
    }

    /// @brief Gives what the child compared during the last input.
    ///
    /// @return [`ComparisonLog::Unsupported`] if the target was started without
    /// [`SessionSettings::has_log`].
    fn comparisons(&self) -> &ComparisonLog {
        &self.served.comparisons
    }
}

/// @brief Runs many inputs in one child of the target, one after the other.
///
/// The target has to be a harness with the driver of `splicefuzz cc`. After a
/// number of inputs the child ends and another one takes its place, so what a
/// harness leaves in its memory does not grow for ever.
///
/// **A child that dies can take the blame for an earlier input.** So the last
/// [`REMEMBERED`] inputs are kept, and [`Executor::evidence`] gives them.
///
/// **A child can die after it said that it was done**, by one of its threads, for
/// example. If that is seen when the child is told to end, the
/// verdict is of the last input that it ran. If it is seen when the next input
/// comes, that input is run in another child, and the execution is
/// [`Standing::NotReproduced`].
///
/// @warning What [`ForkExec`](crate::ForkExec) says about the other children of
/// this process applies here too.
///
/// @warning What the target changes in its memory stays for the next input. The
/// same input can have another verdict or another trace after other inputs.
#[derive(Debug)]
pub struct Persistent {
    /// @brief The target and its session.
    served: Served<Persisting>,
    /// @brief Most inputs of one child.
    iterations: NonZeroU32,
    /// @brief Inputs that the child has run. `None` if there is no child.
    child: Option<u32>,
    /// @brief The last of these inputs, the oldest one first.
    earlier: Vec<Vec<u8>>,
    /// @brief The same for the last child that died, without the input that it was
    /// running.
    lost_earlier: Vec<Vec<u8>>,
    /// @brief What that child wrote to its standard error.
    lost_diagnostics: Vec<u8>,
}

impl Persistent {
    /// @brief Prepares an executor. The target is started with the first input.
    ///
    /// @param command The target.
    ///
    /// @param guards How many guards it has, as
    /// [`ForkExec::guards`](crate::ForkExec::guards) says.
    ///
    /// @param timeout How long an input may run.
    ///
    /// @param iterations Most inputs of one child.
    ///
    /// @param settings How to start it.
    ///
    /// @return The executor. The length of its map never changes.
    #[must_use]
    pub fn new(
        command: TargetCommand,
        guards: u32,
        timeout: Duration,
        iterations: NonZeroU32,
        settings: SessionSettings,
    ) -> Self {
        Self {
            served: Served::new(command, guards, timeout, settings),
            iterations,
            child: None,
            earlier: Vec::new(),
            lost_earlier: Vec::new(),
            lost_diagnostics: Vec::new(),
        }
    }

    /// @brief Gives the process that this process started.
    ///
    /// @return Its PID, or `None` if none is alive, as far as is known.
    #[must_use]
    pub fn server_pid(&self) -> Option<u32> {
        self.served.session.as_ref().and_then(Session::server_pid)
    }

    /// @brief Gives the process that the target says its child is.
    ///
    /// @return The number, or `None` if there is no child.
    ///
    /// @warning The target can say any number. Never send a signal to it.
    #[must_use]
    pub fn claimed_pid(&self) -> Option<u32> {
        let session = self
            .served
            .session
            .as_ref()
            .filter(|_| self.child.is_some());
        session.and_then(Session::claimed_pid)
    }

    /// @brief Makes sure that there is a child that can take an input.
    ///
    /// @return Nothing.
    ///
    /// @retval `Err(_)` There is none.
    fn prepare(&mut self) -> Result<(), SessionError> {
        // Never under a child: which inputs one process runs would depend on it.
        if self.child.is_none() {
            self.served.renew();
        }
        if self.served.revive(Greeted::persistent)? {
            self.child = None;
        }
        if self.child.is_none() {
            self.earlier.clear();
            self.served.session()?.spawn()?;
            self.child = Some(0);
        }
        Ok(())
    }

    /// @brief Remembers what is known about a child that a signal ended.
    ///
    /// @return Nothing.
    ///
    /// @retval `Err(_)` The system failed.
    fn bury(&mut self) -> Result<(), SessionError> {
        self.child = None;
        self.served.listen()?;
        self.lost_diagnostics.clone_from(&self.served.diagnostics);
        self.lost_earlier = mem::take(&mut self.earlier);
        Ok(())
    }

    /// @brief Remembers an input that the child ran, and forgets the oldest one if
    /// there are enough.
    ///
    /// @param input The input.
    fn remember(&mut self, input: &[u8]) {
        if self.earlier.len() < REMEMBERED {
            self.earlier.push(input.to_vec());
            return;
        }
        // The memory of the oldest one is used again.
        self.earlier.rotate_left(1);
        if let Some(oldest) = self.earlier.last_mut() {
            oldest.clear();
            oldest.extend_from_slice(input);
        }
    }

    /// @brief Runs an input in the child, or in a new one if there is none.
    ///
    /// @param input The input.
    ///
    /// @param\[out\] trace Receives the counts of the input.
    ///
    /// @return [`Attempt::Claimed`] or [`Attempt::Late`].
    ///
    /// @retval `Err(_)` Nothing can be said about the input.
    fn try_input(&mut self, input: &[u8], trace: &mut Trace<Raw>) -> Result<Attempt, SessionError> {
        self.served.forget(trace);
        let timeout = self.served.timeout;
        let limits = self.served.settings.limits;
        self.prepare()?;
        let mut run = self.served.ready()?.run(input, timeout)?;
        if let Outcome::EndedBefore(end) = run.outcome {
            // It exited by itself after its answer, or went over a limit. Neither
            // is a crash that somebody has to hear about.
            if let End::Signal(signal) = end
                && limits.judge(signal).is_finding()
            {
                self.bury()?;
                return Ok(Attempt::Late(signal));
            }
            self.child = None;
            self.prepare()?;
            run = self.served.ready()?.run(input, timeout)?;
        }
        self.served.collect(trace)?;
        let mut execution = judge(run, &limits)?;
        match (run.outcome, self.child) {
            (Outcome::Done, Some(before)) => {
                let ran = before.saturating_add(1);
                self.child = Some(ran);
                if ran >= self.iterations.get()
                    && let Some(signal) = self.retire()?
                {
                    execution.verdict = limits.judge(signal);
                } else if self.child.is_some() {
                    self.remember(input);
                }
            }
            (Outcome::Ended(End::Signal(_)), _) => self.bury()?,
            // It exited, or the deadline ended the session.
            _ => self.child = None,
        }
        Ok(Attempt::Claimed(execution))
    }

    /// @brief Ends the child, which has run enough inputs.
    ///
    /// @return The signal that ended it, if it did not exit.
    ///
    /// @retval `Err(_)` It does not end, or the target broke the protocol.
    fn retire(&mut self) -> Result<Option<Signal>, SessionError> {
        self.child = None;
        // The last search for processes can have ended the session.
        if !self.served.session()?.is_alive() {
            return Ok(None);
        }
        match self.served.session()?.retire()? {
            End::Code(_) => Ok(None),
            End::Signal(signal) => {
                self.bury()?;
                Ok(Some(signal))
            }
        }
    }
}

impl Mortal for Persistent {
    /// @brief Starts the target and a child if they are not alive.
    ///
    /// @return Nothing.
    ///
    /// @retval `Err(_)` They cannot be started, or the target broke the protocol.
    fn revive(&mut self) -> Result<(), SessionError> {
        self.prepare()
    }
}

impl Candidate for Persistent {
    /// @brief Runs an input in the child.
    ///
    /// @param input The input.
    ///
    /// @param\[out\] trace Receives the counts of the input.
    ///
    /// @return [`Attempt::Claimed`], or [`Attempt::Late`] if the child had died.
    ///
    /// @retval `Err(_)` Nothing can be said about the input.
    fn attempt(&mut self, input: &[u8], trace: &mut Trace<Raw>) -> Result<Attempt, SessionError> {
        self.try_input(input, trace)
    }

    /// @brief Tells what is known about the guards.
    ///
    /// @return The number, and what the inputs until now said about others.
    fn guards(&self) -> Option<TargetGuards> {
        Some(self.served.guards)
    }

    /// @brief Tells whether the last search for processes ended all of them.
    ///
    /// @return Whether it did.
    ///
    /// @note There is not a search after each input. A process that the child
    /// started and that is still its own is found when the child ends.
    fn is_quiet(&self) -> bool {
        self.served.quiet
    }

    /// @brief Kills the target, if it is alive. What its child does when it exits
    /// is not done.
    ///
    /// @return Whether nothing is left. `None` if it was not.
    fn stop(&mut self) -> Option<bool> {
        self.child = None;
        self.served.stop()
    }
}

impl Executor for Persistent {
    type Error = SessionError;

    /// @brief Gives the length of the map.
    ///
    /// @return One more than the target has guards.
    fn map_len(&self) -> usize {
        self.served.positions()
    }

    /// @brief Runs an input in the child, after starting what is not alive.
    ///
    /// @param input The input.
    ///
    /// @param\[out\] trace Receives the counts of the input.
    ///
    /// @return The verdict, and the time that the input took.
    ///
    /// @retval `Err(SessionError::ChildEnded(_))` Two children in a row died before
    /// they took it.
    fn run(&mut self, input: &[u8], trace: &mut Trace<Raw>) -> Result<Execution, SessionError> {
        let signal = match self.try_input(input, trace)? {
            Attempt::Late(signal) => signal,
            other => return other.execution(),
        };
        // The one that died is the one to tell about, also if this one dies too.
        let earlier = mem::take(&mut self.lost_earlier);
        let diagnostics = mem::take(&mut self.lost_diagnostics);
        let mut execution = self.try_input(input, trace)?.execution()?;
        self.lost_earlier = earlier;
        self.lost_diagnostics = diagnostics;
        execution.standing = Standing::NotReproduced { signal };
        Ok(execution)
    }

    /// @brief Gives what the child wrote to its standard error during the input.
    ///
    /// @return The bytes, up to the capacity. Zeros at the end are lost.
    fn diagnostics(&self) -> &[u8] {
        &self.served.diagnostics
    }

    /// @brief Gives what is known about the last child that a signal ended.
    ///
    /// @return What it wrote since its last input came, and the inputs that it had
    /// run before that one.
    fn evidence(&self) -> Evidence<'_> {
        Evidence {
            diagnostics: &self.lost_diagnostics,
            earlier: &self.lost_earlier,
        }
    }

    /// @brief Changes how long an input may run.
    ///
    /// @param timeout The deadline.
    fn set_timeout(&mut self, timeout: Duration) {
        self.served.timeout = timeout;
    }

    /// @brief Asks the target to tell what it compares, from the next input on.
    ///
    /// @param wanted Whether the comparisons are wanted.
    fn log_comparisons(&mut self, wanted: bool) {
        self.served.wanted = wanted;
    }

    /// @brief Gives what the child compared during the last input.
    ///
    /// @return [`ComparisonLog::Unsupported`] if the target was started without
    /// [`SessionSettings::has_log`].
    fn comparisons(&self) -> &ComparisonLog {
        &self.served.comparisons
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_last_inputs_are_remembered() {
        let command = TargetCommand {
            program: "/nonexistent".into(),
            args: Vec::new(),
        };
        let second = Duration::from_secs(1);
        let settings = SessionSettings::default();
        let mut executor = Persistent::new(command, 3, second, NonZeroU32::MIN, settings);
        assert_eq!(executor.map_len(), 4);
        for number in 0..20_u8 {
            executor.remember(&vec![number; usize::from(number)]);
            assert!(executor.earlier.len() <= REMEMBERED);
        }
        let expected: Vec<Vec<u8>> = (12..20).map(|n| vec![n; usize::from(n)]).collect();
        assert_eq!(executor.earlier, expected);
        assert_eq!(executor.server_pid(), None);
        assert_eq!(executor.claimed_pid(), None);
    }
}
