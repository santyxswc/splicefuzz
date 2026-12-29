/*
 * @file confirm.rs
 * @brief Asks a new process before a crash or a timeout is believed.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.4.0
 * @copyright Apache-2.0
 */

//! @brief Asks a new process before a crash or a timeout is believed.
//!
//! A target that stays alive can die for a reason that is not the input, and what
//! is known about its children is what it says itself. So there are two
//! decorators:
//!
//! * [`Retrying`] starts such a target again when it is dead, and gives up after
//!   some attempts in a row. An input that was running when the target died is no
//!   crash and no error: it is suspicious.
//! * [`Confirming`] has a fast executor and a clean one. What the fast one says
//!   about an input that completes is taken. In every other case the clean one
//!   runs the input too, and its word counts.
//!
//! The clean one is a [`ForkExec`]: a new process, of which the kernel says how it
//! ended.

use std::time::Duration;

use splicefuzz_core::coverage::{Raw, Trace};
use splicefuzz_core::{Signal, Verdict};
use splicefuzz_engine::{ComparisonLog, Doubts, Evidence, Execution, Executor, Standing};

use crate::coverage::TargetGuards;
use crate::fork_exec::{ExecError, ForkExec};
use crate::session::SessionError;

/// @brief How often in a row a target is started before the campaign ends.
pub const START_ATTEMPTS: u32 = 3;

/// @brief The shortest deadline after which an input hangs, if nobody chose one.
const SHORTEST_HANG: Duration = Duration::from_secs(1);

/// @brief How many times longer than the deadline that one is.
const HANG_FACTOR: u32 = 3;

/// @brief Gives the deadline after which an input is said to hang.
///
/// @param timeout The deadline of an execution.
///
/// @param chosen The one that somebody chose.
///
/// @return That one, but never less than the deadline of an execution. Without
/// it, three times that deadline, and at least one second.
///
/// @example
///
/// ```
/// use std::time::Duration;
///
/// use splicefuzz_exec::hang_timeout;
///
/// let ms = Duration::from_millis;
/// assert_eq!(hang_timeout(ms(100), None), ms(1000));
/// assert_eq!(hang_timeout(ms(2000), None), ms(6000));
/// assert_eq!(hang_timeout(ms(2000), Some(ms(2500))), ms(2500));
/// ```
#[must_use]
pub fn hang_timeout(timeout: Duration, chosen: Option<Duration>) -> Duration {
    chosen.map_or_else(
        || timeout.saturating_mul(HANG_FACTOR).max(SHORTEST_HANG),
        |chosen| chosen.max(timeout),
    )
}

/// @brief What an executor can say about an input, and how much it is worth.
#[derive(Debug)]
pub enum Attempt {
    /// @brief A new process ran it, and the kernel said how it ended.
    Clean(Execution),
    /// @brief A process of the target said so.
    Claimed(Execution),
    /// @brief The process that should have run it was dead by this signal. It had
    /// answered for every input before. This one was not run.
    Late(Signal),
    /// @brief The target ended or broke the protocol while it had the input.
    Suspicious(SessionError),
}

impl Attempt {
    /// @brief Gives the execution, if there was one.
    ///
    /// @return It.
    ///
    /// @retval `Err(_)` There was none, for this reason.
    pub(crate) fn execution(self) -> Result<Execution, SessionError> {
        match self {
            Self::Clean(execution) | Self::Claimed(execution) => Ok(execution),
            Self::Late(signal) => Err(SessionError::ChildEnded(crate::End::Signal(signal))),
            Self::Suspicious(error) => Err(error),
        }
    }
}

/// @brief An executor that says how much its verdicts are worth.
pub trait Candidate: Executor {
    /// @brief Runs an input once.
    ///
    /// @param input The input.
    ///
    /// @param\[out\] trace Receives what it reached. It means something only with
    /// [`Attempt::Clean`] and [`Attempt::Claimed`].
    ///
    /// @return What can be said about it.
    ///
    /// @retval `Err(_)` The target cannot be run any more.
    fn attempt(&mut self, input: &[u8], trace: &mut Trace<Raw>) -> Result<Attempt, Self::Error>;

    /// @brief Tells what is known about the guards of the target.
    ///
    /// @return `None` without coverage.
    fn guards(&self) -> Option<TargetGuards>;

    /// @brief Tells whether the last search for processes that the target left
    /// ended all of them.
    ///
    /// @return Whether it did.
    fn is_quiet(&self) -> bool;

    /// @brief Ends what is alive between two inputs.
    ///
    /// @return Whether nothing is left. `None` if there was nothing to end, as in
    /// an executor with a process for each input.
    fn stop(&mut self) -> Option<bool> {
        None
    }
}

/// @brief An executor whose target can die between two inputs.
///
/// Its attempts fail when the target does. The next one works on another target.
pub trait Mortal: Candidate<Error = SessionError> {
    /// @brief Starts the target if it is dead.
    ///
    /// @return Nothing. The next attempt finds it alive, unless it dies before.
    ///
    /// @retval `Err(_)` It cannot be started.
    fn revive(&mut self) -> Result<(), SessionError>;
}

impl Candidate for ForkExec {
    /// @brief Runs the input in a new process.
    ///
    /// @param input The input.
    ///
    /// @param\[out\] trace Receives what it reached.
    ///
    /// @return [`Attempt::Clean`].
    ///
    /// @retval `Err(_)` There is no process.
    fn attempt(&mut self, input: &[u8], trace: &mut Trace<Raw>) -> Result<Attempt, ExecError> {
        self.run(input, trace).map(Attempt::Clean)
    }

    /// @brief Tells what is known about the guards.
    ///
    /// @return The same as the method of this name.
    fn guards(&self) -> Option<TargetGuards> {
        Self::guards(self)
    }

    /// @brief Tells whether the last execution left nothing.
    ///
    /// @return Whether its sweep was complete.
    fn is_quiet(&self) -> bool {
        self.last_sweep().is_none_or(|sweep| sweep.complete)
    }
}

/// @brief Starts a target again when it has died.
///
/// Before each input the target is started if it is dead. If that fails
/// [`START_ATTEMPTS`] times in a row, there is an error. A start that works sets
/// the count back, so a target that dies with every input goes on being started.
///
/// @tparam E The executor of the target: a [`Mortal`].
#[derive(Debug)]
pub struct Retrying<E> {
    /// @brief The executor.
    executor: E,
}

impl<E> Retrying<E> {
    /// @brief Wraps an executor.
    ///
    /// @param executor The executor.
    ///
    /// @return The same, which starts its target again.
    pub const fn new(executor: E) -> Self {
        Self { executor }
    }

    /// @brief Gives the executor, to ask it about its target.
    ///
    /// @return The executor.
    pub const fn executor(&self) -> &E {
        &self.executor
    }
}

impl<E: Mortal> Retrying<E> {
    /// @brief Starts the target if it is dead, more than once if it has to be.
    ///
    /// @return Nothing.
    ///
    /// @retval `Err(SessionError::Restarts { .. })` It cannot be started.
    fn revive(&mut self) -> Result<(), SessionError> {
        let mut attempts = 1;
        loop {
            match self.executor.revive() {
                Ok(()) => return Ok(()),
                Err(source) if attempts >= START_ATTEMPTS => {
                    return Err(SessionError::Restarts {
                        attempts,
                        source: Box::new(source),
                    });
                }
                Err(_) => attempts += 1,
            }
        }
    }
}

impl<E: Mortal> Executor for Retrying<E> {
    type Error = SessionError;

    /// @brief Asks the executor.
    ///
    /// @return How many positions it reports.
    fn map_len(&self) -> usize {
        self.executor.map_len()
    }

    /// @brief Runs an input, after starting the target if it is dead.
    ///
    /// @param input The input.
    ///
    /// @param\[out\] trace Receives what the executor gives.
    ///
    /// @return What the executor gives.
    ///
    /// @retval `Err(_)` The target cannot be started, or it died with this input.
    fn run(&mut self, input: &[u8], trace: &mut Trace<Raw>) -> Result<Execution, SessionError> {
        self.revive()?;
        self.executor.run(input, trace)
    }

    /// @brief Gives the diagnostics of the executor.
    ///
    /// @return The bytes.
    fn diagnostics(&self) -> &[u8] {
        self.executor.diagnostics()
    }

    /// @brief Gives the evidence of the executor.
    ///
    /// @return The evidence.
    fn evidence(&self) -> Evidence<'_> {
        self.executor.evidence()
    }

    /// @brief Changes the deadline of the executor.
    ///
    /// @param timeout The deadline.
    fn set_timeout(&mut self, timeout: Duration) {
        self.executor.set_timeout(timeout);
    }

    /// @brief Asks the executor for the comparisons.
    ///
    /// @param wanted Whether they are wanted.
    fn log_comparisons(&mut self, wanted: bool) {
        self.executor.log_comparisons(wanted);
    }

    /// @brief Gives the comparisons of the executor.
    ///
    /// @return What it says.
    fn comparisons(&self) -> &ComparisonLog {
        self.executor.comparisons()
    }
}

impl<E: Mortal> Candidate for Retrying<E> {
    /// @brief Runs an input, after starting the target if it is dead.
    ///
    /// @param input The input.
    ///
    /// @param\[out\] trace Receives what the executor gives.
    ///
    /// @return What the executor gives, or [`Attempt::Suspicious`] if it failed
    /// with this input.
    ///
    /// @retval `Err(SessionError::Restarts { .. })` The target cannot be started.
    fn attempt(&mut self, input: &[u8], trace: &mut Trace<Raw>) -> Result<Attempt, SessionError> {
        self.revive()?;
        let attempt = self.executor.attempt(input, trace);
        Ok(attempt.unwrap_or_else(Attempt::Suspicious))
    }

    /// @brief Asks the executor.
    ///
    /// @return What it knows about the guards.
    fn guards(&self) -> Option<TargetGuards> {
        self.executor.guards()
    }

    /// @brief Asks the executor.
    ///
    /// @return Whether its last search left nothing.
    fn is_quiet(&self) -> bool {
        self.executor.is_quiet()
    }

    /// @brief Asks the executor.
    ///
    /// @return What it gives.
    fn stop(&mut self) -> Option<bool> {
        self.executor.stop()
    }
}

/// @brief What a [`Confirming`] executor did besides its executions.
#[derive(Debug, Default)]
pub struct Tally {
    /// @brief Inputs that were run in the clean executor too.
    pub confirmations: u64,
    /// @brief Those of them with which the target ended or broke the protocol.
    pub suspicious: u64,
    /// @brief What the target did the last time.
    pub last_suspicion: Option<SessionError>,
    /// @brief Executions after which some process could not be ended.
    pub incomplete_sweeps: u64,
    /// @brief Whether something was left after the last one.
    pub left_behind: bool,
}

/// @brief Why the clean executor has to run an input.
#[derive(Debug, Clone, Copy)]
enum Doubt {
    /// @brief It was running at the deadline.
    Deadline,
    /// @brief A process of the target died with it.
    Died(Signal),
    /// @brief A process of the target went over a limit with it. Inputs before it
    /// can have written most of the file, so this one may use little.
    Limit,
    /// @brief A process of the target died before it could take it.
    DiedBefore(Signal),
    /// @brief Nothing is known about it.
    Unknown,
}

/// @brief Runs inputs in a fast executor, and asks a clean one before a crash or a
/// timeout is believed.
///
/// | The fast one says | The clean one says | The execution |
/// | --- | --- | --- |
/// | completed | is not asked | completed |
/// | crashed, from a new process | is not asked | crashed |
/// | crashed | crashed, by any signal | crashed, as the clean one says |
/// | crashed | anything else | that, and [`Standing::NotReproduced`] |
/// | timed out | ended | that, and [`Standing::Slow`] |
/// | timed out | timed out | timed out |
/// | that a process had died before | anything | that, and [`Standing::NotReproduced`] |
/// | reached a limit, from a new process | is not asked | that |
/// | reached a limit | anything | that |
/// | nothing, the target ended | anything | that |
///
/// Whenever the clean one is asked, the trace, the diagnostics and the comparisons
/// are its own. It has the longer deadline of [`hang_timeout`].
///
/// @tparam F The fast one: a [`Candidate`].
///
/// @tparam C The clean one, usually a [`ForkExec`]. It has a map of the same
/// length.
#[derive(Debug)]
pub struct Confirming<F, C> {
    /// @brief The fast one.
    fast: F,
    /// @brief The clean one.
    clean: C,
    /// @brief The deadline of the fast one.
    timeout: Duration,
    /// @brief The deadline of the clean one, if somebody chose it.
    hang: Option<Duration>,
    /// @brief Whether the last execution is the one of the clean one.
    confirmed: bool,
    /// @brief The counts.
    tally: Tally,
}

impl<F: Candidate, C: Candidate> Confirming<F, C> {
    /// @brief Puts two executors of the same target together.
    ///
    /// @param fast The fast one.
    ///
    /// @param clean The clean one.
    ///
    /// @param timeout The deadline of an execution, for the fast one.
    ///
    /// @param hang The deadline of the clean one, or `None` for the one that
    /// [`hang_timeout`] gives.
    ///
    /// @return The executor.
    pub fn new(fast: F, clean: C, timeout: Duration, hang: Option<Duration>) -> Self {
        let mut confirming = Self {
            fast,
            clean,
            timeout,
            hang,
            confirmed: false,
            tally: Tally::default(),
        };
        confirming.set_deadlines(timeout);
        confirming
    }

    /// @brief Gives the fast executor, to ask it about its target.
    ///
    /// @return The executor.
    pub const fn fast(&self) -> &F {
        &self.fast
    }

    /// @brief Gives the deadline of an execution.
    ///
    /// @return The last one that was set.
    pub const fn timeout(&self) -> Duration {
        self.timeout
    }

    /// @brief Ends what the fast executor keeps alive, and counts what cannot be
    /// ended. The next input starts it again.
    pub fn stop(&mut self) {
        if let Some(quiet) = self.fast.stop() {
            self.count_sweep(quiet);
        }
    }

    /// @brief Gives the counts.
    ///
    /// @return Those of all the executions until now.
    #[must_use]
    pub const fn tally(&self) -> &Tally {
        &self.tally
    }

    /// @brief Ends the executor. What the fast one keeps alive is killed.
    ///
    /// @return The counts.
    pub fn into_tally(self) -> Tally {
        self.tally
    }

    /// @brief Tells what is known about the guards of the target.
    ///
    /// @return What both executors saw. `None` without coverage.
    #[must_use]
    pub fn guards(&self) -> Option<TargetGuards> {
        let clean = self.clean.guards();
        self.fast
            .guards()
            .map(|fast| clean.map_or(fast, |clean| fast.joined(clean)))
    }

    /// @brief Sets both deadlines.
    ///
    /// @param timeout The one of the fast executor.
    fn set_deadlines(&mut self, timeout: Duration) {
        self.timeout = timeout;
        self.fast.set_timeout(timeout);
        self.clean.set_timeout(hang_timeout(timeout, self.hang));
    }

    /// @brief Counts what an execution left.
    ///
    /// @param quiet Whether nothing was.
    fn count_sweep(&mut self, quiet: bool) {
        self.tally.left_behind = !quiet;
        if !quiet {
            self.tally.incomplete_sweeps = self.tally.incomplete_sweeps.saturating_add(1);
        }
    }

    /// @brief Looks at an attempt of the fast executor.
    ///
    /// @param attempt What it said.
    ///
    /// @return Why the clean one has to be asked.
    ///
    /// @retval `Err(_)` It does not have to be. It is not an error: this is the
    /// execution.
    fn doubt(&mut self, attempt: Attempt) -> Result<Doubt, Execution> {
        match attempt {
            Attempt::Clean(execution) | Attempt::Claimed(execution)
                if execution.verdict == Verdict::TimedOut =>
            {
                Ok(Doubt::Deadline)
            }
            Attempt::Claimed(Execution {
                verdict: Verdict::Crashed { signal },
                ..
            }) => Ok(Doubt::Died(signal)),
            Attempt::Claimed(Execution {
                verdict: Verdict::LimitReached { .. },
                ..
            }) => Ok(Doubt::Limit),
            Attempt::Clean(execution) | Attempt::Claimed(execution) => Err(execution),
            Attempt::Late(signal) => Ok(Doubt::DiedBefore(signal)),
            Attempt::Suspicious(error) => {
                self.tally.suspicious = self.tally.suspicious.saturating_add(1);
                self.tally.last_suspicion = Some(error);
                Ok(Doubt::Unknown)
            }
        }
    }
}

impl<F, C> Executor for Confirming<F, C>
where
    F: Candidate,
    C: Candidate,
    SessionError: From<F::Error> + From<C::Error>,
{
    type Error = SessionError;

    /// @brief Asks the fast executor.
    ///
    /// @return How many positions it reports.
    fn map_len(&self) -> usize {
        self.fast.map_len()
    }

    /// @brief Runs an input, and once more if there is a doubt.
    ///
    /// @param input The input.
    ///
    /// @param\[out\] trace Receives what the one that is believed gives.
    ///
    /// @return The verdict and the time of the one that is believed, and what the
    /// other one saw.
    ///
    /// @retval `Err(_)` One of them cannot run the target any more.
    fn run(&mut self, input: &[u8], trace: &mut Trace<Raw>) -> Result<Execution, SessionError> {
        self.confirmed = false;
        let attempt = self.fast.attempt(input, trace)?;
        let doubt = match self.doubt(attempt) {
            Ok(doubt) => doubt,
            Err(execution) => {
                self.count_sweep(self.fast.is_quiet());
                return Ok(execution);
            }
        };
        self.confirmed = true;
        self.tally.confirmations = self.tally.confirmations.saturating_add(1);
        let mut execution = self.clean.run(input, trace)?;
        // Its search also finds what the fast one could not end.
        self.count_sweep(self.clean.is_quiet());
        let verdict = execution.verdict;
        execution.standing = match doubt {
            Doubt::Deadline if verdict != Verdict::TimedOut => Standing::Slow,
            Doubt::Died(signal) if !matches!(verdict, Verdict::Crashed { .. }) => {
                Standing::NotReproduced { signal }
            }
            Doubt::DiedBefore(signal) => Standing::NotReproduced { signal },
            Doubt::Deadline | Doubt::Died(_) | Doubt::Limit | Doubt::Unknown => Standing::Firm,
        };
        Ok(execution)
    }

    /// @brief Gives what the target wrote to its standard error.
    ///
    /// @return The bytes of the execution that is believed.
    fn diagnostics(&self) -> &[u8] {
        if self.confirmed {
            self.clean.diagnostics()
        } else {
            self.fast.diagnostics()
        }
    }

    /// @brief Gives what the fast executor knows about the process that died.
    ///
    /// @return The evidence.
    fn evidence(&self) -> Evidence<'_> {
        self.fast.evidence()
    }

    /// @brief Changes the deadline of the fast executor, and with it the one of the
    /// clean one, unless somebody chose that.
    ///
    /// @param timeout The deadline.
    fn set_timeout(&mut self, timeout: Duration) {
        self.set_deadlines(timeout);
    }

    /// @brief Asks both executors for the comparisons.
    ///
    /// @param wanted Whether they are wanted.
    fn log_comparisons(&mut self, wanted: bool) {
        self.fast.log_comparisons(wanted);
        self.clean.log_comparisons(wanted);
    }

    /// @brief Gives the counts that a campaign keeps when it is cut.
    ///
    /// @return They.
    fn doubts(&self) -> Doubts {
        Doubts {
            confirmations: self.tally.confirmations,
            suspicious: self.tally.suspicious,
            incomplete_sweeps: self.tally.incomplete_sweeps,
        }
    }

    /// @brief Goes on with the counts of an executor before this one.
    ///
    /// @param doubts What it counted.
    fn resume_from(&mut self, doubts: Doubts) {
        self.tally.confirmations = doubts.confirmations;
        self.tally.suspicious = doubts.suspicious;
        self.tally.incomplete_sweeps = doubts.incomplete_sweeps;
    }

    /// @brief Gives what the target compared.
    ///
    /// @return The comparisons of the execution that is believed.
    fn comparisons(&self) -> &ComparisonLog {
        if self.confirmed {
            self.clean.comparisons()
        } else {
            self.fast.comparisons()
        }
    }
}

#[cfg(test)]
mod tests;
