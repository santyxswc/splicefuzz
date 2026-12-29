/*
 * @file target.rs
 * @brief An executor whose verdict and coverage come from a description.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

//! @brief An executor whose verdict and coverage come from a description.

use std::time::Duration;

use splicefuzz_core::coverage::{Raw, Trace};
use splicefuzz_core::{Resource, Signal, Verdict};
use splicefuzz_engine::{ComparisonLog, Evidence, Execution, Executor, Standing};

use crate::{Calls, Injected, ManualClock};

/// @brief One row of the table of a [`SyntheticTarget`].
#[derive(Debug, Clone, Copy)]
struct Rule {
    /// @brief Tells whether the row is about an input. A function pointer
    /// captures nothing, so it cannot remember earlier inputs.
    condition: fn(&[u8]) -> bool,
    /// @brief How the execution ends if it is.
    verdict: Verdict,
    /// @brief What the executor says about the verdict.
    standing: Standing,
}

/// @brief Most inputs that a [`SyntheticTarget`] remembers for its evidence.
const REMEMBERED: usize = 3;

/// @brief Something in a [`SyntheticTarget`] that has positions of the map.
#[derive(Debug, Clone)]
enum Probe {
    /// @brief Compares the input with a word, one byte after the other.
    Stages {
        /// @brief The word.
        word: Vec<u8>,
        /// @brief What kills the target if the input starts with all of it.
        signal: Signal,
    },
    /// @brief A loop that turns once for each of these bytes in the input.
    Loop(u8),
    /// @brief Positions of which every other call reaches the ones that the
    /// call before did not.
    Flicker(usize),
}

impl Probe {
    /// @brief Counts the positions that it has.
    ///
    /// @return How many there are.
    fn positions(&self) -> usize {
        match self {
            // The one of no byte is reached always.
            Self::Stages { word, .. } => word.len() + 1,
            Self::Loop(_) => 1,
            Self::Flicker(positions) => *positions,
        }
    }

    /// @brief Counts what an execution reaches.
    ///
    /// @param input The input.
    ///
    /// @param call The number of the execution.
    ///
    /// @param\[out\] counts Its positions, which are zero.
    fn count(&self, input: &[u8], call: u64, counts: &mut [u8]) {
        match self {
            Self::Stages { word, .. } => {
                let equal = word.iter().zip(input).take_while(|(a, b)| a == b).count();
                counts[..=equal].fill(1);
            }
            Self::Loop(byte) => {
                let turn = |turns: u8, found| turns.saturating_add(u8::from(found == byte));
                counts[0] = input.iter().fold(0, turn);
            }
            Self::Flicker(_) => {
                let skipped = usize::from(call.is_multiple_of(2));
                counts
                    .iter_mut()
                    .skip(skipped)
                    .step_by(2)
                    .for_each(|count| *count = 1);
            }
        }
    }
}

/// @brief What a [`SyntheticTarget`] does with one input.
#[derive(Debug, Clone)]
struct Answer {
    /// @brief The input.
    input: Vec<u8>,
    /// @brief How the execution ends.
    verdict: Verdict,
    /// @brief What the target writes.
    diagnostics: Vec<u8>,
}

/// @brief A target that is a table: the first condition that an input satisfies
/// decides the verdict.
///
/// An input that satisfies none completes with exit code 0. The diagnostics are
/// a text that names the number of the call and the verdict, or nothing if the
/// target completed.
///
/// [`SyntheticTarget::answers`] says what happens with one exact input, and its
/// diagnostics. It comes before every condition.
///
/// **It has no coverage** unless [`SyntheticTarget::stages`],
/// [`SyntheticTarget::loops`] or [`SyntheticTarget::flickers`] gives it
/// positions. They come one after the other in the map, in the order of the
/// calls.
///
/// @example
///
/// ```
/// use splicefuzz_core::Verdict;
/// use splicefuzz_core::coverage::Trace;
/// use splicefuzz_engine::Executor as _;
/// use splicefuzz_synthetic::SyntheticTarget;
///
/// let mut target = SyntheticTarget::new()
///     .crashes(6, |input| input.starts_with(b"!"))
///     .times_out(|input| input.is_empty())
///     .loops(b'?');
/// let mut trace = Trace::new();
/// assert!(matches!(target.run(b"!", &mut trace)?.verdict, Verdict::Crashed { .. }));
/// assert_eq!(target.run(b"", &mut trace)?.verdict, Verdict::TimedOut);
/// assert_eq!(target.run(b"?", &mut trace)?.verdict, Verdict::Completed { exit_code: 0 });
/// assert_eq!(trace.counts(), [1]);
/// assert_eq!(target.calls(), 3);
/// # Ok::<(), splicefuzz_synthetic::Injected>(())
/// ```
#[derive(Debug, Clone, Default)]
pub struct SyntheticTarget {
    /// @brief The table.
    rules: Vec<Rule>,
    /// @brief The inputs with an answer of their own.
    answers: Vec<Answer>,
    /// @brief What has positions of the map, in their order.
    probes: Vec<Probe>,
    /// @brief The calls so far.
    calls: Calls,
    /// @brief The clock that an execution advances, and by how much.
    time: Option<(ManualClock, Duration)>,
    /// @brief The clock that a timeout advances, and by how much.
    deadline: Option<(ManualClock, Duration)>,
    /// @brief Most bytes of diagnostics that are kept, if there is a limit.
    capacity: Option<usize>,
    /// @brief What the last execution left.
    diagnostics: Vec<u8>,
    /// @brief What the process that died had left, if the last execution did not
    /// repeat it.
    lost: Vec<u8>,
    /// @brief The last inputs before the last execution.
    earlier: Vec<Vec<u8>>,
    /// @brief The input of the last execution.
    current: Option<Vec<u8>>,
    /// @brief The deadlines that it was given, in order.
    timeouts: Vec<Duration>,
    /// @brief Says what an input makes it compare, if it can tell.
    compares: Option<fn(&[u8]) -> ComparisonLog>,
    /// @brief Whether the comparisons are wanted.
    armed: bool,
    /// @brief The numbers of the calls in which they were.
    armed_calls: Vec<u64>,
    /// @brief Those of the last execution.
    log: Option<ComparisonLog>,
}

impl SyntheticTarget {
    /// @brief Creates a target that completes for every input.
    ///
    /// @return The target.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// @brief Adds a condition with which the target crashes.
    ///
    /// @param signal Number of the signal that kills it.
    ///
    /// @param condition Tells whether an input makes it crash.
    ///
    /// @return The target with one more row.
    ///
    /// # Panics
    ///
    /// `signal` is not from 1 to 64.
    #[must_use]
    pub fn crashes(self, signal: u8, condition: fn(&[u8]) -> bool) -> Self {
        let signal = Signal::new(signal).expect("a signal is a number from 1 to 64");
        self.rule(condition, Verdict::Crashed { signal })
    }

    /// @brief Adds a condition with which the target times out.
    ///
    /// @param condition Tells whether an input makes it hang.
    ///
    /// @return The target with one more row.
    #[must_use]
    pub fn times_out(self, condition: fn(&[u8]) -> bool) -> Self {
        self.rule(condition, Verdict::TimedOut)
    }

    /// @brief Adds a condition with which the target ends because it went over the
    /// limit on the size of a file.
    ///
    /// @param condition Tells whether an input makes it write too much.
    ///
    /// @return The target with one more row.
    #[must_use]
    pub fn goes_over(self, condition: fn(&[u8]) -> bool) -> Self {
        let resource = Resource::FileSize;
        self.rule(condition, Verdict::LimitReached { resource })
    }

    /// @brief Adds a condition with which the executor sees a crash that a new
    /// process does not repeat. The input completes.
    ///
    /// @param signal Number of the signal.
    ///
    /// @param condition Tells whether it happens with an input.
    ///
    /// @return The target with one more row.
    ///
    /// # Panics
    ///
    /// `signal` is not from 1 to 64.
    #[must_use]
    pub fn doubts(self, signal: u8, condition: fn(&[u8]) -> bool) -> Self {
        let signal = Signal::new(signal).expect("a signal is a number from 1 to 64");
        self.doubted(condition, Verdict::Completed { exit_code: 0 }, signal)
    }

    /// @brief Adds a condition with which the executor sees a crash, and a new
    /// process does something else that is a finding.
    ///
    /// @param condition Tells whether it happens with an input.
    ///
    /// @param verdict What the new process does.
    ///
    /// @param signal The signal of the first one.
    ///
    /// @return The target with one more row.
    #[must_use]
    pub fn doubted(
        mut self,
        condition: fn(&[u8]) -> bool,
        verdict: Verdict,
        signal: Signal,
    ) -> Self {
        self.rules.push(Rule {
            condition,
            verdict,
            standing: Standing::NotReproduced { signal },
        });
        self
    }

    /// @brief Adds a condition with which the target ends after its deadline and
    /// before the longer one.
    ///
    /// @param condition Tells whether an input makes it slow.
    ///
    /// @param verdict How it ends.
    ///
    /// @return The target with one more row.
    #[must_use]
    pub fn delays(mut self, condition: fn(&[u8]) -> bool, verdict: Verdict) -> Self {
        self.rules.push(Rule {
            condition,
            verdict,
            standing: Standing::Slow,
        });
        self
    }

    /// @brief Adds a condition with which the target completes.
    ///
    /// @param exit_code The code.
    ///
    /// @param condition Tells whether an input makes it exit with it.
    ///
    /// @return The target with one more row.
    #[must_use]
    pub fn completes(self, exit_code: u8, condition: fn(&[u8]) -> bool) -> Self {
        self.rule(condition, Verdict::Completed { exit_code })
    }

    /// @brief Says what the target does with one input.
    ///
    /// @param input The input.
    ///
    /// @param verdict How the execution ends.
    ///
    /// @param diagnostics What the target writes.
    ///
    /// @return The target with one more answer.
    #[must_use]
    pub fn answers(
        mut self,
        input: impl Into<Vec<u8>>,
        verdict: Verdict,
        diagnostics: impl Into<Vec<u8>>,
    ) -> Self {
        self.answers.push(Answer {
            input: input.into(),
            verdict,
            diagnostics: diagnostics.into(),
        });
        self
    }

    /// @brief Adds a word that the input has to start with, and that is compared
    /// byte by byte.
    ///
    /// Its position `k` is reached if the first `k` bytes are right, so there is
    /// one more than bytes. If all are right the target crashes, before any
    /// condition is looked at.
    ///
    /// @param signal Number of the signal that kills it.
    ///
    /// @param word The word.
    ///
    /// @return The target with these positions.
    ///
    /// # Panics
    ///
    /// `signal` is not from 1 to 64.
    #[must_use]
    pub fn stages(mut self, signal: u8, word: impl Into<Vec<u8>>) -> Self {
        let signal = Signal::new(signal).expect("a signal is a number from 1 to 64");
        let word = word.into();
        self.probes.push(Probe::Stages { word, signal });
        self
    }

    /// @brief Adds a loop, which is one position with its number of turns.
    ///
    /// @param byte It turns once for each of these bytes. The count stays at 255
    /// if there are more.
    ///
    /// @return The target with this position.
    #[must_use]
    pub fn loops(mut self, byte: u8) -> Self {
        self.probes.push(Probe::Loop(byte));
        self
    }

    /// @brief Adds positions that depend on the call and not on the input.
    ///
    /// @param positions How many. An odd call reaches the first, the third and
    /// so on, and an even one the others.
    ///
    /// @return The target with these positions.
    #[must_use]
    pub fn flickers(mut self, positions: usize) -> Self {
        self.probes.push(Probe::Flicker(positions));
        self
    }

    /// @brief Makes it tell what it compares, when it is asked.
    ///
    /// @param log Gives the comparisons of an input.
    ///
    /// @return The target.
    #[must_use]
    pub fn compares(mut self, log: fn(&[u8]) -> ComparisonLog) -> Self {
        self.compares = Some(log);
        self.log = Some(ComparisonLog::NotAsked);
        self
    }

    /// @brief Lists the calls in which the comparisons were wanted.
    ///
    /// @return Their numbers, from 1.
    #[must_use]
    pub fn armed_calls(&self) -> &[u64] {
        &self.armed_calls
    }

    /// @brief Limits the diagnostics, as an executor does.
    ///
    /// @param capacity Most bytes that are kept.
    ///
    /// @return The target.
    #[must_use]
    pub fn keeps(mut self, capacity: usize) -> Self {
        self.capacity = Some(capacity);
        self
    }

    /// @brief Makes each timeout take time.
    ///
    /// @param clock The clock that it advances.
    ///
    /// @param deadline How long an execution that times out takes.
    ///
    /// @return The target.
    #[must_use]
    pub fn waits(mut self, clock: &ManualClock, deadline: Duration) -> Self {
        self.deadline = Some((clock.clone(), deadline));
        self
    }

    /// @brief Makes one call fail, as if the target could not be started.
    ///
    /// @param call Its number, from 1.
    ///
    /// @return The target.
    #[must_use]
    pub fn fails_at(mut self, call: u64) -> Self {
        self.calls.failing = Some(call);
        self
    }

    /// @brief Makes the target count its executions from a later one, as if another process
    /// had run the ones before.
    ///
    /// @param calls How many there were.
    ///
    /// @return The target.
    #[must_use]
    pub fn after(mut self, calls: u64) -> Self {
        self.calls.count = calls;
        self
    }

    /// @brief Makes each execution take time.
    ///
    /// @param clock The clock that it advances.
    ///
    /// @param each How long each one takes.
    ///
    /// @return The target.
    #[must_use]
    pub fn takes(mut self, clock: &ManualClock, each: Duration) -> Self {
        self.time = Some((clock.clone(), each));
        self
    }

    /// @brief Counts the calls, with the one that failed.
    ///
    /// @return How many there were.
    #[must_use]
    pub fn calls(&self) -> u64 {
        self.calls.count
    }

    /// @brief Gives the deadlines that it was told to have.
    ///
    /// @return Every one, in order.
    #[must_use]
    pub fn timeouts(&self) -> &[Duration] {
        &self.timeouts
    }

    /// @brief Finds the signal of the first word that an input starts with.
    ///
    /// @param input The input.
    ///
    /// @return The crash, if there is such a word.
    fn solved(&self, input: &[u8]) -> Option<Verdict> {
        self.probes.iter().find_map(|probe| match probe {
            Probe::Stages { word, signal } if input.starts_with(word) => {
                Some(Verdict::Crashed { signal: *signal })
            }
            _ => None,
        })
    }

    /// @brief Adds a row.
    ///
    /// @param condition Tells whether the row is about an input.
    ///
    /// @param verdict How the execution ends if it is.
    ///
    /// @return The target with one more row.
    fn rule(mut self, condition: fn(&[u8]) -> bool, verdict: Verdict) -> Self {
        self.rules.push(Rule {
            condition,
            verdict,
            standing: Standing::Firm,
        });
        self
    }
}

impl Executor for SyntheticTarget {
    type Error = Injected;

    /// @brief Counts the positions that it was given.
    ///
    /// @return How many there are.
    fn map_len(&self) -> usize {
        self.probes.iter().map(Probe::positions).sum()
    }

    /// @brief Looks the input up in the table.
    ///
    /// @param input The input.
    ///
    /// @param\[out\] trace Receives what each position counts, whatever the
    /// verdict is.
    ///
    /// @return The verdict, and the time that was set for an execution and for a
    /// timeout.
    ///
    /// @retval `Err(Injected)` It is the call that has to fail.
    fn run(&mut self, input: &[u8], trace: &mut Trace<Raw>) -> Result<Execution, Injected> {
        self.diagnostics.clear();
        trace.reset(self.map_len());
        self.lost.clear();
        if let Some(last) = self.current.replace(input.to_vec()) {
            self.earlier.push(last);
            let old = self.earlier.len().saturating_sub(REMEMBERED);
            self.earlier.drain(..old);
        }
        self.calls.next()?;
        if self.armed {
            self.armed_calls.push(self.calls.count);
        }
        if let Some(compares) = self.compares {
            self.log = Some(if self.armed {
                compares(input)
            } else {
                ComparisonLog::NotAsked
            });
        }
        let mut rest = trace.counts_mut();
        for probe in &self.probes {
            let (counts, others) = rest.split_at_mut(probe.positions());
            probe.count(input, self.calls.count, counts);
            rest = others;
        }
        let mut standing = Standing::Firm;
        let verdict = if let Some(answer) = self.answers.iter().find(|row| row.input == input) {
            self.diagnostics.extend_from_slice(&answer.diagnostics);
            answer.verdict
        } else {
            let rule = self.rules.iter().find(|rule| (rule.condition)(input));
            let verdict = self.solved(input).unwrap_or_else(|| {
                let completed = (Verdict::Completed { exit_code: 0 }, Standing::Firm);
                let (verdict, about) = rule.map_or(completed, |rule| (rule.verdict, rule.standing));
                standing = about;
                verdict
            });
            if let Standing::NotReproduced { signal } = standing {
                let call = self.calls.count;
                self.lost = format!("call {call}: died by {}", signal.number()).into_bytes();
            }
            if verdict.is_finding() {
                self.diagnostics = format!("call {}: {verdict:?}", self.calls.count).into_bytes();
            }
            verdict
        };
        if let Some(capacity) = self.capacity {
            self.diagnostics.truncate(capacity);
        }
        let times = [
            self.time.as_ref(),
            self.deadline
                .as_ref()
                .filter(|_| verdict == Verdict::TimedOut),
        ];
        let mut elapsed = Duration::ZERO;
        for (clock, time) in times.into_iter().flatten() {
            clock.advance(*time);
            elapsed += *time;
        }
        Ok(Execution {
            verdict,
            elapsed,
            standing,
        })
    }

    /// @brief Gives the text about the last execution.
    ///
    /// @return The text.
    fn diagnostics(&self) -> &[u8] {
        &self.diagnostics
    }

    /// @brief Gives a text about the process that died, and the last inputs.
    ///
    /// @return The evidence.
    fn evidence(&self) -> Evidence<'_> {
        Evidence {
            diagnostics: &self.lost,
            earlier: &self.earlier,
        }
    }

    /// @brief Remembers whether the comparisons are wanted.
    ///
    /// @param wanted Whether they are.
    fn log_comparisons(&mut self, wanted: bool) {
        self.armed = wanted;
    }

    /// @brief Gives the comparisons of the last execution.
    ///
    /// @return They, or [`ComparisonLog::Unsupported`] without
    /// [`SyntheticTarget::compares`].
    fn comparisons(&self) -> &ComparisonLog {
        self.log.as_ref().unwrap_or(&ComparisonLog::Unsupported)
    }

    /// @brief Remembers the deadline.
    ///
    /// @param timeout The deadline.
    fn set_timeout(&mut self, timeout: Duration) {
        self.timeouts.push(timeout);
    }
}
