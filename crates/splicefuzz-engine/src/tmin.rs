/*
 * @file tmin.rs
 * @brief The use case that makes an input smaller and keeps what matters of it.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.7.0
 * @copyright Apache-2.0
 */

//! @brief The use case that makes an input smaller and keeps what matters of it.
//!
//! What matters is decided by an [`Oracle`]. "It still crashes" is a bad one: while an
//! input shrinks it easily starts to show another bug, and whoever gets the result looks
//! for the wrong one. [`SameSignature`] asks for the same signature.
//!
//! Removing blocks from large to small is what `afl-tmin` does, and so is replacing what
//! cannot be removed with zeros in ASCII. The order and the sizes are the ones of the
//! trimming of a campaign.

use alloc::vec::Vec;
use core::fmt;
use core::num::NonZeroU32;
use core::ops::Range;

use splicefuzz_core::Verdict;
use splicefuzz_core::coverage::{Raw, Trace};
use splicefuzz_core::mutation::MutationOp;
use splicefuzz_triage::{Cause, Limits, Signature, SignaturePolicy};

use crate::Executor;
use crate::blocks::Blocks;
use crate::repro::observe;

/// @brief What a byte that does not matter is replaced with. It can be seen in a
/// terminal, and it means little in most formats.
const NEUTRAL: u8 = b'0';

/// @brief What an oracle can see of a run.
#[derive(Debug, Clone, Copy)]
pub struct Run<'a> {
    /// @brief How it ended.
    pub verdict: Verdict,
    /// @brief What ended it, or `None` if the target completed or went over a limit.
    pub cause: Option<Cause<'a>>,
    /// @brief What it reached. It is empty if the executor knows nothing about
    /// coverage.
    pub trace: &'a Trace<Raw>,
}

/// @brief Decides whether a smaller input still shows what matters.
///
/// The original input is run several times. The first run says what is kept, and the
/// others whether that is always so. Then every smaller input is judged against it.
pub trait Oracle {
    /// @brief What is kept.
    type Kept;

    /// @brief Takes from the first run of the original input what is to be kept.
    ///
    /// @param run The run.
    ///
    /// @return What is kept, or `None` if there is nothing in it that this oracle
    /// keeps.
    fn learn(&self, run: &Run<'_>) -> Option<Self::Kept>;

    /// @brief Compares another run of the original input with what is kept.
    ///
    /// @param\[in,out\] kept What is kept. It can become less exact.
    ///
    /// @param run The run.
    ///
    /// @return Whether the input does the same each time, as far as this oracle needs
    /// it.
    fn check(&self, kept: &mut Self::Kept, run: &Run<'_>) -> bool;

    /// @brief Judges a smaller input.
    ///
    /// @param kept What is kept.
    ///
    /// @param run The run.
    ///
    /// @return Whether it shows the same.
    fn holds(&self, kept: &Self::Kept, run: &Run<'_>) -> bool;
}

/// @brief Keeps the signature of a crash or of a hang.
///
/// @warning It is as exact as the signature. Of a crash without a report only the signal
/// is known, so any other crash with that signal is the same, and so is any hang.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SameSignature(pub SignaturePolicy);

impl Oracle for SameSignature {
    type Kept = Signature;

    /// @brief Signs what ended the run.
    ///
    /// @param run The run.
    ///
    /// @return The signature, or `None` if the target completed or went over a limit
    /// of the fuzzer, which is no bug.
    fn learn(&self, run: &Run<'_>) -> Option<Signature> {
        run.cause.map(|cause| self.0.sign(cause))
    }

    /// @brief Compares the signatures.
    ///
    /// @param kept The one of the first run.
    ///
    /// @param run The run.
    ///
    /// @return Whether they are equal.
    fn check(&self, kept: &mut Signature, run: &Run<'_>) -> bool {
        self.holds(kept, run)
    }

    /// @brief Compares the signatures.
    ///
    /// @param kept The one of the original input.
    ///
    /// @param run The run.
    ///
    /// @return Whether all their parts are equal, and not only their hashes.
    fn holds(&self, kept: &Signature, run: &Run<'_>) -> bool {
        self.learn(run).as_ref() == Some(kept)
    }
}

/// @brief The positions that an input reaches.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct KeptPositions {
    /// @brief The ones that all its runs reached, in order.
    pub always: Vec<usize>,
    /// @brief The ones that only some of them did, in order. They do not count.
    pub sometimes: Vec<usize>,
}

/// @brief Keeps the set of positions that an input reaches. How often it passes through
/// each one does not count, because a shorter input goes through a loop fewer times.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SameEdges;

impl SameEdges {
    /// @brief Lists the positions that a run reached.
    ///
    /// @param run The run.
    ///
    /// @return They, in order. `None` if the target did not complete.
    fn reached<'a>(run: &Run<'a>) -> Option<impl Iterator<Item = usize> + use<'a>> {
        let counts = run.trace.counts().iter().enumerate();
        matches!(run.verdict, Verdict::Completed { .. })
            .then(|| counts.filter(|(_, count)| **count != 0).map(|(at, _)| at))
    }
}

impl Oracle for SameEdges {
    type Kept = KeptPositions;

    /// @brief Takes the positions of the first run.
    ///
    /// @param run The run.
    ///
    /// @return They, or `None` if the target did not complete or reached nothing.
    fn learn(&self, run: &Run<'_>) -> Option<KeptPositions> {
        let always: Vec<usize> = Self::reached(run)?.collect();
        (!always.is_empty()).then(|| KeptPositions {
            always,
            sometimes: Vec::new(),
        })
    }

    /// @brief Finds the positions that are not reached each time.
    ///
    /// @param kept The positions of the runs before.
    ///
    /// @param run The run.
    ///
    /// @return Whether the target completed again, and something is reached each time.
    fn check(&self, kept: &mut KeptPositions, run: &Run<'_>) -> bool {
        let Some(reached) = Self::reached(run) else {
            return false;
        };
        let reached: Vec<usize> = reached.collect();
        let is_in = |list: &[usize], at: &usize| list.binary_search(at).is_ok();
        let new = reached.iter().filter(|at| !is_in(&kept.always, at));
        kept.sometimes.extend(new);
        let gone = kept.always.iter().filter(|at| !is_in(&reached, at));
        kept.sometimes.extend(gone);
        kept.sometimes.sort_unstable();
        kept.sometimes.dedup();
        kept.always.retain(|at| is_in(&reached, at));
        !kept.always.is_empty()
    }

    /// @brief Compares the sets.
    ///
    /// @param kept The positions of the original input.
    ///
    /// @param run The run.
    ///
    /// @return Whether the target completed and reached the same ones, apart from the
    /// ones that the original input did not reach each time.
    fn holds(&self, kept: &KeptPositions, run: &Run<'_>) -> bool {
        Self::reached(run).is_some_and(|reached| {
            reached
                .filter(|at| kept.sometimes.binary_search(at).is_err())
                .eq(kept.always.iter().copied())
        })
    }
}

/// @brief How an input is made smaller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TminConfig {
    /// @brief How often the original input is run before anything is tried.
    pub checks: NonZeroU32,
    /// @brief Most smaller inputs that are run after that. It can be 0.
    pub budget: u64,
    /// @brief The same, if the original input does not let the target end in time. Each
    /// input that still does so costs a whole deadline.
    pub hang_budget: u64,
}

impl Default for TminConfig {
    /// @brief Three runs of the original input, and 10000 smaller ones, or 200 for a
    /// hang.
    ///
    /// Two runs already find an input that never does the same twice. A third one costs
    /// little, and finds three of four inputs that do something else half of the time.
    /// It proves nothing about one that seldom does.
    ///
    /// @return The values.
    fn default() -> Self {
        Self {
            checks: NonZeroU32::MIN.saturating_add(2),
            budget: 10_000,
            hang_budget: 200,
        }
    }
}

/// @brief Why it ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TminEnd {
    /// @brief No block and no byte can be removed alone, and none can be replaced: a
    /// whole round changed nothing.
    FixedPoint,
    /// @brief It ran as many inputs as it was allowed to.
    Budget,
}

/// @brief The smallest input that was found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Minimized<K> {
    /// @brief The input. It is never longer than the original one, it was run, and the
    /// oracle judged that run.
    pub bytes: Vec<u8>,
    /// @brief What was kept.
    pub kept: K,
    /// @brief How the original input ends the target.
    pub verdict: Verdict,
    /// @brief How often the original input was run.
    pub checks: u32,
    /// @brief How many smaller or simpler inputs were run.
    pub candidates: u64,
    /// @brief How many of them showed the same, each one made from the one before.
    pub accepted: u64,
    /// @brief How many of the others made the target crash or hang in another way. One
    /// that went over a limit is not among them.
    pub others: u64,
    /// @brief Why it ended.
    pub end: TminEnd,
}

/// @brief Why an input was not made smaller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TminError<E> {
    /// @brief An execution did not take place.
    Executor(E),
    /// @brief The original input does not show anything that the oracle keeps.
    Nothing {
        /// @brief How its first run ended.
        verdict: Verdict,
    },
    /// @brief The original input does not do the same each time.
    Unstable {
        /// @brief How its first run ended.
        first: Verdict,
        /// @brief Which run was not the same, counted from 1.
        run: u32,
        /// @brief How that one ended. It can be the same way with another report.
        verdict: Verdict,
    },
}

impl<E: fmt::Display> fmt::Display for TminError<E> {
    /// @brief Writes the reason. The error of the executor is the source.
    ///
    /// @param f Destination.
    ///
    /// @return The result of writing.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Executor(_) => f.write_str("the target could not be run"),
            Self::Nothing { .. } => f.write_str("the input does not show anything to keep"),
            Self::Unstable { run, .. } => {
                write!(f, "run {run} of the input was not like the first one")
            }
        }
    }
}

impl<E: core::error::Error + 'static> core::error::Error for TminError<E> {
    /// @brief Gives the error of the executor.
    ///
    /// @return `None` if the input is the reason.
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Executor(error) => Some(error),
            Self::Nothing { .. } | Self::Unstable { .. } => None,
        }
    }
}

/// @brief Makes an input smaller, and then easier to read, as long as an oracle says
/// that it shows the same.
///
/// 1. The original input is run several times. If it does not do the same each time,
///    nothing is tried: a smaller input would be judged by chance.
/// 2. The empty input is tried.
/// 3. In each round, blocks are removed, from half of the input down to single bytes.
///    Then what is left is replaced with the character `0`, all of it first, and then in
///    blocks of the same sizes. A round that changed something is followed by another
///    one.
///
/// The result depends only on the input, on the configuration and on what the target
/// does.
///
/// @param executor Runs the target. It should start a new process for each input.
///
/// @param input The original input.
///
/// @param oracle Decides what is kept.
///
/// @param config How often the target is run.
///
/// @return The result. It is the original input if nothing smaller shows the same.
///
/// @retval `Err(_)` Nothing was made smaller. After an error of the executor, what had
/// been found is lost.
///
/// @post What is returned was run, and was judged as every other one.
pub fn tmin<E: Executor, O: Oracle>(
    executor: &mut E,
    input: &[u8],
    oracle: &O,
    config: TminConfig,
) -> Result<Minimized<O::Kept>, TminError<E::Error>> {
    let mut trace = Trace::new();
    let (first, learned) = judge(executor, input, &mut trace, |run| oracle.learn(run))?;
    let mut kept = learned.ok_or(TminError::Nothing { verdict: first })?;
    for run in 2..=config.checks.get() {
        let (verdict, same) = judge(executor, input, &mut trace, |run| {
            oracle.check(&mut kept, run)
        })?;
        if !same {
            return Err(TminError::Unstable {
                first,
                run,
                verdict,
            });
        }
    }
    let mut shrinking = Shrinking {
        executor,
        oracle,
        trace,
        budget: if first == Verdict::TimedOut {
            config.hang_budget
        } else {
            config.budget
        },
        attempt: Vec::with_capacity(input.len()),
        best: Minimized {
            bytes: input.to_vec(),
            kept,
            verdict: first,
            checks: config.checks.get(),
            candidates: 0,
            accepted: 0,
            others: 0,
            end: TminEnd::FixedPoint,
        },
    };
    if shrinking.reduce()? == Tried::NoBudget {
        shrinking.best.end = TminEnd::Budget;
    }
    Ok(shrinking.best)
}

/// @brief Runs an input and asks something about the run.
///
/// @param executor Runs the target.
///
/// @param input The input.
///
/// @param trace Receives what it reached.
///
/// @param ask The question.
///
/// @return How the run ended, and the answer.
///
/// @retval `Err(_)` The execution did not take place.
fn judge<E: Executor, T>(
    executor: &mut E,
    input: &[u8],
    trace: &mut Trace<Raw>,
    ask: impl FnOnce(&Run<'_>) -> T,
) -> Result<(Verdict, T), TminError<E::Error>> {
    let (_, diagnosis) =
        observe(executor, input, &Limits::default(), trace).map_err(TminError::Executor)?;
    let answer = ask(&Run {
        verdict: diagnosis.verdict,
        cause: diagnosis.cause(),
        trace,
    });
    Ok((diagnosis.verdict, answer))
}

/// @brief What became of an attempt, or of several.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tried {
    /// @brief It shows the same, and is the best input now.
    Accepted,
    /// @brief It does not.
    Refused,
    /// @brief It was not run.
    NoBudget,
}

/// @brief An input that is being made smaller.
struct Shrinking<'a, E, O: Oracle> {
    /// @brief Runs the target.
    executor: &'a mut E,
    /// @brief Decides what is kept.
    oracle: &'a O,
    /// @brief What the last run reached.
    trace: Trace<Raw>,
    /// @brief Inputs that may still be run.
    budget: u64,
    /// @brief The next input to run.
    attempt: Vec<u8>,
    /// @brief The best one up to now, and the counts.
    best: Minimized<O::Kept>,
}

impl<E: Executor, O: Oracle> Shrinking<'_, E, O> {
    /// @brief Goes on until a round changes nothing.
    ///
    /// @return [`Tried::NoBudget`] if it had to stop before, and else
    /// [`Tried::Refused`].
    ///
    /// @retval `Err(_)` An execution did not take place.
    fn reduce(&mut self) -> Result<Tried, TminError<E::Error>> {
        if !self.best.bytes.is_empty() {
            self.attempt.clear();
            if self.run()? == Tried::NoBudget {
                return Ok(Tried::NoBudget);
            }
        }
        loop {
            let removed = self.remove()?;
            if removed == Tried::NoBudget {
                return Ok(removed);
            }
            let replaced = self.replace()?;
            if replaced == Tried::NoBudget {
                return Ok(replaced);
            }
            // What was replaced can make a removal possible, and the other way round.
            if (removed, replaced) == (Tried::Refused, Tried::Refused) {
                return Ok(Tried::Refused);
            }
        }
    }

    /// @brief Removes blocks, from large to small.
    ///
    /// @return [`Tried::Accepted`] if some block is gone.
    ///
    /// @retval `Err(_)` An execution did not take place.
    fn remove(&mut self) -> Result<Tried, TminError<E::Error>> {
        let mut result = Tried::Refused;
        let mut blocks = Blocks::new(self.best.bytes.len(), 1);
        while let Some(block) = blocks.next().as_ref().and_then(range) {
            self.attempt.clone_from(&self.best.bytes);
            self.attempt.drain(block);
            match self.run()? {
                Tried::Accepted => {
                    blocks.removed();
                    result = Tried::Accepted;
                }
                Tried::Refused => {}
                Tried::NoBudget => return Ok(Tried::NoBudget),
            }
        }
        Ok(result)
    }

    /// @brief Replaces bytes with [`NEUTRAL`], all of them first, and then in blocks from
    /// large to small.
    ///
    /// @return [`Tried::Accepted`] if some byte is another one now.
    ///
    /// @retval `Err(_)` An execution did not take place.
    fn replace(&mut self) -> Result<Tried, TminError<E::Error>> {
        let mut result = Tried::Refused;
        let len = self.best.bytes.len();
        let mut blocks = Blocks::new(len, 1);
        let mut next = Some(0..len);
        while let Some(block) = next {
            self.attempt.clone_from(&self.best.bytes);
            if let Some(bytes) = self.attempt.get_mut(block) {
                bytes.fill(NEUTRAL);
            }
            if self.attempt != self.best.bytes {
                match self.run()? {
                    Tried::Accepted => result = Tried::Accepted,
                    Tried::Refused => {}
                    Tried::NoBudget => return Ok(Tried::NoBudget),
                }
            }
            next = blocks.next().as_ref().and_then(range);
        }
        Ok(result)
    }

    /// @brief Runs the attempt, and takes it if it shows the same.
    ///
    /// @return What became of it.
    ///
    /// @retval `Err(_)` The execution did not take place.
    fn run(&mut self) -> Result<Tried, TminError<E::Error>> {
        let Some(left) = self.budget.checked_sub(1) else {
            return Ok(Tried::NoBudget);
        };
        self.budget = left;
        let (oracle, kept) = (self.oracle, &self.best.kept);
        let (verdict, holds) = judge(self.executor, &self.attempt, &mut self.trace, |run| {
            oracle.holds(kept, run)
        })?;
        let best = &mut self.best;
        best.candidates = best.candidates.saturating_add(1);
        if holds {
            best.accepted = best.accepted.saturating_add(1);
            core::mem::swap(&mut best.bytes, &mut self.attempt);
            return Ok(Tried::Accepted);
        }
        if verdict.is_finding() {
            best.others = best.others.saturating_add(1);
        }
        Ok(Tried::Refused)
    }
}

/// @brief Gives the bytes that an operation of [`Blocks`] is about.
///
/// @param block The operation.
///
/// @return Their places.
fn range(block: &MutationOp) -> Option<Range<usize>> {
    let MutationOp::Delete { offset, len } = block else {
        return None;
    };
    let start = usize::try_from(*offset).ok()?;
    let len = usize::try_from(len.get()).ok()?;
    Some(start..start.checked_add(len)?)
}
