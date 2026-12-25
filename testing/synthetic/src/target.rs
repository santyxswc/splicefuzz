/*
 * @file target.rs
 * @brief An executor whose verdict depends only on the input.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

//! @brief An executor whose verdict depends only on the input.

use std::time::Duration;

use splicefuzz_core::{Signal, Verdict};
use splicefuzz_engine::{Execution, Executor};

use crate::{Calls, Injected, ManualClock};

/// @brief One row of the table of a [`SyntheticTarget`].
#[derive(Debug, Clone, Copy)]
struct Rule {
    /// @brief Tells whether the row is about an input. A function pointer
    /// captures nothing, so it cannot remember earlier inputs.
    condition: fn(&[u8]) -> bool,
    /// @brief How the execution ends if it is.
    verdict: Verdict,
}

/// @brief A target that is a table: the first condition that an input satisfies
/// decides the verdict.
///
/// An input that satisfies none completes with exit code 0. The diagnostics are
/// a text that names the number of the call and the verdict, or nothing if the
/// target completed.
///
/// @example
///
/// ```
/// use splicefuzz_core::Verdict;
/// use splicefuzz_engine::Executor as _;
/// use splicefuzz_synthetic::SyntheticTarget;
///
/// let mut target = SyntheticTarget::new()
///     .crashes(6, |input| input.starts_with(b"!"))
///     .times_out(|input| input.is_empty());
/// assert!(matches!(target.run(b"!")?.verdict, Verdict::Crashed { .. }));
/// assert_eq!(target.run(b"")?.verdict, Verdict::TimedOut);
/// assert_eq!(target.run(b"?")?.verdict, Verdict::Completed { exit_code: 0 });
/// assert_eq!(target.calls(), 3);
/// # Ok::<(), splicefuzz_synthetic::Injected>(())
/// ```
#[derive(Debug, Clone, Default)]
pub struct SyntheticTarget {
    /// @brief The table.
    rules: Vec<Rule>,
    /// @brief The calls so far.
    calls: Calls,
    /// @brief The clock that an execution advances, and by how much.
    time: Option<(ManualClock, Duration)>,
    /// @brief What the last execution left.
    diagnostics: String,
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

    /// @brief Adds a row.
    ///
    /// @param condition Tells whether the row is about an input.
    ///
    /// @param verdict How the execution ends if it is.
    ///
    /// @return The target with one more row.
    fn rule(mut self, condition: fn(&[u8]) -> bool, verdict: Verdict) -> Self {
        self.rules.push(Rule { condition, verdict });
        self
    }
}

impl Executor for SyntheticTarget {
    type Error = Injected;

    /// @brief Looks the input up in the table.
    ///
    /// @param input The input.
    ///
    /// @return The verdict, and the time that was set for an execution.
    ///
    /// @retval `Err(Injected)` It is the call that has to fail.
    fn run(&mut self, input: &[u8]) -> Result<Execution, Injected> {
        self.diagnostics.clear();
        self.calls.next()?;
        let verdict = self
            .rules
            .iter()
            .find(|rule| (rule.condition)(input))
            .map_or(Verdict::Completed { exit_code: 0 }, |rule| rule.verdict);
        if verdict.is_finding() {
            self.diagnostics = format!("call {}: {verdict:?}", self.calls.count);
        }
        let elapsed = self.time.as_ref().map_or(Duration::ZERO, |(clock, each)| {
            clock.advance(*each);
            *each
        });
        Ok(Execution { verdict, elapsed })
    }

    /// @brief Gives the text about the last execution.
    ///
    /// @return The text.
    fn diagnostics(&self) -> &[u8] {
        self.diagnostics.as_bytes()
    }
}
