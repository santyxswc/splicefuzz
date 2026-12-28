/*
 * @file support.rs
 * @brief The synthetic target as a subject of the battery.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

//! @brief The synthetic target as a subject of the battery.

use std::time::Duration;

use splicefuzz_contract::{Limits, Processes, Program, Subject, UNKNOWN, table};
use splicefuzz_engine::{Clock as _, Executor};
use splicefuzz_synthetic::{Injected, ManualClock, SyntheticTarget};

/// @brief The limits of the synthetic target in these tests.
pub const LIMITS: Limits = Limits {
    input: 1 << 20,
    diagnostics: 1 << 16,
    file_size: Some(1 << 17),
};

/// @brief Why it skips the cases about processes.
pub const REASON: &str = "the synthetic target is not a process";

/// @brief Creates synthetic targets that follow the table, and puts each one in
/// a wrapper.
pub struct Synthetic<W> {
    /// @brief The time of the subject. Only the target moves it.
    pub clock: ManualClock,
    /// @brief Makes the executor that is tested.
    pub wrap: W,
}

impl<W> Synthetic<W> {
    /// @brief Creates a subject.
    ///
    /// @param wrap Makes the executor that is tested from a right one.
    ///
    /// @return The subject.
    pub fn new(wrap: W) -> Self {
        Self {
            clock: ManualClock::default(),
            wrap,
        }
    }
}

impl<X, W> Subject for Synthetic<W>
where
    X: Executor<Error = Injected>,
    W: Fn(SyntheticTarget, &ManualClock) -> X,
{
    type Executor = X;

    /// @brief Creates a target that follows the table, or one that fails.
    ///
    /// @param program Which of them.
    ///
    /// @param deadline How long a timeout takes.
    ///
    /// @return The target in its wrapper.
    fn executor(&self, program: Program, deadline: Duration) -> Result<X, Injected> {
        let target = SyntheticTarget::new()
            .completes(UNKNOWN, |_| true)
            .waits(&self.clock, deadline)
            .keeps(LIMITS.diagnostics)
            .loops(b'E')
            .loops(b'C')
            .loops(b'S')
            .loops(0);
        let target = match program {
            Program::Missing => target.fails_at(1),
            Program::Contract => table(&LIMITS).into_iter().fold(target, |target, row| {
                target.answers(row.input, row.verdict, row.diagnostics)
            }),
        };
        Ok((self.wrap)(target, &self.clock))
    }

    /// @brief Gives the limits.
    ///
    /// @return [`LIMITS`].
    fn limits(&self) -> Limits {
        LIMITS
    }

    /// @brief Tells that there are no processes.
    ///
    /// @return [`REASON`].
    fn processes(&self) -> Processes {
        Processes::None(REASON)
    }

    /// @brief Reads the clock that the target moves.
    ///
    /// @return The time.
    fn now(&self) -> Duration {
        self.clock.elapsed()
    }
}
