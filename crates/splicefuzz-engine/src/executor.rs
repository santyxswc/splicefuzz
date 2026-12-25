/*
 * @file executor.rs
 * @brief The port through which the engine runs a target.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

//! @brief The port through which the engine runs a target.

use core::time::Duration;

use splicefuzz_core::Verdict;

/// @brief What one execution of the target gave.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Execution {
    /// @brief How it ended.
    pub verdict: Verdict,
    /// @brief How long it took, measured by the executor.
    pub elapsed: Duration,
}

/// @brief Runs a target.
///
/// @note An executor takes nothing from the target on trust. What it returns is
/// what the operating system said about the execution, and the diagnostics are
/// bytes that the target chose.
///
/// @example
///
/// ```
/// use core::convert::Infallible;
/// use core::time::Duration;
///
/// use splicefuzz_core::{Signal, Verdict};
/// use splicefuzz_engine::{Execution, Executor};
///
/// /// A target without a process, for the tests of the engine.
/// struct CrashesOnBang;
///
/// impl Executor for CrashesOnBang {
///     type Error = Infallible;
///
///     fn run(&mut self, input: &[u8]) -> Result<Execution, Infallible> {
///         let verdict = match Signal::new(6) {
///             Some(signal) if input.contains(&b'!') => Verdict::Crashed { signal },
///             _ => Verdict::Completed { exit_code: 0 },
///         };
///         Ok(Execution { verdict, elapsed: Duration::ZERO })
///     }
///
///     fn diagnostics(&self) -> &[u8] {
///         b""
///     }
/// }
///
/// assert!(CrashesOnBang.run(b"hi!")?.verdict.is_finding());
/// assert!(!CrashesOnBang.run(b"hi")?.verdict.is_finding());
/// # Ok::<(), Infallible>(())
/// ```
pub trait Executor {
    /// @brief Why the target could not be run.
    type Error: core::error::Error;

    /// @brief Runs the target once on an input and says how it ended.
    ///
    /// @param input The input.
    ///
    /// @return The verdict and the time.
    ///
    /// @retval `Err(_)` The execution did not take place, or nobody could see
    /// how it ended. It says nothing about the input.
    ///
    /// @post Nothing of this execution is running, as far as the executor can
    /// tell.
    fn run(&mut self, input: &[u8]) -> Result<Execution, Self::Error>;

    /// @brief Gives what the target wrote to its standard error in the last
    /// run.
    ///
    /// @return The bytes, up to a limit that the executor sets. Nothing if there
    /// was no run or the last one failed.
    ///
    /// @warning The target chose these bytes. Escape them before they are shown.
    fn diagnostics(&self) -> &[u8];
}
