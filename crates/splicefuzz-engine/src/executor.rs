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
use splicefuzz_core::coverage::{Raw, Trace};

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
/// bytes that the target chose. So are the counts of the trace.
///
/// @example
///
/// ```
/// use core::convert::Infallible;
/// use core::time::Duration;
///
/// use splicefuzz_core::coverage::{Raw, Trace};
/// use splicefuzz_core::{Signal, Verdict};
/// use splicefuzz_engine::{Execution, Executor};
///
/// /// A target without a process, for the tests of the engine.
/// struct CrashesOnBang;
///
/// impl Executor for CrashesOnBang {
///     type Error = Infallible;
///
///     fn map_len(&self) -> usize {
///         1
///     }
///
///     fn run(&mut self, input: &[u8], trace: &mut Trace<Raw>) -> Result<Execution, Infallible> {
///         // Its only position is reached if there is something to read.
///         trace.reset(1);
///         trace.counts_mut()[0] = u8::from(!input.is_empty());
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
/// let mut trace = Trace::new();
/// assert!(CrashesOnBang.run(b"hi!", &mut trace)?.verdict.is_finding());
/// assert_eq!(trace.counts(), [1]);
/// assert!(!CrashesOnBang.run(b"", &mut trace)?.verdict.is_finding());
/// assert_eq!(trace.counts(), [0]);
/// # Ok::<(), Infallible>(())
/// ```
pub trait Executor {
    /// @brief Why the target could not be run.
    type Error: core::error::Error;

    /// @brief Tells how many positions the executor reports for an execution.
    ///
    /// @return The number, or zero if it knows nothing about coverage. A campaign
    /// is then blind.
    ///
    /// @post It is the same for every execution. The campaign asks once.
    fn map_len(&self) -> usize;

    /// @brief Runs the target once on an input and says how it ended.
    ///
    /// @param input The input.
    ///
    /// @param\[out\] trace Receives what the execution reached. The caller uses the
    /// same one for every call, so [`Trace::reset`] does not allocate once it has
    /// grown. What it has before the call means nothing.
    ///
    /// @return The verdict and the time.
    ///
    /// @retval `Err(_)` The execution did not take place, or nobody could see
    /// how it ended. It says nothing about the input, and neither does the
    /// trace.
    ///
    /// @post The trace has exactly [`Executor::map_len`] positions, also after a
    /// crash or a timeout, and only counts of this execution. The campaign ends
    /// with an error if the length is another one.
    ///
    /// @post Nothing of this execution is running, as far as the executor can
    /// tell.
    fn run(&mut self, input: &[u8], trace: &mut Trace<Raw>) -> Result<Execution, Self::Error>;

    /// @brief Gives what the target wrote to its standard error in the last
    /// run.
    ///
    /// @return The bytes, up to a limit that the executor sets. Nothing if there
    /// was no run or the last one failed.
    ///
    /// @warning The target chose these bytes. Escape them before they are shown.
    fn diagnostics(&self) -> &[u8];
}
