/*
 * @file executor.rs
 * @brief The port through which the engine runs a target.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

//! @brief The port through which the engine runs a target.

use alloc::vec::Vec;
use core::time::Duration;

use splicefuzz_core::comparison::{Comparisons, LogError};
use splicefuzz_core::coverage::{Raw, Trace};
use splicefuzz_core::{Signal, Verdict};

/// @brief What an executor knows about an execution besides its verdict.
///
/// An executor that runs many inputs in one process, or that lets a process of
/// the target speak for another one, can see something that a new process does
/// not repeat. It does not hide it, and it does not call it a verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Standing {
    /// @brief Nothing contradicts the verdict.
    #[default]
    Firm,
    /// @brief A process of the target died by this signal with the input, or
    /// after the ones before it, and a new process did not. The verdict and the
    /// trace are the ones of the new process. [`Executor::evidence`] has the
    /// rest.
    NotReproduced {
        /// @brief The signal of the process that died.
        signal: Signal,
    },
    /// @brief The input was still running at the deadline, and ended within a
    /// longer one. The verdict says how. It is slow, and it did not hang.
    Slow,
}

/// @brief What one execution of the target gave.
///
/// It is one execution for the campaign, also if the executor ran the input a
/// second time to be sure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Execution {
    /// @brief How it ended.
    pub verdict: Verdict,
    /// @brief How long it took, measured by the executor.
    pub elapsed: Duration,
    /// @brief What there is to say about the verdict.
    pub standing: Standing,
}

impl Execution {
    /// @brief Describes an execution about which there is no doubt.
    ///
    /// @param verdict How it ended.
    ///
    /// @param elapsed How long it took.
    ///
    /// @return The execution.
    #[must_use]
    pub const fn firm(verdict: Verdict, elapsed: Duration) -> Self {
        Self {
            verdict,
            elapsed,
            standing: Standing::Firm,
        }
    }
}

/// @brief What is known about a process that died and whose death was not
/// repeated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Evidence<'a> {
    /// @brief What that process had written to its standard error.
    ///
    /// @warning The target chose these bytes. Escape them before they are shown.
    pub diagnostics: &'a [u8],
    /// @brief The last inputs that it had run before, the oldest one first. They
    /// are copies that the target could never write to.
    pub earlier: &'a [Vec<u8>],
}

/// @brief What an executor can say about the comparisons of the last execution.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum ComparisonLog {
    /// @brief Nobody asked for them, or there was no execution.
    #[default]
    NotAsked,
    /// @brief The target was not built to tell them, or the executor cannot ask.
    Unsupported,
    /// @brief The target was asked, and what it left is no log. It is no error of the
    /// executor and says nothing about the input.
    Refused(LogError),
    /// @brief This is what the target says that it compared.
    Read(Comparisons),
}

/// @brief What an executor counted about its own work. None of it decides anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Doubts {
    /// @brief Inputs that it ran a second time to be sure.
    pub confirmations: u64,
    /// @brief Those with which the target stopped working.
    pub suspicious: u64,
    /// @brief Executions after which a process could not be ended at once.
    pub incomplete_sweeps: u64,
}

/// @brief What an executor without a log answers.
static UNSUPPORTED: ComparisonLog = ComparisonLog::Unsupported;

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
///         Ok(Execution::firm(verdict, Duration::ZERO))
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

    /// @brief Gives what is known about the death that the last execution did
    /// not repeat.
    ///
    /// @return The evidence. It means something only after an execution that is
    /// [`Standing::NotReproduced`]. An executor that never says that has none.
    fn evidence(&self) -> Evidence<'_> {
        Evidence::default()
    }

    /// @brief Changes how long an execution may take, from the next one on.
    ///
    /// The campaign calls it once, after the seeds, if the deadline is to come
    /// from them. See [`Deadline`](crate::Deadline).
    ///
    /// @param _timeout The deadline.
    ///
    /// @note This does nothing, which is right for an executor that never waits
    /// for a process. Every other one has to replace it.
    fn set_timeout(&mut self, _timeout: Duration) {}

    /// @brief Asks the target to tell what it compares, from the next execution on.
    ///
    /// Until somebody calls this, no execution tells it. It changes nothing else:
    /// not the verdict, and not the trace.
    ///
    /// @param _wanted Whether the comparisons are wanted.
    ///
    /// @note This does nothing, which is right for an executor that knows nothing
    /// about comparisons.
    fn log_comparisons(&mut self, _wanted: bool) {}

    /// @brief Gives what the target compared in the last execution.
    ///
    /// @return The comparisons of that execution and of no other: of the one whose
    /// verdict and trace [`Executor::run`] gave, also if the input was run twice.
    ///
    /// @post Every executor of the same deterministic target gives the same for the
    /// same input. What the program compares before it takes an input is not in
    /// it.
    ///
    /// @warning The target chose all of it. Escape the operands before they are
    /// shown.
    fn comparisons(&self) -> &ComparisonLog {
        &UNSUPPORTED
    }

    /// @brief Counts the doubts that it had, for a campaign that is written down.
    ///
    /// @return The counts. An executor that doubts nothing has none.
    fn doubts(&self) -> Doubts {
        Doubts::default()
    }

    /// @brief Is told what an executor before it counted in the same campaign. It goes on
    /// from there. By default it is ignored.
    ///
    /// @param _doubts What [`Executor::doubts`] gave.
    fn resume_from(&mut self, _doubts: Doubts) {}
}
