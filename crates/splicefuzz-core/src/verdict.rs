/*
 * @file verdict.rs
 * @brief What one execution of the target ended as.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

//! @brief What one execution of the target ended as.

/// @brief Number of a Linux signal, from 1 to 64.
///
/// It has no name here. Which signal a number means depends on the platform,
/// and the table belongs to the crate that knows the platform.
///
/// @invariant The number is between 1 and 64.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Signal(u8);

impl Signal {
    /// @brief Largest signal number of Linux, the last real-time signal.
    const MAX: u8 = 64;

    /// @brief Accepts a signal number.
    ///
    /// @param number The number, as the operating system reported it.
    ///
    /// @return The signal, or `None` if the number is 0 or larger than 64.
    ///
    /// @example
    ///
    /// ```
    /// use splicefuzz_core::Signal;
    ///
    /// assert_eq!(Signal::new(11).map(Signal::number), Some(11));
    /// assert_eq!(Signal::new(0), None);
    /// assert_eq!(Signal::new(65), None);
    /// ```
    #[must_use]
    pub const fn new(number: u8) -> Option<Self> {
        if number >= 1 && number <= Self::MAX {
            Some(Self(number))
        } else {
            None
        }
    }

    /// @brief Gives the number.
    ///
    /// @return A number between 1 and 64.
    #[must_use]
    pub const fn number(self) -> u8 {
        self.0
    }
}

/// @brief A resource of the host that a target can use up, and whose limit has a
/// verdict of its own.
///
/// Memory is not here. A target that reaches its limit gets an error from the
/// allocator, and what it does then is its own business.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Resource {
    /// @brief The size of one file that it writes.
    FileSize,
}

/// @brief What one execution of the target ended as.
///
/// The list is closed: every execution that took place is one of these.
///
/// @note An execution that did not take place has no verdict. If the target
/// could not be started, the infrastructure failed, and that is an error of
/// the executor. Counting it here would turn a broken setup into a result
/// about the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Verdict {
    /// @brief The target ran to the end and returned an exit code.
    ///
    /// A code that is not zero is a normal rejection of the input, never a
    /// finding.
    Completed {
        /// @brief The exit code.
        exit_code: u8,
    },
    /// @brief The target was killed by a signal that it raised or received.
    ///
    /// A sanitizer that is configured to abort ends this way too.
    Crashed {
        /// @brief The signal.
        signal: Signal,
    },
    /// @brief The target was still running at the deadline and was killed.
    TimedOut,
    /// @brief The kernel ended the target because it went over a limit that the
    /// fuzzer had set for this run.
    ///
    /// It says that the input makes the target use much, and nothing about a bug.
    ///
    /// @invariant The run had that limit. The same signal without it is a
    /// [`Verdict::Crashed`].
    LimitReached {
        /// @brief What the limit was about.
        resource: Resource,
    },
}

impl Verdict {
    /// @brief Tells whether the input is worth keeping as a finding.
    ///
    /// @return `true` for a crash and for a timeout. A limit that was reached is no
    /// finding: the fuzzer chose the limit, and the target did not fail.
    ///
    /// @example
    ///
    /// ```
    /// use splicefuzz_core::{Resource, Verdict};
    ///
    /// assert!(Verdict::TimedOut.is_finding());
    /// assert!(!Verdict::Completed { exit_code: 1 }.is_finding());
    /// let resource = Resource::FileSize;
    /// assert!(!Verdict::LimitReached { resource }.is_finding());
    /// ```
    #[must_use]
    pub const fn is_finding(self) -> bool {
        match self {
            Self::Crashed { .. } | Self::TimedOut => true,
            Self::Completed { .. } | Self::LimitReached { .. } => false,
        }
    }
}
