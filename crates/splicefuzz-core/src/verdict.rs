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
}

impl Verdict {
    /// @brief Tells whether the input is worth keeping as a finding.
    ///
    /// @return `true` for a crash and for a timeout.
    ///
    /// @example
    ///
    /// ```
    /// use splicefuzz_core::Verdict;
    ///
    /// assert!(Verdict::TimedOut.is_finding());
    /// assert!(!Verdict::Completed { exit_code: 1 }.is_finding());
    /// ```
    #[must_use]
    pub const fn is_finding(self) -> bool {
        match self {
            Self::Crashed { .. } | Self::TimedOut => true,
            Self::Completed { .. } => false,
        }
    }
}
