/*
 * @file exit.rs
 * @brief The exit codes of the program.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

//! @brief The exit codes of the program.

use std::process::ExitCode;

use splicefuzz::{ErrorClass, ReproReport};

/// @brief How the program ends. The numbers are part of its interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Exit {
    /// @brief The command finished, and the run is not a finding. It says
    /// nothing about whether the target has bugs.
    Clean = 0,
    /// @brief The target crashed or did not end in time.
    Finding = 1,
    /// @brief The arguments or the input were refused.
    Rejected = 2,
    /// @brief The target is missing or cannot be executed here.
    Environment = 3,
    /// @brief The system failed, or the result cannot be trusted.
    Infrastructure = 4,
}

/// @brief The same codes, for the help.
pub const HELP: &str = "\
Exit codes:
  0  The command finished. For repro: the target ended by itself, with any exit
     code, and that is not a finding
  1  repro has a finding: the target crashed or did not end in time
  2  The arguments or the input were refused
  3  The target is missing or cannot be executed
  4  The system failed, or the verdict cannot be trusted: the target completed
     and left a sanitizer report";

impl From<Exit> for ExitCode {
    /// @brief Converts to the type that `main` returns.
    ///
    /// @param exit How the program ends.
    ///
    /// @return The same number.
    #[expect(
        clippy::as_conversions,
        reason = "reads the discriminant of a repr(u8) enum"
    )]
    fn from(exit: Exit) -> Self {
        Self::from(exit as u8)
    }
}

impl From<ErrorClass> for Exit {
    /// @brief Gives each class of error its code.
    ///
    /// @param class The class.
    ///
    /// @return The code.
    fn from(class: ErrorClass) -> Self {
        match class {
            ErrorClass::Rejected => Self::Rejected,
            ErrorClass::Environment => Self::Environment,
            ErrorClass::Infrastructure => Self::Infrastructure,
        }
    }
}

impl From<&ReproReport> for Exit {
    /// @brief Judges a run.
    ///
    /// @param report What is known about it.
    ///
    /// @return The code. A contradictory run is neither clean nor a finding.
    fn from(report: &ReproReport) -> Self {
        if report.result.is_contradictory() {
            Self::Infrastructure
        } else if report.result.verdict.is_finding() {
            Self::Finding
        } else {
            Self::Clean
        }
    }
}
