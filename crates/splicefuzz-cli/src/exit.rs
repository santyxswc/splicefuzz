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

use splicefuzz::{
    CminReport, ComparisonsReport, ErrorClass, FuzzReport, ReproReport, ShowmapReport,
    TriagedCampaign, Verdict,
};

/// @brief How the program ends. The numbers are part of its interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Exit {
    /// @brief The command finished, and no run was a finding. It says nothing
    /// about whether the target has bugs.
    Clean = 0,
    /// @brief The target crashed or did not end in time, at least once.
    Finding = 1,
    /// @brief The arguments, the input, the seeds or the output directory were
    /// refused.
    Rejected = 2,
    /// @brief The target is missing, cannot be executed here, or cannot say what
    /// an input reaches.
    Environment = 3,
    /// @brief The system failed, or the result cannot be trusted.
    Infrastructure = 4,
    /// @brief The only run ended because the target went over a limit of splicefuzz.
    /// It is no finding, and it does not show what the target does with the input.
    Limit = 5,
}

/// @brief The codes of the commands that run a compiler, for their help.
pub const CC_HELP: &str = "\
Under the name splicefuzz-cc or splicefuzz-c++, such as a link to this program,
every argument is one of the compiler, and SPLICEFUZZ_ASAN=1,
SPLICEFUZZ_UBSAN=1 and SPLICEFUZZ_DRIVER=1 do what the options do.
SPLICEFUZZ_CLANG and SPLICEFUZZ_CLANGXX name another compiler than clang and
clang++.

Exit codes: the one of the compiler. If it could not do its work:
  2  The arguments or a variable were refused
  3  The compiler is missing, cannot be executed or is not clang
  4  The system failed or a file could not be written";

/// @brief The same codes, for the help.
pub const HELP: &str = "\
Exit codes:
  0  The command finished. For repro, showmap, fuzz and cmin: the target
     always ended by itself, with any exit code, and that is not a finding.
     For triage: no input made it fail again. For tmin: the result was
     written, whatever the input does
  1  There is a finding: the target crashed or did not end in time. For fuzz,
     also if a new process did not do it again. For cmin, with at least one
     file, and the others were reduced. For triage, there is a group
  2  The arguments, the input, the seeds or the output directory were refused;
     for tmin, also an input that does not do the same each time or has nothing
     to keep
  3  The target is missing or cannot be executed; for showmap, cmin and
     tmin --keep edges, and for fuzz without --blind, it was not built with
     splicefuzz cc, its coverage cannot be read or it cannot do what
     --executor needs
  4  The system failed or a file could not be written; for repro, the verdict
     cannot be trusted: the target completed and left a sanitizer report; for
     triage, that happened and there is no group; for lineage, the output
     directory contradicts itself
  5  For repro and showmap: the target went over the limit on the size of a
     file and was ended. It is no finding, and the other commands count it";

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

impl From<Verdict> for Exit {
    /// @brief Judges the only run of a command.
    ///
    /// @param verdict How it ended.
    ///
    /// @return The code.
    fn from(verdict: Verdict) -> Self {
        match verdict {
            Verdict::Completed { .. } => Self::Clean,
            Verdict::Crashed { .. } | Verdict::TimedOut => Self::Finding,
            Verdict::LimitReached { .. } => Self::Limit,
        }
    }
}

impl From<&ReproReport> for Exit {
    /// @brief Judges a run.
    ///
    /// @param report What is known about it.
    ///
    /// @return The code. A contradictory run is neither clean nor a finding, and
    /// neither is one that ended at a limit.
    fn from(report: &ReproReport) -> Self {
        if report.result.is_contradictory() {
            Self::Infrastructure
        } else {
            Self::from(report.result.verdict)
        }
    }
}

impl From<&ComparisonsReport> for Exit {
    /// @brief Judges a run whose comparisons were listed.
    ///
    /// @param report What is known about it.
    ///
    /// @return The code, as for the edges.
    fn from(report: &ComparisonsReport) -> Self {
        Self::from(report.verdict)
    }
}

impl From<&ShowmapReport> for Exit {
    /// @brief Judges a run whose coverage was listed.
    ///
    /// @param report What is known about it.
    ///
    /// @return The code. Nobody read the standard error, so a sanitizer report
    /// of a target that completed is not noticed.
    fn from(report: &ShowmapReport) -> Self {
        Self::from(report.verdict)
    }
}

impl From<&CminReport> for Exit {
    /// @brief Judges a corpus that was reduced.
    ///
    /// @param report What is known about it.
    ///
    /// @return The code. The result is complete in both cases.
    fn from(report: &CminReport) -> Self {
        if report.has_findings() {
            Self::Finding
        } else {
            Self::Clean
        }
    }
}

impl From<&TriagedCampaign> for Exit {
    /// @brief Judges a triage.
    ///
    /// @param campaign What came out of it.
    ///
    /// @return The code. A run that contradicts itself counts only if nothing else says
    /// that there is a bug.
    fn from(campaign: &TriagedCampaign) -> Self {
        if campaign.has_findings() {
            Self::Finding
        } else if campaign.contradictory() > 0 {
            Self::Infrastructure
        } else {
            Self::Clean
        }
    }
}

impl From<&FuzzReport> for Exit {
    /// @brief Judges a campaign that ended.
    ///
    /// @param report What is known about it.
    ///
    /// @return The code. A log that is not complete is a failure of the system,
    /// also if there are findings.
    fn from(report: &FuzzReport) -> Self {
        if report.log_error.is_some() {
            Self::Infrastructure
        } else if report.has_findings() {
            Self::Finding
        } else {
            Self::Clean
        }
    }
}
