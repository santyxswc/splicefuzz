/*
 * @file error.rs
 * @brief Why a use case could not give a result.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

//! @brief Why a use case could not give a result.

use std::ffi::OsString;
use std::os::unix::ffi::OsStrExt as _;
use std::path::PathBuf;

use splicefuzz_core::Escaped;
use splicefuzz_exec::{ExecError, SpawnError};
use splicefuzz_sys::file::ReadError;
use thiserror::Error;

/// @brief Longest path, in bytes, that a message repeats.
const SHOWN: usize = 4096;

/// @brief Who has to act on an error.
///
/// The command line has one exit code for each class.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorClass {
    /// @brief An option or the input was refused. Another one may work.
    Rejected,
    /// @brief This host has no such target, or it cannot be executed here.
    Environment,
    /// @brief The system failed around the execution.
    Infrastructure,
}

/// @brief Why a use case could not give a result.
///
/// None of these says anything about the input. The messages escape every name,
/// so they are safe to print.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum Error {
    /// @brief The input was not read.
    #[error("cannot use the input {}", Escaped::truncated(path.as_os_str().as_bytes(), SHOWN))]
    Input {
        /// @brief The file.
        path: PathBuf,
        /// @brief The reason.
        source: ReadError,
    },
    /// @brief An argument of the target has `@@` and something else. Only a
    /// whole argument is replaced, and the target would receive the two
    /// characters without a word.
    #[error(
        "the argument {} has @@ inside, and only a whole argument is replaced",
        Escaped::truncated(.0.as_bytes(), SHOWN)
    )]
    Placeholder(OsString),
    /// @brief The target has a name without a slash, and no directory of `PATH`
    /// has a program with that name.
    #[error("there is no program {} in PATH", Escaped::truncated(.0.as_bytes(), SHOWN))]
    TargetNotFound(OsString),
    /// @brief The target could not be run.
    #[error(transparent)]
    Execution(#[from] ExecError),
}

impl Error {
    /// @brief Tells who has to act on it.
    ///
    /// @return The class.
    #[must_use]
    pub fn class(&self) -> ErrorClass {
        match self {
            Self::Input { .. }
            | Self::Placeholder(_)
            | Self::Execution(
                ExecError::Options(_)
                | ExecError::VariableName(_)
                | ExecError::Start {
                    source: SpawnError::ZeroByte,
                    ..
                },
            ) => ErrorClass::Rejected,
            Self::TargetNotFound(_)
            | Self::Execution(ExecError::Start {
                source: SpawnError::Execute(_),
                ..
            }) => ErrorClass::Environment,
            Self::Execution(_) => ErrorClass::Infrastructure,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io;

    use splicefuzz_exec::{Protection, Step};

    use super::*;

    #[test]
    fn every_cause_has_a_class() {
        let start = |source| {
            Error::from(ExecError::Start {
                program: "/a".into(),
                source,
            })
        };
        let system = || io::Error::from(io::ErrorKind::PermissionDenied);
        let cases = [
            (
                Error::Input {
                    path: "a".into(),
                    source: ReadError::NotRegular,
                },
                ErrorClass::Rejected,
            ),
            (Error::Placeholder("a@@".into()), ErrorClass::Rejected),
            (
                ExecError::VariableName("".into()).into(),
                ErrorClass::Rejected,
            ),
            (start(SpawnError::ZeroByte), ErrorClass::Rejected),
            (Error::TargetNotFound("a".into()), ErrorClass::Environment),
            (
                start(SpawnError::Execute(system())),
                ErrorClass::Environment,
            ),
            (
                start(SpawnError::Process(system())),
                ErrorClass::Infrastructure,
            ),
            (
                start(SpawnError::Protect {
                    protection: Protection::NoNewPrivileges,
                    source: system(),
                }),
                ErrorClass::Infrastructure,
            ),
            (
                ExecError::System {
                    step: Step::Wait,
                    source: system(),
                }
                .into(),
                ErrorClass::Infrastructure,
            ),
        ];
        for (error, class) in cases {
            assert_eq!(error.class(), class, "{error:?}");
        }
    }

    #[test]
    fn a_name_cannot_write_to_the_terminal() {
        let name = || OsString::from("\x1b[31m\r\u{202e}");
        for error in [
            Error::Input {
                path: name().into(),
                source: ReadError::Link,
            },
            Error::Placeholder(name()),
            Error::TargetNotFound(name()),
        ] {
            let text = error.to_string();
            assert!(text.contains(r"\x1b[31m\x0d\xe2\x80\xae"), "{text}");
            assert!(text.bytes().all(|byte| (b' '..=b'~').contains(&byte)));
        }
    }
}
