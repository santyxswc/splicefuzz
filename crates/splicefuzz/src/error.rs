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
use std::io;
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use splicefuzz_core::Escaped;
use splicefuzz_engine::CampaignError;
use splicefuzz_exec::{ExecError, SessionError, SpawnError};
use splicefuzz_os::directory::DirectoryError;
use splicefuzz_os::file::ReadError;
use splicefuzz_os::random::RandomError;
use splicefuzz_os::sandbox::Confinement;
use splicefuzz_store::{
    CorpusError, DictionaryLoadError, LoadError, ReportError, SavedInput, Skipped, StoreError,
};
use thiserror::Error;

use crate::fuzz::{ExecutorKind, ResumeError};

/// @brief Longest path, in bytes, that a message repeats.
const SHOWN: usize = 4096;

/// @brief Who has to act on an error.
///
/// The command line has one exit code for each class.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorClass {
    /// @brief An option or the input was refused. Another one may work.
    Rejected,
    /// @brief This host has no such target, or it cannot be executed here, or it
    /// cannot say what an input reaches.
    Environment,
    /// @brief The system failed around the execution.
    Infrastructure,
}

/// @brief Why a use case could not give a result.
///
/// None of these says anything about an input. The messages escape every name,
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
    /// @brief The options ask for every layer of the sandbox, and this machine does not
    /// allow one. Nothing was run.
    #[error("the target was not run, because `--sandbox require` asks for every layer: {0}")]
    NoSandbox(String),
    /// @brief The process that reads what the target writes cannot be confined, because
    /// of itself and not of the machine. Nothing was run.
    #[error("cannot confine the fuzzer itself: cannot {step}")]
    Engine {
        /// @brief The step that failed.
        step: Confinement,
        /// @brief The reason.
        source: io::Error,
    },
    /// @brief A path cannot be hidden from the target, shown to it, or written by it.
    #[error(
        "cannot hide, show or make writable {} in the sandbox",
        Escaped::truncated(path.as_os_str().as_bytes(), SHOWN)
    )]
    SandboxPath {
        /// @brief The path.
        path: PathBuf,
        /// @brief The reason.
        source: io::Error,
    },
    /// @brief The target would write in the result, or in the directory of the result.
    /// Nothing was run.
    #[error(
        "`--sandbox-write` cannot be {}: the target could write in {}, which this command uses",
        Escaped::truncated(path.as_os_str().as_bytes(), SHOWN),
        Escaped::truncated(output.as_os_str().as_bytes(), SHOWN)
    )]
    WritableOutput {
        /// @brief What was to be writable.
        path: PathBuf,
        /// @brief What it is, contains, or is in.
        output: PathBuf,
    },
    /// @brief The target has coverage, and does not stay alive to take inputs. No
    /// input was run.
    #[error(
        "cannot use {} as a forkserver",
        Escaped::truncated(program.as_os_str().as_bytes(), SHOWN)
    )]
    Forkserver {
        /// @brief The program.
        program: PathBuf,
        /// @brief The reason.
        source: SessionError,
    },
    /// @brief The options ask for many inputs in one process, and the target is no
    /// harness.
    #[error(
        "{} has no driver, so one process cannot run many inputs",
        Escaped::truncated(.0.as_os_str().as_bytes(), SHOWN)
    )]
    NoDriver(PathBuf),
    /// @brief The options ask for the comparisons, and the target cannot tell them.
    #[error(
        "{} was not built with `splicefuzz cc --cmp`, so it does not tell what it compares",
        Escaped::truncated(.0.as_os_str().as_bytes(), SHOWN)
    )]
    NoComparisonLog(PathBuf),
    /// @brief The options ask for a blind campaign with an executor that needs an
    /// instrumented target.
    #[error("a blind campaign starts a process for each input: it cannot use {}", .0.name())]
    BlindExecutor(ExecutorKind),
    /// @brief An input would hang before its deadline.
    #[error(
        "the deadline of a hang cannot be shorter than the one of an execution, which is {} ms",
        .timeout.as_millis()
    )]
    HangTimeout {
        /// @brief The deadline of an execution.
        timeout: Duration,
    },
    /// @brief The directory of the seeds was not read.
    #[error(transparent)]
    Seeds(#[from] LoadError),
    /// @brief There is no seed to start from.
    #[error("{}", no_seeds(path, skipped))]
    NoSeeds {
        /// @brief The directory of the seeds.
        path: PathBuf,
        /// @brief What is in it, and why it is not used.
        skipped: Vec<Skipped>,
    },
    /// @brief Every seed made the target crash, needed more than the deadline or went
    /// over a limit, so there is nothing to change. The ones that crash or hang were saved.
    #[error(
        "no seed is left to mutate: all {seeds} made the target crash, time out or go over a \
         limit, and the findings were saved in {}",
        Escaped::truncated(output.as_os_str().as_bytes(), SHOWN)
    )]
    NoUsableSeed {
        /// @brief How many seeds there are.
        seeds: u32,
        /// @brief The output directory.
        output: PathBuf,
    },
    /// @brief The options ask for a campaign that no clock decides, with a
    /// budget that is a time.
    #[error(
        "a deterministic campaign needs a budget in executions, such as 1000000x, and not a time"
    )]
    TimeBudget,
    /// @brief The options ask for a campaign that no clock decides, in which an entry
    /// costs the time that it takes.
    #[error("a deterministic campaign cannot have the time of an entry as its cost")]
    TimeCost,
    /// @brief A dictionary was not read, or is none.
    #[error(transparent)]
    Dictionary(#[from] DictionaryLoadError),
    /// @brief The maximum length of an input is more than splicefuzz reads back.
    #[error("an input cannot have more than {maximum} bytes")]
    MaxLen {
        /// @brief The largest maximum.
        maximum: u32,
    },
    /// @brief The output directory was refused, or cannot be written.
    #[error(transparent)]
    Output(StoreError),
    /// @brief A campaign does not go on with these options, this target or this checkpoint.
    #[error(transparent)]
    Resume(#[from] ResumeError),
    /// @brief The campaign ended before its time. What it had saved stays.
    #[error("the campaign could not go on")]
    Campaign(#[source] Box<CampaignError<SessionError, StoreError, StoreError>>),
    /// @brief The system gave no seed for the random decisions.
    #[error(transparent)]
    Random(#[from] RandomError),
    /// @brief The signals that ask for a stop cannot be handled.
    #[error("cannot handle SIGINT and SIGTERM")]
    Signals(#[source] io::Error),
    /// @brief A path is not one of an input that a campaign saved.
    #[error(transparent)]
    NotSaved(StoreError),
    /// @brief The output directory contradicts itself, or cannot be read, so the
    /// input was not rebuilt.
    #[error("cannot rebuild {input}")]
    Rebuild {
        /// @brief The input.
        input: SavedInput,
        /// @brief The reason. It names the entry that is wrong.
        source: StoreError,
    },
    /// @brief A new file was not written.
    #[error("cannot write {}", Escaped::truncated(path.as_os_str().as_bytes(), SHOWN))]
    NewFile {
        /// @brief The file.
        path: PathBuf,
        /// @brief The reason.
        source: DirectoryError,
    },
    /// @brief The files of a reduced corpus were not written. What is there is not all
    /// of it.
    #[error("the reduced corpus is not complete")]
    Reduced(#[from] CorpusError),
    /// @brief A part of the report of a triage was not written. What is there is not
    /// all of it.
    #[error("the report is not complete")]
    Report(#[from] ReportError),
    /// @brief A report could not be turned into JSON.
    #[error("cannot serialize the report")]
    Serialize(#[source] io::Error),
    /// @brief The target completed or went over a limit with an input that was to be made
    /// smaller, and there is no signature to keep.
    #[error(
        "the target did not fail with {}, so there is no signature to keep: to keep what it \
         reaches, ask for --keep edges",
        Escaped::truncated(.0.as_os_str().as_bytes(), SHOWN)
    )]
    NoSignature(PathBuf),
    /// @brief The target did not complete with an input that was to be made smaller, or
    /// reached nothing, and there are no edges to keep.
    #[error(
        "the target did not complete with {}, or reached no edge, so there are no edges to keep: \
         to keep how it fails, ask for --keep signature",
        Escaped::truncated(.0.as_os_str().as_bytes(), SHOWN)
    )]
    NoEdges(PathBuf),
    /// @brief An input that was to be made smaller does not do the same each time.
    #[error(
        "run {run} of {} was not like the first one, so a smaller input would be judged by chance",
        Escaped::truncated(input.as_os_str().as_bytes(), SHOWN)
    )]
    Unstable {
        /// @brief The input.
        input: PathBuf,
        /// @brief The run, counted from 1.
        run: u32,
    },
    /// @brief The compiler has a name without a slash, and no directory of
    /// `PATH` has a program with that name.
    #[error("there is no compiler {} in PATH", Escaped::truncated(.0.as_bytes(), SHOWN))]
    CompilerNotFound(OsString),
    /// @brief The compiler could not be run. If it ran and failed, its exit code
    /// is the result and not an error.
    #[error("cannot run the compiler {}", Escaped::truncated(compiler.as_os_str().as_bytes(), SHOWN))]
    Compiler {
        /// @brief The compiler.
        compiler: PathBuf,
        /// @brief The reason.
        source: io::Error,
    },
    /// @brief The private directory for the runtime, or a file in it, could not
    /// be written.
    #[error("cannot write {}", Escaped::truncated(path.as_os_str().as_bytes(), SHOWN))]
    Scratch {
        /// @brief The directory or the file.
        path: PathBuf,
        /// @brief The reason.
        source: io::Error,
    },
    /// @brief The compiler does not compile the runtime, so nothing was linked.
    #[error(
        "{} did not compile the runtime of splicefuzz, and ended with {code}: it has to be clang, \
         with the headers of the C library for the machine of the target",
        Escaped::truncated(compiler.as_os_str().as_bytes(), SHOWN)
    )]
    Runtime {
        /// @brief The compiler.
        compiler: PathBuf,
        /// @brief Its exit code.
        code: u8,
    },
}

/// @brief Explains that a directory has no usable seed.
///
/// @param path The directory.
///
/// @param skipped What is in it.
///
/// @return One line, with the reason of the first entry.
fn no_seeds(path: &Path, skipped: &[Skipped]) -> String {
    let path = Escaped::truncated(path.as_os_str().as_bytes(), SHOWN);
    match skipped {
        [] => format!("there is no seed in {path}: it is empty"),
        [Skipped { name, reason }] => {
            format!("there is no usable seed in {path}: {name} was skipped, because {reason}")
        }
        [Skipped { name, reason }, ..] => format!(
            "there is no usable seed in {path}: its {} entries were skipped, the first one, \
             {name}, because {reason}",
            skipped.len()
        ),
    }
}

/// @brief Tells who has to act when the target was not run.
///
/// @param error The error.
///
/// @return The class.
fn execution_class(error: &ExecError) -> ErrorClass {
    match error {
        ExecError::Options(_)
        | ExecError::FileSizeLimit { .. }
        | ExecError::VariableName(_)
        | ExecError::ReservedVariable(_)
        | ExecError::Start {
            source: SpawnError::ZeroByte,
            ..
        } => ErrorClass::Rejected,
        ExecError::Start {
            source: SpawnError::Execute(_),
            ..
        }
        | ExecError::Hidden { .. }
        | ExecError::Greeting { .. }
        | ExecError::Table { .. } => ErrorClass::Environment,
        _ => ErrorClass::Infrastructure,
    }
}

/// @brief Tells who has to act when a target did not go on.
///
/// @param error The error.
///
/// @return The class. A target that worked and does not start any more is not one
/// that cannot be used.
fn session_class(error: &SessionError) -> ErrorClass {
    match error {
        SessionError::Start(error) => execution_class(error),
        _ => ErrorClass::Infrastructure,
    }
}

impl Error {
    /// @brief Tells who has to act on it.
    ///
    /// @return The class.
    #[must_use]
    pub fn class(&self) -> ErrorClass {
        match self {
            Self::Execution(error) => execution_class(error),
            Self::Campaign(error) => match &**error {
                CampaignError::Executor { source, .. } => session_class(source),
                _ => ErrorClass::Infrastructure,
            },
            // It was started a moment ago, and says less than it should.
            Self::Forkserver { source, .. } => match source {
                SessionError::Start(_) | SessionError::System { .. } => session_class(source),
                _ => ErrorClass::Environment,
            },
            Self::TargetNotFound(_)
            | Self::NoSandbox(_)
            | Self::NoDriver(_)
            | Self::NoComparisonLog(_)
            | Self::CompilerNotFound(_)
            | Self::Compiler { .. }
            | Self::Runtime { .. } => ErrorClass::Environment,
            // The path leads to something that is not there or is something
            // else, unless the system could not even look.
            Self::NotSaved(StoreError::Read {
                source: ReadError::System(error),
                ..
            }) if error.kind() != io::ErrorKind::NotFound => ErrorClass::Infrastructure,
            Self::Input { .. }
            | Self::Placeholder(_)
            | Self::SandboxPath { .. }
            | Self::WritableOutput { .. }
            | Self::NotSaved(_)
            | Self::Seeds(_)
            | Self::NoSeeds { .. }
            | Self::NoUsableSeed { .. }
            | Self::TimeBudget
            | Self::TimeCost
            | Self::Dictionary(_)
            | Self::BlindExecutor(_)
            | Self::HangTimeout { .. }
            | Self::MaxLen { .. }
            | Self::NoSignature(_)
            | Self::NoEdges(_)
            | Self::Unstable { .. }
            | Self::Resume(_)
            | Self::Output(
                StoreError::Directory { .. }
                | StoreError::NotEmpty { .. }
                | StoreError::NotACampaign { .. }
                | StoreError::UnknownFormat { .. }
                | StoreError::InUse { .. }
                | StoreError::NoCheckpoint
                | StoreError::NotText { .. },
            )
            | Self::NewFile {
                source: DirectoryError::Exists,
                ..
            } => ErrorClass::Rejected,
            Self::Output(_)
            | Self::Random(_)
            | Self::Signals(_)
            | Self::Rebuild { .. }
            | Self::Reduced(_)
            | Self::Report(_)
            | Self::Serialize(_)
            | Self::Scratch { .. }
            | Self::NewFile { .. }
            | Self::Engine { .. } => ErrorClass::Infrastructure,
        }
    }
}

#[cfg(test)]
mod tests {
    use splicefuzz_exec::{GreetingError, Missing, Protection, Step};
    use splicefuzz_os::directory::{FileName, Operation};
    use splicefuzz_proto::ProtoError;
    use splicefuzz_store::{SkipReason, StoredFile};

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
            (Error::NoSignature("a".into()), ErrorClass::Rejected),
            (Error::NoEdges("a".into()), ErrorClass::Rejected),
            (
                Error::Unstable {
                    input: "a".into(),
                    run: 2,
                },
                ErrorClass::Rejected,
            ),
            (Error::Serialize(system()), ErrorClass::Infrastructure),
            (
                Error::Report(ReportError::Write {
                    path: "a".into(),
                    file: "report.md".into(),
                    source: DirectoryError::Exists,
                }),
                ErrorClass::Infrastructure,
            ),
            (
                ExecError::VariableName("".into()).into(),
                ErrorClass::Rejected,
            ),
            (
                ExecError::ReservedVariable("A").into(),
                ErrorClass::Rejected,
            ),
            (
                ExecError::Greeting {
                    program: "/a".into(),
                    source: GreetingError::NotInstrumented { exit_code: 0 },
                }
                .into(),
                ErrorClass::Environment,
            ),
            (
                ExecError::Table {
                    program: "/a".into(),
                    source: ProtoError::NoMagic,
                }
                .into(),
                ErrorClass::Environment,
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
    fn a_machine_without_a_layer_is_the_host_and_a_path_is_an_argument() {
        let missing = Error::NoSandbox("none".into());
        assert_eq!(missing.class(), ErrorClass::Environment);
        let path = Error::SandboxPath {
            path: "/a\x1b".into(),
            source: io::ErrorKind::NotFound.into(),
        };
        assert_eq!(path.class(), ErrorClass::Rejected);
        assert_eq!(
            path.to_string(),
            r"cannot hide, show or make writable /a\x1b in the sandbox"
        );
        let output = Error::WritableOutput {
            path: "/a\x1b".into(),
            output: "/a\x1b/out".into(),
        };
        assert_eq!(output.class(), ErrorClass::Rejected);
        assert!(output.to_string().contains(r"write in /a\x1b/out"));
        let hidden = Error::from(ExecError::Hidden {
            program: "/a".into(),
            missing: Missing::Library,
            hidden: vec!["/home".into()],
        });
        assert_eq!(hidden.class(), ErrorClass::Environment);
    }

    #[test]
    fn a_limit_that_is_too_low_is_an_argument_and_a_hidden_sanitizer_is_the_target() {
        let low = Error::from(ExecError::FileSizeLimit {
            limit: 1,
            capacity: 1,
        });
        assert_eq!(low.class(), ErrorClass::Rejected);
        let hidden = Error::from(ExecError::Greeting {
            program: "/a".into(),
            source: GreetingError::NoAddressSpace(1),
        });
        assert_eq!(hidden.class(), ErrorClass::Environment);
    }

    #[test]
    fn without_a_compiler_it_is_the_host_and_without_a_place_it_is_the_system() {
        let source = || io::Error::from(io::ErrorKind::PermissionDenied);
        let compiler = || PathBuf::from("/cl\x1bang");
        let cases = [
            (
                Error::CompilerNotFound("cl\x1bang".into()),
                ErrorClass::Environment,
            ),
            (
                Error::Compiler {
                    compiler: compiler(),
                    source: source(),
                },
                ErrorClass::Environment,
            ),
            (
                Error::Runtime {
                    compiler: compiler(),
                    code: 1,
                },
                ErrorClass::Environment,
            ),
            (
                Error::Scratch {
                    path: compiler(),
                    source: source(),
                },
                ErrorClass::Infrastructure,
            ),
        ];
        for (error, class) in cases {
            assert_eq!(error.class(), class, "{error:?}");
            assert!(error.to_string().contains(r"cl\x1bang"), "{error}");
        }
    }

    #[test]
    fn the_errors_of_a_campaign_have_the_class_of_their_cause() {
        let denied = || io::Error::from(io::ErrorKind::PermissionDenied);
        let missing = || io::Error::from(io::ErrorKind::NotFound);
        let input = SavedInput::Hang(0);
        let read = |source| StoreError::Read {
            file: StoredFile::Input(input),
            source: ReadError::System(source),
        };
        let start = |source| ExecError::Start {
            program: "/a".into(),
            source,
        };
        let execution = |source| {
            Error::Campaign(Box::new(CampaignError::Executor {
                execution: 7,
                source: SessionError::from(source),
            }))
        };
        let new_file = |source| Error::NewFile {
            path: "a".into(),
            source,
        };
        let system = DirectoryError::System {
            operation: Operation::Write,
            source: denied(),
        };
        let cases = [
            (Error::TimeBudget, ErrorClass::Rejected),
            (Error::TimeCost, ErrorClass::Rejected),
            (
                Error::Dictionary(DictionaryLoadError::Read {
                    path: "a".into(),
                    source: ReadError::Link,
                }),
                ErrorClass::Rejected,
            ),
            (Error::MaxLen { maximum: 1 }, ErrorClass::Rejected),
            (
                Error::NoUsableSeed {
                    seeds: 1,
                    output: "a".into(),
                },
                ErrorClass::Rejected,
            ),
            (
                Error::Output(StoreError::NotEmpty { path: "a".into() }),
                ErrorClass::Rejected,
            ),
            (Error::Output(StoreError::Full), ErrorClass::Infrastructure),
            (Error::Signals(denied()), ErrorClass::Infrastructure),
            (Error::NotSaved(read(missing())), ErrorClass::Rejected),
            (Error::NotSaved(read(denied())), ErrorClass::Infrastructure),
            (
                Error::Rebuild {
                    input,
                    source: read(missing()),
                },
                ErrorClass::Infrastructure,
            ),
            (
                Error::Reduced(CorpusError::Write {
                    path: "a".into(),
                    name: FileName::new(b"b").unwrap(),
                    source: DirectoryError::Exists,
                }),
                ErrorClass::Infrastructure,
            ),
            (new_file(DirectoryError::Exists), ErrorClass::Rejected),
            (new_file(system), ErrorClass::Infrastructure),
            (
                execution(start(SpawnError::Execute(missing()))),
                ErrorClass::Environment,
            ),
            (
                execution(start(SpawnError::Process(denied()))),
                ErrorClass::Infrastructure,
            ),
            (
                Error::Campaign(Box::new(CampaignError::Findings {
                    execution: 7,
                    source: StoreError::Full,
                })),
                ErrorClass::Infrastructure,
            ),
        ];
        for (error, class) in cases {
            assert_eq!(error.class(), class, "{error:?}");
        }
    }

    #[test]
    fn a_target_that_does_not_stay_alive_is_the_host_or_the_system() {
        use splicefuzz_exec::{End, Wait};

        let forkserver = |source| Error::Forkserver {
            program: "/a\x1b".into(),
            source,
        };
        let failed = || SessionError::System {
            step: Step::Talk,
            source: io::ErrorKind::PermissionDenied.into(),
        };
        let restarts = || SessionError::Restarts {
            attempts: 3,
            source: Box::new(SessionError::from(ExecError::Start {
                program: "/a".into(),
                source: SpawnError::Execute(io::ErrorKind::NotFound.into()),
            })),
        };
        let second = Duration::from_secs(1);
        for (error, class, text) in [
            (
                forkserver(SessionError::ServerEnded(End::Code(0))),
                ErrorClass::Environment,
                r"cannot use /a\x1b as a forkserver",
            ),
            (
                forkserver(SessionError::NoAnswer(Wait::Hello)),
                ErrorClass::Environment,
                r"cannot use /a\x1b as a forkserver",
            ),
            (
                forkserver(failed()),
                ErrorClass::Infrastructure,
                r"cannot use /a\x1b as a forkserver",
            ),
            (
                Error::NoDriver("/a\x1b".into()),
                ErrorClass::Environment,
                r"/a\x1b has no driver, so one process cannot run many inputs",
            ),
            (
                Error::BlindExecutor(ExecutorKind::Persistent),
                ErrorClass::Rejected,
                "a blind campaign starts a process for each input: it cannot use persistent",
            ),
            (
                Error::HangTimeout { timeout: second },
                ErrorClass::Rejected,
                "the deadline of a hang cannot be shorter than the one of an execution, which is \
                 1000 ms",
            ),
            (
                Error::Campaign(Box::new(CampaignError::Executor {
                    execution: 7,
                    source: restarts(),
                })),
                ErrorClass::Infrastructure,
                "the campaign could not go on",
            ),
        ] {
            assert_eq!(error.class(), class, "{error:?}");
            assert_eq!(error.to_string(), text);
        }
    }

    #[test]
    fn a_directory_without_seeds_says_why() {
        let skipped = |names: &[&str]| {
            let skipped = names.iter().map(|name| Skipped {
                name: FileName::new(name.as_bytes()).unwrap(),
                reason: SkipReason::Unusable(ReadError::NotRegular),
            });
            Error::NoSeeds {
                path: "dir\r".into(),
                skipped: skipped.collect(),
            }
            .to_string()
        };
        assert_eq!(skipped(&[]), r"there is no seed in dir\x0d: it is empty");
        assert_eq!(
            skipped(&["a\x1b"]),
            r"there is no usable seed in dir\x0d: a\x1b was skipped, because it is not a regular file"
        );
        assert_eq!(
            skipped(&["a", "b", "c"]),
            r"there is no usable seed in dir\x0d: its 3 entries were skipped, the first one, a, because it is not a regular file"
        );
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
            Error::NoUsableSeed {
                seeds: 1,
                output: name().into(),
            },
            Error::NewFile {
                path: name().into(),
                source: DirectoryError::Exists,
            },
        ] {
            let text = error.to_string();
            assert!(text.contains(r"\x1b[31m\x0d\xe2\x80\xae"), "{text}");
            assert!(text.bytes().all(|byte| (b' '..=b'~').contains(&byte)));
        }
    }
}
