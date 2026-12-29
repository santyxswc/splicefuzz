/*
 * @file clang.rs
 * @brief Finds clang and asks it for its sanitizer runtimes.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

//! @brief Finds clang and asks it for its sanitizer runtimes.
//!
//! The program is whatever `PATH` says, so it runs like a target: with a
//! deadline, in a process group of its own, and with an output of limited size
//! that is not trusted.

use std::env;
use std::env::consts::ARCH;
use std::ffi::OsStr;
use std::fmt;
use std::io;
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use splicefuzz_exec::{CoreDumps, SpawnError};
use splicefuzz_os::file::find_program;
use splicefuzz_os::memfd::CappedCapture;
use splicefuzz_os::spawn::{Exit, Launch, Limits, Supervisor};

use super::{Check, Status};
use crate::cc::COVERAGE;

/// @brief How long the compiler has to answer one question.
const DEADLINE: Duration = Duration::from_secs(10);

/// @brief Most bytes of an answer that are kept.
const LONGEST_ANSWER: u64 = 16 << 10;

/// @brief Why there is no answer.
#[derive(Debug)]
enum Silence {
    /// @brief The system failed around the question.
    System(io::Error),
    /// @brief The program could not be started.
    Start(SpawnError),
    /// @brief It ended in any way that is not the exit code 0.
    Ended(Exit),
}

impl From<io::Error> for Silence {
    /// @brief Wraps an error of the system.
    ///
    /// @param error The error.
    ///
    /// @return The reason.
    fn from(error: io::Error) -> Self {
        Self::System(error)
    }
}

impl fmt::Display for Silence {
    /// @brief Writes the reason.
    ///
    /// @param f Destination.
    ///
    /// @return The result of writing.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::System(error) => write!(f, "{error}"),
            Self::Start(error) => write!(f, "{error}"),
            Self::Ended(Exit::Code(code)) => write!(f, "it exited with {code}"),
            Self::Ended(Exit::Signal(signal)) => {
                write!(f, "it was ended by signal {}", signal.number())
            }
            Self::Ended(Exit::TimedOut) => f.write_str("it did not answer in time"),
        }
    }
}

/// @brief Runs a program and gives what it writes to its standard output.
///
/// @param program The program.
///
/// @param arguments Its arguments.
///
/// @param deadline How long it may take.
///
/// @return The first line, without its end. It is not trusted.
///
/// @retval `Err(_)` It could not be run, did not end in time, or failed.
fn ask(program: &Path, arguments: &[&str], deadline: Duration) -> Result<Vec<u8>, Silence> {
    let answer = CappedCapture::new(LONGEST_ANSWER)?;
    let complaints = CappedCapture::new(LONGEST_ANSWER)?;
    let supervisor = Supervisor::install()?;
    let running = supervisor
        .spawn(Launch {
            program: program.to_owned(),
            args: arguments.iter().map(Into::into).collect(),
            // A compiler can be a script that looks for the real one.
            env: env::var_os("PATH")
                .map(|path| ("PATH".into(), path.into()))
                .into_iter()
                .collect(),
            stdin: None,
            stdout: Some(answer.writer()?),
            stderr: complaints.writer()?,
            inherit: Vec::new(),
            core_dumps: CoreDumps::Suppress,
            limits: Limits::default(),
        })
        .map_err(Silence::Start)?;
    let ended = running.wait(deadline);
    supervisor.reap_orphans()?;
    match ended? {
        Exit::Code(0) => {
            let mut line = answer.contents()?;
            if let Some(end) = line.iter().position(|byte| *byte == b'\n') {
                line.truncate(end);
            }
            Ok(line)
        }
        other => Err(Silence::Ended(other)),
    }
}

/// @brief Looks at the compiler and at the runtimes of its sanitizers.
///
/// @return Four checks.
pub(super) fn checks() -> [Check; 4] {
    let clang = find_program("clang".as_ref());
    [
        version(clang.as_deref()),
        coverage(clang.as_deref()),
        runtime(
            clang.as_deref(),
            "asan_runtime",
            "asan",
            "-fsanitize=address",
        ),
        runtime(
            clang.as_deref(),
            "ubsan_runtime",
            "ubsan_standalone",
            "-fsanitize=undefined",
        ),
    ]
}

/// @brief Describes the compiler.
///
/// @param clang Its path.
///
/// @return The check.
fn version(clang: Option<&Path>) -> Check {
    let name = "clang";
    let note = "It is what splicefuzz cc runs to compile a target, unless SPLICEFUZZ_CLANG \
                names another one.";
    let Some(clang) = clang else {
        return Check::new(name, Status::Missing, "not in PATH", note);
    };
    let path = clang.as_os_str().as_bytes();
    match ask(clang, &["--version"], DEADLINE) {
        Ok(line) => Check::new(name, Status::Ok, [&line, &b" in "[..], path].concat(), note),
        Err(silence) => Check::new(
            name,
            Status::Unknown,
            [path, format!(": {silence}").as_bytes()].concat(),
            note,
        ),
    }
}

/// @brief Tells whether the compiler has the instrumentation.
///
/// @param clang Its path.
///
/// @return The check.
fn coverage(clang: Option<&Path>) -> Check {
    let name = "coverage_options";
    let note = format!("splicefuzz cc compiles every target with {COVERAGE}.");
    let Some(clang) = clang else {
        return Check::new(name, Status::Missing, "there is no clang", note);
    };
    // It reads an empty file and writes nothing.
    let question = [COVERAGE, "-fsyntax-only", "-x", "c", "/dev/null"];
    match ask(clang, &question, DEADLINE) {
        Ok(_) => Check::new(name, Status::Ok, "accepted", note),
        Err(Silence::Ended(Exit::Code(code))) => {
            let value = format!("clang does not accept them: it exited with {code}");
            Check::new(name, Status::Missing, value, note)
        }
        Err(silence) => Check::new(name, Status::Unknown, format!("clang: {silence}"), note),
    }
}

/// @brief Describes the runtime of a sanitizer.
///
/// @param clang Path of the compiler.
///
/// @param name Name of the check.
///
/// @param library Name of the library, without what is common to all.
///
/// @param flag The flag that needs it.
///
/// @return The check.
fn runtime(clang: Option<&Path>, name: &'static str, library: &str, flag: &str) -> Check {
    let note = format!("A target cannot be linked with {flag} without it.");
    let Some(clang) = clang else {
        return Check::new(name, Status::Missing, "there is no clang", note);
    };
    match find_runtime(clang, library) {
        Ok(Some(path)) => Check::new(name, Status::Ok, path.as_os_str().as_bytes(), note),
        Ok(None) => Check::new(name, Status::Missing, "clang does not have it", note),
        Err(silence) => Check::new(name, Status::Unknown, format!("clang: {silence}"), note),
    }
}

/// @brief Asks the compiler where the runtime of a sanitizer is.
///
/// @param clang Path of the compiler.
///
/// @param library Name of the library, without what is common to all.
///
/// @return Its path, or `None` if the file does not exist.
///
/// @retval `Err(_)` The compiler does not answer.
fn find_runtime(clang: &Path, library: &str) -> Result<Option<PathBuf>, Silence> {
    // The first form is used where each target has a directory of its own.
    let names = [
        format!("libclang_rt.{library}.a"),
        format!("libclang_rt.{library}-{ARCH}.a"),
    ];
    let directory = ask(clang, &["-print-runtime-dir"], DEADLINE)?;
    let directory = Path::new(OsStr::from_bytes(&directory));
    let mut candidates: Vec<PathBuf> = names.iter().map(|name| directory.join(name)).collect();
    // The directory can be the one that this version prefers and not the one
    // where the package put the files. This question looks in all of them, and
    // repeats the name if it finds nothing.
    for name in names {
        let path = ask(clang, &[&format!("-print-file-name={name}")], DEADLINE)?;
        candidates.push(OsStr::from_bytes(&path).into());
    }
    Ok(candidates
        .into_iter()
        .find(|path| path.is_absolute() && path.is_file()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const LONG: Duration = Duration::from_secs(120);

    /// @brief Asks the shell.
    fn shell(script: &str, deadline: Duration) -> Result<Vec<u8>, Silence> {
        ask(Path::new("/bin/sh"), &["-c", script], deadline)
    }

    #[test]
    fn an_answer_is_the_first_line_of_the_standard_output() {
        let script = "echo no >&2; echo first; echo second";
        assert_eq!(shell(script, LONG).unwrap(), b"first");
        assert_eq!(shell("printf unfinished", LONG).unwrap(), b"unfinished");
        assert_eq!(shell("exit 0", LONG).unwrap(), b"");
        let long = shell("head -c 100000 /dev/zero | tr '\\0' x; exit 0", LONG).unwrap();
        assert_eq!(long.len(), 16 << 10);
    }

    #[test]
    fn a_program_that_does_not_answer_says_why() {
        let reason = |result: Result<Vec<u8>, Silence>| result.unwrap_err().to_string();
        assert_eq!(reason(shell("echo x; exit 3", LONG)), "it exited with 3");
        assert_eq!(
            reason(shell("kill -9 $$", LONG)),
            "it was ended by signal 9"
        );
        assert_eq!(
            reason(shell("sleep 1000", Duration::from_millis(50))),
            "it did not answer in time"
        );
        assert_eq!(
            reason(ask(Path::new("/nonexistent"), &[], LONG)),
            "the program could not be executed"
        );
        let system = Silence::from(io::Error::other("why"));
        assert_eq!(system.to_string(), "why");
    }

    #[test]
    fn without_clang_everything_that_needs_it_is_missing() {
        assert_eq!(version(None).status, Status::Missing);
        assert_eq!(coverage(None).status, Status::Missing);
        assert_eq!(runtime(None, "n", "asan", "-f").status, Status::Missing);
    }

    #[test]
    fn a_program_that_is_not_clang_is_not_believed() {
        // `true` ignores its arguments and prints nothing, and `false` fails.
        let answers = Path::new("/bin/true");
        assert_eq!(
            runtime(Some(answers), "n", "asan", "-f").status,
            Status::Missing
        );
        let fails = Path::new("/bin/false");
        let check = version(Some(fails));
        assert_eq!(check.status, Status::Unknown);
        assert_eq!(check.value, "/bin/false: it exited with 1");
        let check = runtime(Some(fails), "n", "asan", "-f");
        assert_eq!(check.status, Status::Unknown);
        assert_eq!(check.value, "clang: it exited with 1");
        let check = coverage(Some(fails));
        assert_eq!(check.status, Status::Missing);
        assert_eq!(check.value, "clang does not accept them: it exited with 1");
        let nothing = Path::new("/nonexistent");
        assert_eq!(coverage(Some(nothing)).status, Status::Unknown);
    }
}
