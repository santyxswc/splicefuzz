/*
 * @file fork_exec.rs
 * @brief An executor that starts a new process for each input.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

//! @brief An executor that starts a new process for each input.

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::io;
use std::os::fd::AsRawFd as _;
use std::os::unix::ffi::OsStrExt as _;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use splicefuzz_core::coverage::{Raw, Trace};
use splicefuzz_core::{Escaped, Verdict};
use splicefuzz_engine::{Execution, Executor};
use splicefuzz_os::memfd::{CappedCapture, SealedInput};
use splicefuzz_os::spawn::{CoreDumps, Exit, Launch, SpawnError, Supervisor, Sweep};
use thiserror::Error;

use crate::sanitizer_options::{self, ASAN_OPTIONS, OptionsError, Symbolize, UBSAN_OPTIONS};

/// @brief One argument of the target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Arg {
    /// @brief This text.
    Literal(OsString),
    /// @brief The path of a file with the input, which a command line writes as
    /// `@@`. If there is one, the standard input is empty.
    InputPath,
}

/// @brief The target and its arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetCommand {
    /// @brief Path of the program. `PATH` is not searched.
    pub program: PathBuf,
    /// @brief Its arguments. Without an [`Arg::InputPath`], the input is the
    /// standard input.
    pub args: Vec<Arg>,
}

/// @brief What to do about the options of the sanitizers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SanitizerPolicy {
    /// @brief Set them so that an error ends with SIGABRT.
    Enforce(Symbolize),
    /// @brief Set none. The variables in [`Settings::env`] pass unchanged.
    ///
    /// @warning With their default options, an error that AddressSanitizer
    /// finds looks like the exit code 1, and undefined behavior is no error.
    Untouched,
}

impl Default for SanitizerPolicy {
    /// @brief Enforces the options, without a symbolizer.
    ///
    /// @return The policy.
    fn default() -> Self {
        Self::Enforce(Symbolize::Off)
    }
}

/// @brief How to run a target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    /// @brief How long one execution may take.
    pub timeout: Duration,
    /// @brief Most bytes that are kept of its standard error.
    pub capture_capacity: u64,
    /// @brief Its environment. Apart from this it only gets the options of the
    /// sanitizers. If a name is repeated, the last value counts. Options of
    /// the sanitizers given here are joined with the required ones.
    pub env: Vec<(OsString, OsString)>,
    /// @brief Whether it may leave a core dump.
    pub core_dumps: CoreDumps,
    /// @brief What to do about the options of the sanitizers.
    pub sanitizers: SanitizerPolicy,
}

impl Default for Settings {
    /// @brief Gives one second, 1 MiB of standard error, an empty environment,
    /// no core dumps, and the options of the sanitizers.
    ///
    /// @return The settings.
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(1),
            capture_capacity: 1 << 20,
            env: Vec::new(),
            core_dumps: CoreDumps::default(),
            sanitizers: SanitizerPolicy::default(),
        }
    }
}

/// @brief A step of an execution that depends on the system.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Step {
    /// @brief Becoming the process that adopts orphans.
    Supervise,
    /// @brief Writing the input to a sealed file.
    Input,
    /// @brief Creating or reading the file for the standard error.
    Capture,
    /// @brief Waiting for the target.
    Wait,
    /// @brief Ending what the target left behind.
    Sweep,
}

impl fmt::Display for Step {
    /// @brief Writes what the step does.
    ///
    /// @param f Destination.
    ///
    /// @return The result of writing.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Supervise => "adopt the orphans of the target",
            Self::Input => "prepare the input",
            Self::Capture => "capture the standard error",
            Self::Wait => "wait for the target",
            Self::Sweep => "end the processes that the target left",
        })
    }
}

/// @brief Why a target could not be run.
///
/// None of these says anything about the input.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ExecError {
    /// @brief The options of the sanitizers cannot be built.
    #[error(transparent)]
    Options(#[from] OptionsError),
    /// @brief A variable has a name that no variable can have.
    #[error("`{}` is not the name of a variable", Escaped::truncated(.0.as_bytes(), 200))]
    VariableName(OsString),
    /// @brief The target could not be started.
    #[error("cannot start {}", Escaped::truncated(program.as_os_str().as_bytes(), 4096))]
    Start {
        /// @brief The program.
        program: PathBuf,
        /// @brief The reason.
        source: SpawnError,
    },
    /// @brief The system failed around the execution.
    #[error("cannot {step}")]
    System {
        /// @brief What was being done.
        step: Step,
        /// @brief The reason.
        source: io::Error,
    },
}

/// @brief Names the step in which the system failed.
///
/// @param step The step.
///
/// @return A function that wraps the error.
fn during(step: Step) -> impl FnOnce(io::Error) -> ExecError {
    move |source| ExecError::System { step, source }
}

/// @brief Starts a new process for each input.
///
/// The input reaches the target in a sealed file that it cannot change, and
/// its standard error comes back in a file of limited size. Each execution has
/// new files, so nothing that survives one can write into the next.
///
/// @warning From [`ForkExec::new`] on, this process adopts the orphans of its
/// descendants, and each run kills every child that no [`ForkExec`] started. Do
/// not start other processes from the same process. See [`Supervisor`].
///
/// @example
///
/// ```
/// use splicefuzz_core::Verdict;
/// use splicefuzz_core::coverage::Trace;
/// use splicefuzz_engine::Executor;
/// use splicefuzz_exec::{Arg, ForkExec, Settings, TargetCommand};
///
/// let command = TargetCommand {
///     program: "/usr/bin/grep".into(),
///     args: vec![Arg::Literal("needle".into()), Arg::InputPath],
/// };
/// let mut executor = ForkExec::new(command, Settings::default())?;
/// let mut trace = Trace::new();
/// let found = executor.run(b"hay\nneedle\n", &mut trace)?;
/// assert_eq!(found.verdict, Verdict::Completed { exit_code: 0 });
/// let missing = executor.run(b"hay\n", &mut trace)?;
/// assert_eq!(missing.verdict, Verdict::Completed { exit_code: 1 });
/// # Ok::<(), splicefuzz_exec::ExecError>(())
/// ```
#[derive(Debug)]
pub struct ForkExec {
    /// @brief The target.
    command: TargetCommand,
    /// @brief Its whole environment.
    env: Vec<(OsString, OsString)>,
    /// @brief How long one execution may take.
    timeout: Duration,
    /// @brief Most bytes that are kept of its standard error.
    capture_capacity: u64,
    /// @brief Whether it may leave a core dump.
    core_dumps: CoreDumps,
    /// @brief Starts the processes.
    supervisor: Supervisor,
    /// @brief What the last execution wrote to its standard error.
    diagnostics: Vec<u8>,
    /// @brief What the last execution left behind.
    sweep: Option<Sweep>,
    /// @brief The process of the last execution.
    pid: Option<u32>,
}

impl ForkExec {
    /// @brief Prepares an executor. The target is not started yet.
    ///
    /// @param command The target.
    ///
    /// @param settings How to run it.
    ///
    /// @return The executor.
    ///
    /// @retval `Err(ExecError::Options(_))` The options of the sanitizers in the
    /// environment contradict the required ones, or are malformed.
    ///
    /// @retval `Err(ExecError::VariableName(_))` A name is empty or has an equals
    /// sign.
    ///
    /// @retval `Err(ExecError::System { .. })` This process cannot adopt orphans.
    pub fn new(command: TargetCommand, settings: Settings) -> Result<Self, ExecError> {
        Ok(Self {
            command,
            env: environment(settings.env, &settings.sanitizers)?,
            timeout: settings.timeout,
            capture_capacity: settings.capture_capacity,
            core_dumps: settings.core_dumps,
            supervisor: Supervisor::install().map_err(during(Step::Supervise))?,
            diagnostics: Vec::new(),
            sweep: None,
            pid: None,
        })
    }

    /// @brief Tells what the last execution left behind.
    ///
    /// @return The processes that were killed after the target had ended. If it
    /// is not complete, some may still be running, and the next run tries
    /// again. `None` if there was no run or the last one failed.
    #[must_use]
    pub fn last_sweep(&self) -> Option<Sweep> {
        self.sweep
    }

    /// @brief Tells which process the last execution was.
    ///
    /// @return Its PID, to compare with the one that a report claims. The
    /// process has ended, so by now the number can belong to another one. `None`
    /// if there was no run or the last one failed.
    #[must_use]
    pub fn last_pid(&self) -> Option<u32> {
        self.pid
    }

    /// @brief Describes the start of the target on an input.
    ///
    /// @param input The input.
    ///
    /// @param capture Receives the standard error.
    ///
    /// @return What to start.
    ///
    /// @retval `Err(_)` There are no descriptors left.
    fn launch(&self, input: &SealedInput, capture: &CappedCapture) -> Result<Launch, ExecError> {
        let reader = input.reader().map_err(during(Step::Input))?;
        let path = OsString::from(format!("/proc/self/fd/{}", reader.as_raw_fd()));
        let args = self.command.args.iter().map(|arg| match arg {
            Arg::Literal(text) => text.clone(),
            Arg::InputPath => path.clone(),
        });
        let (stdin, inherit) = if self.command.args.contains(&Arg::InputPath) {
            (None, vec![reader])
        } else {
            (Some(reader), Vec::new())
        };
        Ok(Launch {
            program: self.command.program.clone(),
            args: args.collect(),
            env: self.env.clone(),
            stdin,
            stdout: None,
            stderr: capture.writer().map_err(during(Step::Capture))?,
            inherit,
            core_dumps: self.core_dumps,
        })
    }
}

impl Executor for ForkExec {
    type Error = ExecError;

    /// @brief Tells that it knows nothing about coverage.
    ///
    /// @return Always zero.
    fn map_len(&self) -> usize {
        0
    }

    /// @brief Runs the target once in a new process.
    ///
    /// @param input The input.
    ///
    /// @param\[out\] trace Left without positions.
    ///
    /// @return The verdict, and the time from before the process is created
    /// until it has been reaped.
    fn run(&mut self, input: &[u8], trace: &mut Trace<Raw>) -> Result<Execution, ExecError> {
        trace.reset(0);
        self.diagnostics.clear();
        self.sweep = None;
        self.pid = None;

        let sealed = SealedInput::new(input).map_err(during(Step::Input))?;
        let capture = CappedCapture::new(self.capture_capacity).map_err(during(Step::Capture))?;
        let launch = self.launch(&sealed, &capture)?;

        let start = Instant::now();
        let running = self
            .supervisor
            .spawn(launch)
            .map_err(|source| ExecError::Start {
                program: self.command.program.clone(),
                source,
            })?;
        let pid = running.id();
        let ended = running.wait(self.timeout);
        let elapsed = start.elapsed();

        // The sweep comes before any error is returned, and before the capture
        // is read, so that nobody is writing to it any more.
        let sweep = self.supervisor.reap_orphans();
        let verdict = match ended.map_err(during(Step::Wait))? {
            Exit::Code(exit_code) => Verdict::Completed { exit_code },
            Exit::Signal(signal) => Verdict::Crashed { signal },
            Exit::TimedOut => Verdict::TimedOut,
        };
        let sweep = sweep.map_err(during(Step::Sweep))?;
        self.diagnostics = capture.contents().map_err(during(Step::Capture))?;
        self.sweep = Some(sweep);
        self.pid = Some(pid);
        Ok(Execution { verdict, elapsed })
    }

    /// @brief Gives what the target wrote to its standard error.
    ///
    /// @return The bytes, up to the capacity. Zeros at the end are lost.
    fn diagnostics(&self) -> &[u8] {
        &self.diagnostics
    }
}

/// @brief Builds the environment of the target.
///
/// @param given The variables of the caller.
///
/// @param policy What to do about the options of the sanitizers.
///
/// @return The variables, each name once.
///
/// @retval `Err(ExecError::VariableName(_))` A name is not possible.
///
/// @retval `Err(ExecError::Options(_))` The options cannot be joined.
fn environment(
    given: Vec<(OsString, OsString)>,
    policy: &SanitizerPolicy,
) -> Result<Vec<(OsString, OsString)>, ExecError> {
    let mut variables = BTreeMap::new();
    for (name, value) in given {
        if name.is_empty() || name.as_bytes().contains(&b'=') {
            return Err(ExecError::VariableName(name));
        }
        variables.insert(name, value);
    }
    if let SanitizerPolicy::Enforce(symbolize) = policy {
        let user = |name: &str| {
            variables
                .get(OsStr::new(name))
                .map_or(OsStr::new(""), OsString::as_os_str)
        };
        let asan = sanitizer_options::asan(user(ASAN_OPTIONS), symbolize)?;
        let ubsan = sanitizer_options::ubsan(user(UBSAN_OPTIONS), symbolize)?;
        variables.insert(ASAN_OPTIONS.into(), asan);
        variables.insert(UBSAN_OPTIONS.into(), ubsan);
    }
    Ok(variables.into_iter().collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// @brief Builds an environment from text.
    fn build(
        given: &[(&str, &str)],
        policy: &SanitizerPolicy,
    ) -> Result<Vec<(String, String)>, ExecError> {
        let given = given
            .iter()
            .map(|(name, value)| (name.into(), value.into()))
            .collect();
        let text = |text: OsString| text.into_string().unwrap();
        environment(given, policy).map(|variables| {
            variables
                .into_iter()
                .map(|(name, value)| (text(name), text(value)))
                .collect()
        })
    }

    #[test]
    fn the_last_value_of_a_variable_counts() {
        let given = [("A", "1"), ("B", ""), ("A", "2")];
        let variables = build(&given, &SanitizerPolicy::Untouched).unwrap();
        assert_eq!(
            variables,
            [("A", "2"), ("B", "")].map(|(a, b)| (a.into(), b.into()))
        );
    }

    #[test]
    fn the_options_of_the_user_are_joined_and_not_repeated() {
        let variables = build(
            &[("UBSAN_OPTIONS", "x=1"), ("Z", "z")],
            &SanitizerPolicy::default(),
        )
        .unwrap();
        let names: Vec<&str> = variables.iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(names, ["ASAN_OPTIONS", "UBSAN_OPTIONS", "Z"]);
        assert!(variables[1].1.starts_with("x=1:abort_on_error=1:"));
    }

    #[test]
    fn a_name_that_no_variable_can_have_is_an_error() {
        for name in ["", "A=B"] {
            let error = build(&[(name, "")], &SanitizerPolicy::Untouched).unwrap_err();
            assert_eq!(
                error.to_string(),
                format!("`{name}` is not the name of a variable")
            );
            assert!(matches!(error, ExecError::VariableName(found) if found == name));
        }
    }

    #[test]
    fn a_failure_of_the_system_names_the_step() {
        for step in [
            Step::Supervise,
            Step::Input,
            Step::Capture,
            Step::Wait,
            Step::Sweep,
        ] {
            let error = during(step)(io::ErrorKind::Other.into());
            assert_eq!(error.to_string(), format!("cannot {step}"));
        }
    }
}
