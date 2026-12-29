/*
 * @file repro.rs
 * @brief Runs a target once on an input.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

//! @brief Runs a target once on an input.

use std::ffi::{OsStr, OsString};
use std::path::PathBuf;
use std::time::Duration;

use splicefuzz_core::Verdict;
use splicefuzz_engine::Reproduction;
use splicefuzz_exec::sanitizer_options::Symbolize;
use splicefuzz_exec::{
    CoreDumps, CoverageMode, ForkExec, ResourceLimits, SanitizerPolicy, Settings, TargetCommand,
};
use splicefuzz_os::file::{find_program, read_regular};
use splicefuzz_triage::{Cause, Limits, SANITIZER_SIGNAL};

use crate::limits::{self, LimitOptions};
use crate::sandbox::{Needs, SandboxOptions, SandboxReport};
use crate::{Error, target};

mod json;

/// @brief Name of the symbolizer that is looked up in `PATH`.
pub(crate) const SYMBOLIZER: &str = "llvm-symbolizer";

/// @brief The warning about a target that left processes.
pub(crate) const LEFT_BEHIND: &str =
    "not every process that the target left could be ended: some may still be running";

/// @brief Bytes that have to be left in the capture to believe that no write was
/// refused. The sanitizers and `stdio` write far less at once.
const MARGIN: u64 = 64 << 10;

/// @brief What to run, and how.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReproOptions {
    /// @brief The file with the input.
    pub input: PathBuf,
    /// @brief Most bytes that the input may have. 1 MiB by default.
    pub max_len: u64,
    /// @brief The program. A name without a slash is looked up in the `PATH` of
    /// this process.
    pub target: OsString,
    /// @brief Its arguments. `@@` stands for the path of a file with the input.
    /// Without it, the input is the standard input.
    pub args: Vec<OsString>,
    /// @brief How long it may run. 5 seconds by default.
    pub timeout: Duration,
    /// @brief Its environment. It gets nothing else, apart from the options of
    /// the sanitizers.
    pub env: Vec<(OsString, OsString)>,
    /// @brief Whether to look for a symbolizer. It does by default.
    pub symbolize: bool,
    /// @brief Whether it may leave a core dump. By default the limits of this
    /// process apply, because the dump is useful to whoever looks for the bug.
    pub core_dumps: CoreDumps,
    /// @brief Most bytes that are kept of its standard error. 1 MiB by default.
    pub capture_capacity: u64,
    /// @brief How much it may use. [`LimitOptions::default`] by default.
    pub limits: LimitOptions,
    /// @brief Where it runs. [`SandboxOptions::default`] by default, which is no sandbox
    /// until a launcher is named.
    pub sandbox: SandboxOptions,
}

impl ReproOptions {
    /// @brief Gives the default options for a target without arguments.
    ///
    /// @param input The file with the input.
    ///
    /// @param target The program.
    ///
    /// @return The options.
    #[must_use]
    pub fn new(input: impl Into<PathBuf>, target: impl Into<OsString>) -> Self {
        Self {
            input: input.into(),
            max_len: 1 << 20,
            target: target.into(),
            args: Vec::new(),
            timeout: Duration::from_secs(5),
            env: Vec::new(),
            symbolize: true,
            core_dumps: CoreDumps::Allow,
            capture_capacity: 1 << 20,
            limits: LimitOptions::default(),
            sandbox: SandboxOptions::default(),
        }
    }
}

/// @brief Who was asked to turn addresses into names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Symbolizer {
    /// @brief This program.
    Program(PathBuf),
    /// @brief Nobody, because `PATH` has no `llvm-symbolizer`.
    NotFound,
    /// @brief Nobody, because the options say so.
    Disabled,
}

impl Symbolizer {
    /// @brief Decides who does it.
    ///
    /// @param wanted Whether the options ask for one.
    ///
    /// @return The symbolizer. Names with a version, such as
    /// `llvm-symbolizer-20`, are not guessed.
    pub(crate) fn choose(wanted: bool) -> Self {
        if wanted {
            find_program(OsStr::new(SYMBOLIZER)).map_or(Self::NotFound, Self::Program)
        } else {
            Self::Disabled
        }
    }

    /// @brief Gives the setting of the sanitizers that asks for it.
    ///
    /// @return The setting.
    pub(crate) fn policy(&self) -> SanitizerPolicy {
        SanitizerPolicy::Enforce(match self {
            Self::Program(path) => Symbolize::External(path.clone()),
            Self::NotFound | Self::Disabled => Symbolize::Off,
        })
    }
}

/// @brief What is known about one run of a target.
///
/// `Serialize` writes the object that `docs/cli.md` describes.
///
/// @example
///
/// ```
/// use splicefuzz::{ReproOptions, Verdict, repro};
///
/// let input = std::env::temp_dir().join("splicefuzz-example");
/// std::fs::write(&input, "hay\nneedle\n")?;
/// let mut options = ReproOptions::new(&input, "grep");
/// options.args = vec!["needle".into(), "@@".into()];
/// let report = repro(options)?;
/// assert_eq!(report.result.verdict, Verdict::Completed { exit_code: 0 });
/// assert!(!report.result.is_contradictory());
/// # std::fs::remove_file(input)?;
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReproReport {
    /// @brief The file with the input.
    ///
    /// @warning Its name can hold anything. Escape it before it is shown.
    pub input: PathBuf,
    /// @brief Size of the input in bytes.
    pub input_len: usize,
    /// @brief Absolute path of the program that was executed.
    ///
    /// @warning Its name can hold anything. Escape it before it is shown.
    pub target: PathBuf,
    /// @brief How it ended, and what it wrote.
    pub result: Reproduction,
    /// @brief Process that was started.
    pub pid: Option<u32>,
    /// @brief Whether less than 64 KiB of the capture were left, so that the end
    /// of the standard error may be missing.
    ///
    /// A write that does not fit is refused whole, so a capture is rarely full
    /// to the last byte, and nothing says that a write was refused. A single
    /// one of more than 64 KiB can be lost without this being set.
    pub capture_near_limit: bool,
    /// @brief Who was asked to turn addresses into names.
    pub symbolizer: Symbolizer,
    /// @brief Whether every process that the target left was ended. If not, some
    /// may still be running.
    pub cleanup_complete: bool,
    /// @brief How much the target could use.
    pub limits: ResourceLimits,
    /// @brief Where the target ran.
    pub sandbox: SandboxReport,
}

impl ReproReport {
    /// @brief Tells whether the report comes from the process that was started.
    ///
    /// @return `false` if it names another one: a child wrote it, or it is
    /// forged. `None` without a report, or if the report names no process, as
    /// the one of a failed check of UndefinedBehaviorSanitizer. A match proves nothing, because a
    /// process knows its own number.
    #[must_use]
    pub fn report_pid_matches(&self) -> Option<bool> {
        let pid = self.result.report.pid()?;
        Some(self.pid == Some(pid))
    }

    /// @brief Tells whether the stack of the error has names of functions.
    ///
    /// @return `None` if there is no such stack.
    #[must_use]
    pub fn symbolized(&self) -> Option<bool> {
        let stack = self.result.report.error_stack()?;
        Some(stack.frames.iter().any(|frame| frame.function.is_some()))
    }

    /// @brief Explains why the stack of the error has no names.
    ///
    /// @return The reason, or `None` if it has them or there is no such stack.
    #[must_use]
    pub fn why_not_symbolized(&self) -> Option<&'static str> {
        if self.symbolized()? {
            return None;
        }
        Some(match self.symbolizer {
            Symbolizer::Disabled => "symbolization was turned off",
            Symbolizer::NotFound => "there is no llvm-symbolizer in PATH",
            Symbolizer::Program(_) => {
                "the symbolizer gave no names: the target may have no symbols, or it failed"
            }
        })
    }

    /// @brief Lists what deserves the look of a person.
    ///
    /// @return One sentence for each problem, without any text of the target.
    #[must_use]
    pub fn warnings(&self) -> Vec<String> {
        let mut found = Vec::new();
        if self.result.is_contradictory() {
            let ended = match self.result.verdict {
                Verdict::LimitReached { .. } => "ended at a limit",
                _ => "completed",
            };
            found.push(format!(
                "the target {ended} and there is a sanitizer report: the options of the \
                 sanitizer did not take effect, or the target wrote the report itself. \
                 This run does not show that there is no bug"
            ));
        }
        let report = &self.result.report;
        if let Some(Cause::Signal(signal)) = self.result.cause()
            && report.reports_seen() > 0
        {
            found.push(format!(
                "the target ended with signal {}, and a sanitizer ends it with signal \
                 {SANITIZER_SIGNAL}: the report is not the reason, or it is forged",
                signal.number()
            ));
        }
        if let Some(reported) = report.pid().filter(|pid| self.pid != Some(*pid)) {
            let pid = self.pid.map_or("unknown".to_owned(), |pid| pid.to_string());
            found.push(format!(
                "the report is of process {reported}, and the target was process {pid}: \
                 a child process wrote it, or it is forged"
            ));
        }
        if report.reports_seen() > 1 {
            found.push(format!(
                "the standard error has {} reports, and only the last one is shown here: \
                 an earlier one may be the real one",
                report.reports_seen()
            ));
        }
        let hidden = self.limits.hides_sanitizer(&self.result.diagnostics);
        found.extend(hidden.map(limits::no_room));
        found.extend(limits::about(&self.limits));
        found.extend(self.sandbox.warnings());
        if !self.cleanup_complete {
            found.push(LEFT_BEHIND.to_owned());
        }
        found
    }
}

/// @brief Reads the input and finds the target, without starting anything.
///
/// @param options What to run.
///
/// @return The bytes of the input, and the target with its arguments.
///
/// @retval `Err(_)` The errors of [`repro`] about the input and the arguments.
pub(crate) fn prepare(options: &ReproOptions) -> Result<(Vec<u8>, TargetCommand), Error> {
    let input = read_regular(&options.input, options.max_len).map_err(|source| Error::Input {
        path: options.input.clone(),
        source,
    })?;
    let command = TargetCommand {
        args: target::arguments(&options.args)?,
        program: target::resolve(&options.target)?,
    };
    Ok((input, command))
}

/// @brief Runs a target once on an input and says what is known about the run.
///
/// The input is read before anything is started. The target gets an environment
/// with only the variables of the options and those of the sanitizers. The
/// symbolizer is started by the target and has the same environment, so the
/// variable `DEBUGINFOD_URLS` of the user does not reach it.
///
/// @param options What to run, and how.
///
/// @return The verdict, the report and what is odd about them.
///
/// @retval `Err(Error::Input { .. })` The input is missing, is not a regular
/// file, is a link, or is too large.
///
/// @retval `Err(Error::Placeholder(_))` An argument has `@@` and something else.
///
/// @retval `Err(Error::TargetNotFound(_))` The program is not in `PATH`.
///
/// @retval `Err(Error::Execution(_))` The variables or the limits are not valid, or
/// the target could not be run.
///
/// @warning Without the sandbox of the options, or where the system allows none, the
/// target can do whatever this process can. In it, it can still read every file that
/// this process can read and that is not hidden.
pub fn repro(options: ReproOptions) -> Result<ReproReport, Error> {
    let (input, command) = prepare(&options)?;
    let program = command.program.clone();
    let symbolizer = Symbolizer::choose(options.symbolize);
    let limits = options.limits.resolve(&program);
    let confined = options.sandbox.resolve()?;
    let mut confined = confined.about(&command.args, Some(&symbolizer));
    let mut settings = Settings {
        timeout: options.timeout,
        capture_capacity: options.capture_capacity,
        env: options.env,
        core_dumps: options.core_dumps,
        sanitizers: symbolizer.policy(),
        coverage: CoverageMode::Off,
        limits,
        sandbox: None,
    };
    // It has the input, and writes no file.
    let plans = ForkExec::plans(&command, &settings)?;
    confined.enclose(Needs::nothing(&program, plans))?;
    settings.sandbox = confined.sandbox;
    let mut executor = ForkExec::new(command, settings)?;
    let result = splicefuzz_engine::repro(&mut executor, &input, &Limits::default())?;
    Ok(ReproReport {
        input: options.input,
        input_len: input.len(),
        target: program,
        pid: executor.last_pid(),
        capture_near_limit: is_near_limit(&result.diagnostics, options.capture_capacity),
        symbolizer,
        cleanup_complete: executor.last_sweep().is_some_and(|sweep| sweep.complete),
        limits,
        sandbox: confined.report,
        result,
    })
}

/// @brief Tells whether the end of what a target wrote may be missing.
///
/// @param diagnostics What was kept.
///
/// @param capacity Most bytes that are kept.
///
/// @return Whether less than [`MARGIN`] was left.
pub(crate) fn is_near_limit(diagnostics: &[u8], capacity: u64) -> bool {
    let captured = u64::try_from(diagnostics.len()).unwrap_or(u64::MAX);
    captured.saturating_add(MARGIN) > capacity
}
