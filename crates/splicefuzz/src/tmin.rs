/*
 * @file tmin.rs
 * @brief Makes an input smaller and keeps what it shows.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.7.0
 * @copyright Apache-2.0
 */

//! @brief Makes an input smaller and keeps what it shows.

use std::io;
use std::path::{Path, PathBuf};

use splicefuzz_core::Verdict;
use splicefuzz_engine::{
    KeptPositions, Minimized, Oracle, SameEdges, SameSignature, TminConfig, TminEnd, TminError,
};
use splicefuzz_exec::{CoreDumps, CoverageMode, ForkExec, SanitizerPolicy, Settings};
use splicefuzz_os::directory::{Directory, DirectoryError, Operation};
use splicefuzz_os::reserved::Reserved;
use splicefuzz_triage::{Signature, SignaturePolicy};

use crate::fuzz::MAX_EDGES;
use crate::limits;
use crate::repro::{LEFT_BEHIND, ReproOptions, Symbolizer, prepare};
use crate::sandbox::{Needs, SandboxReport};
use crate::watched::Watched;
use crate::{Error, ExecError, GreetingError, ResourceLimits, save_new};

mod json;

/// @brief What a smaller input has to keep.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Keep {
    /// @brief The signature of the crash or of the hang, made with this policy.
    Signature(SignaturePolicy),
    /// @brief The edges that it reaches, however often. The target has to complete, and
    /// to be one that [`cc`](crate::cc()) built.
    Edges {
        /// @brief Most guards that the target may have.
        max_edges: u32,
    },
}

impl Keep {
    /// @brief The edges, with [`MAX_EDGES`].
    pub const EDGES: Self = Self::Edges {
        max_edges: MAX_EDGES,
    };
}

impl Default for Keep {
    /// @brief The signature, with the policy that a triage has.
    ///
    /// @return The value.
    fn default() -> Self {
        Self::Signature(SignaturePolicy::default())
    }
}

/// @brief What to make smaller, and how.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TminOptions {
    /// @brief The input and the target. They mean the same as for
    /// [`repro`](crate::repro()), with the same defaults, except that no run leaves a
    /// core dump: there can be thousands of crashes.
    pub run: ReproOptions,
    /// @brief The file for the result. It must not exist.
    pub output: PathBuf,
    /// @brief What is kept.
    pub keep: Keep,
    /// @brief Most smaller inputs that are run. By default 10000, or 200 if the input
    /// makes the target hang, because each one can take the whole deadline.
    pub budget: Option<u64>,
}

impl TminOptions {
    /// @brief Adds the default options to those of a run.
    ///
    /// @param run The input and the target.
    ///
    /// @param output The file for the result.
    ///
    /// @return The options.
    #[must_use]
    pub fn new(run: ReproOptions, output: impl Into<PathBuf>) -> Self {
        Self {
            run,
            output: output.into(),
            keep: Keep::default(),
            budget: None,
        }
    }
}

/// @brief What was kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kept {
    /// @brief This signature.
    Signature {
        /// @brief The signature.
        signature: Signature,
        /// @brief How it was made.
        policy: SignaturePolicy,
    },
    /// @brief These edges.
    Edges(KeptPositions),
}

/// @brief What became of an input.
///
/// `Serialize` writes the object that `docs/cli.md` describes. There is no time in it, so
/// that two reductions that give the same have the same report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TminReport {
    /// @brief The file with the input.
    ///
    /// @warning Its name can hold anything. Escape it before it is shown.
    pub input: PathBuf,
    /// @brief Size of the input in bytes.
    pub input_len: usize,
    /// @brief The file with the result.
    ///
    /// @warning Its name can hold anything. Escape it before it is shown.
    pub output: PathBuf,
    /// @brief Absolute path of the program that was executed.
    ///
    /// @warning Its name can hold anything. Escape it before it is shown.
    pub target: PathBuf,
    /// @brief The result, and what it took.
    pub result: Minimized<Kept>,
    /// @brief Most smaller inputs that could be run.
    pub budget: u64,
    /// @brief Whether every process that the target left was ended. If not, some may
    /// still be running.
    pub cleanup_complete: bool,
    /// @brief How much the target could use.
    pub limits: ResourceLimits,
    /// @brief Where the target ran.
    pub sandbox: SandboxReport,
}

impl TminReport {
    /// @brief Lists what deserves the look of a person.
    ///
    /// @return One sentence for each problem, in printable ASCII.
    #[must_use]
    pub fn warnings(&self) -> Vec<String> {
        let mut found = Vec::new();
        match &self.result.kept {
            Kept::Signature { signature, .. } if signature.frames().is_empty() => {
                found.push(format!(
                    "the signature has no frame, so all that is kept is \"{}\": the result can \
                     show another bug that ends the target in the same way",
                    signature.kind()
                ));
            }
            Kept::Edges(positions) if !positions.sometimes.is_empty() => {
                found.push(format!(
                    "the input does not reach the same each time: {} of its edges do not count",
                    positions.sometimes.len()
                ));
            }
            _ => {}
        }
        if self.result.end == TminEnd::Budget {
            found.push(format!(
                "the budget of {} executions ended before a fixed point: a larger one can give a \
                 smaller result",
                self.budget
            ));
        }
        found.extend(limits::about(&self.limits));
        found.extend(self.sandbox.warnings());
        if !self.cleanup_complete {
            found.push(LEFT_BEHIND.to_owned());
        }
        found
    }
}

/// @brief Makes an input smaller while the target does the same with it.
///
/// The input is run three times first. The first run says what is kept, and if another one
/// does not do the same, nothing is tried. Then blocks are removed, from large to small,
/// and what is left is replaced with the character `0` where it does not matter. See
/// [`splicefuzz_engine::tmin`].
///
/// @param options The input, the target and what to keep.
///
/// @return What became of the input. The result was written, also if it is not smaller.
///
/// @retval `Err(Error::Input { .. })` The input is missing, is not a regular file, is a
/// link, or is too large.
///
/// @retval `Err(Error::Placeholder(_))` An argument has `@@` and something else.
///
/// @retval `Err(Error::TargetNotFound(_))` The program is not in `PATH`.
///
/// @retval `Err(Error::NewFile { .. })` Something has the name of the result, or it cannot
/// be written. The name is looked at before the first run too.
///
/// @retval `Err(Error::Execution(_))` The target could not be run, or was not built with
/// [`cc`](crate::cc()) and the edges are wanted, or a sanitizer in it cannot start with the
/// limit on memory.
///
/// @retval `Err(Error::NoSignature(_))` The target completes or goes over a limit, and the signature is wanted.
///
/// @retval `Err(Error::NoEdges(_))` It does not, and the edges are wanted.
///
/// @retval `Err(Error::Unstable { .. })` The input does not do the same each time.
///
/// @warning Without the sandbox of the options, or where the system allows none, the
/// target can do whatever this process can. In it, it can still read every file that
/// this process can read and that is not hidden.
pub fn tmin(options: TminOptions) -> Result<TminReport, Error> {
    let TminOptions { run, output, .. } = &options;
    let (input, command) = prepare(run)?;
    if output.symlink_metadata().is_ok() {
        return Err(Error::NewFile {
            path: output.clone(),
            source: DirectoryError::Exists,
        });
    }
    check_parent(output)?;
    run.sandbox.keep_from([output])?;
    let target = command.program.clone();
    let mut confined = run.sandbox.resolve()?.about(&command.args, None);
    let (sanitizers, coverage) = match options.keep {
        Keep::Signature(_) => {
            let symbolizer = Symbolizer::choose(run.symbolize);
            confined = confined.about(&command.args, Some(&symbolizer));
            (symbolizer.policy(), CoverageMode::Off)
        }
        Keep::Edges { max_edges } => (
            SanitizerPolicy::default(),
            CoverageMode::Guards { maximum: max_edges },
        ),
    };
    let limits = run.limits.resolve(&target);
    let mut settings = Settings {
        timeout: run.timeout,
        capture_capacity: run.capture_capacity,
        env: run.env.clone(),
        core_dumps: CoreDumps::Suppress,
        sanitizers,
        coverage,
        limits,
        sandbox: None,
    };
    let reserved = confined.encloses().then(|| Reserved::file(output));
    let reserved = reserved.transpose().map_err(not_written(output))?;
    let plans = ForkExec::plans(&command, &settings)?;
    confined.enclose(Needs {
        reserved: reserved.as_ref(),
        ..Needs::nothing(&target, plans)
    })?;
    settings.sandbox = confined.sandbox;
    let mut executor = Watched::new(ForkExec::new(command, settings)?, limits);
    let mut config = TminConfig::default();
    if let Some(budget) = options.budget {
        config.budget = budget;
        config.hang_budget = budget;
    }
    let result = match options.keep {
        Keep::Signature(policy) => {
            let wrap = |signature| Kept::Signature { signature, policy };
            reduce(&mut executor, &input, &SameSignature(policy), config, wrap)
        }
        Keep::Edges { .. } => reduce(&mut executor, &input, &SameEdges, config, Kept::Edges),
    };
    if let Some(limit) = executor.no_room {
        // It did not start, so what it did says nothing about the input.
        return Err(Error::Execution(ExecError::Greeting {
            program: target,
            source: GreetingError::NoAddressSpace(limit),
        }));
    }
    let result = result.map_err(|error| match (error, options.keep) {
        (TminError::Executor(error), _) => Error::Execution(error),
        (TminError::Nothing { .. }, Keep::Signature(_)) => Error::NoSignature(run.input.clone()),
        (TminError::Nothing { .. }, Keep::Edges { .. }) => Error::NoEdges(run.input.clone()),
        (TminError::Unstable { run: number, .. }, _) => Error::Unstable {
            input: run.input.clone(),
            run: number,
        },
    })?;
    match &reserved {
        Some(reserved) => reserved.save(&result.bytes).map_err(not_written(output))?,
        None => save_new(output, &result.bytes)?,
    }
    Ok(TminReport {
        input_len: input.len(),
        target,
        budget: if result.verdict == Verdict::TimedOut {
            config.hang_budget
        } else {
            config.budget
        },
        cleanup_complete: !executor.left_behind,
        limits,
        sandbox: confined.report,
        result,
        input: options.run.input,
        output: options.output,
    })
}

/// @brief Names the result in an error.
///
/// @param output The file.
///
/// @return A function that describes the failure.
fn not_written(output: &Path) -> impl Fn(io::Error) -> Error {
    move |source| Error::NewFile {
        path: output.to_owned(),
        source: match source.kind() {
            io::ErrorKind::AlreadyExists => DirectoryError::Exists,
            _ => DirectoryError::System {
                operation: Operation::CreateFile,
                source,
            },
        },
    }
}

/// @brief Checks that the directory of a new file is there, before anything is run.
///
/// @param output The file.
///
/// @return Nothing.
///
/// @retval `Err(Error::NewFile { .. })` It cannot be opened.
fn check_parent(output: &std::path::Path) -> Result<(), Error> {
    let parent = match output.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => std::path::Path::new("."),
    };
    // The link itself is not opened, and `save_new` follows it.
    let parent = parent.canonicalize().unwrap_or_else(|_| parent.to_owned());
    Directory::open(&parent)
        .map(drop)
        .map_err(|source| Error::NewFile {
            path: output.to_owned(),
            source,
        })
}

/// @brief Makes the input smaller with an oracle.
///
/// @param executor Runs the target.
///
/// @param input The input.
///
/// @param oracle Decides what is kept.
///
/// @param config How often the target is run.
///
/// @param wrap Turns what the oracle keeps into the form of the report.
///
/// @return The result.
///
/// @retval `Err(_)` The same as [`splicefuzz_engine::tmin`].
fn reduce<O: Oracle>(
    executor: &mut Watched,
    input: &[u8],
    oracle: &O,
    config: TminConfig,
    wrap: impl FnOnce(O::Kept) -> Kept,
) -> Result<Minimized<Kept>, TminError<ExecError>> {
    let result = splicefuzz_engine::tmin(executor, input, oracle, config)?;
    Ok(Minimized {
        bytes: result.bytes,
        kept: wrap(result.kept),
        verdict: result.verdict,
        checks: result.checks,
        candidates: result.candidates,
        accepted: result.accepted,
        others: result.others,
        end: result.end,
    })
}
