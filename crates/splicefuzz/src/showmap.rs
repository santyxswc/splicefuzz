/*
 * @file showmap.rs
 * @brief Lists what an input reaches in a target.
 * @author Santiago Caicedo
 * @date 2026-12-26
 * @since 0.3.0
 * @copyright Apache-2.0
 */

//! @brief Lists what an input reaches in a target.

use std::ffi::OsString;
use std::os::unix::ffi::OsStrExt as _;
use std::path::PathBuf;
use std::time::Duration;

use splicefuzz_core::Escaped;
use splicefuzz_engine::{Place, Reached, Shown};
use splicefuzz_exec::{
    CoverageMode, ForkExec, LlvmSymbolizer, ResourceLimits, SanitizerPolicy, Settings, Step,
    TargetGuards,
};
use splicefuzz_os::file::check_program;
use splicefuzz_proto::AddressTable;

use crate::fuzz::{MAX_EDGES, report};
use crate::repro::{self, ReproOptions, Symbolizer};
use crate::sandbox::SandboxReport;
use crate::{Error, ExecError, Verdict, limits, target};

mod comparisons;
mod json;

pub use comparisons::{ComparisonsReport, comparisons};

/// @brief Why the process that reads what the target writes keeps its rights here.
const NOT_CONFINED: &str = "this command starts a symbolizer on files that the target names";

/// @brief How long the symbolizer may take for all the modules together.
const SYMBOLIZER_BUDGET: Duration = Duration::from_secs(60);

/// @brief Most modules without names that have a warning of their own.
const NAMED: usize = 10;

/// @brief Longest path, in bytes, that a warning repeats.
const SHOWN: usize = 4096;

/// @brief What to run, and how.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShowmapOptions {
    /// @brief The input and the target. They mean the same as for
    /// [`repro`](crate::repro()), with the same defaults.
    pub run: ReproOptions,
    /// @brief Most guards that the target may have. [`MAX_EDGES`] by default.
    pub max_edges: u32,
    /// @brief The symbolizer, if [`ReproOptions::symbolize`] asks for one. A
    /// name without a slash is looked up in the `PATH` of this process.
    /// `llvm-symbolizer` by default.
    pub symbolizer: OsString,
}

impl ShowmapOptions {
    /// @brief Adds the default options to those of a run.
    ///
    /// @param run The input and the target.
    ///
    /// @return The options.
    #[must_use]
    pub fn new(run: ReproOptions) -> Self {
        Self {
            run,
            max_edges: MAX_EDGES,
            symbolizer: repro::SYMBOLIZER.into(),
        }
    }

    /// @brief Finds the symbolizer.
    ///
    /// @return Who is asked for names.
    fn choose(&self) -> Symbolizer {
        if !self.run.symbolize {
            return Symbolizer::Disabled;
        }
        target::resolve(&self.symbolizer)
            .ok()
            .filter(|program| check_program(program).is_ok())
            .map_or(Symbolizer::NotFound, Symbolizer::Program)
    }
}

/// @brief What an input reaches.
///
/// `Serialize` writes the object that `docs/cli.md` describes. There is no time,
/// no process number and no address of the process in it, so two runs that reach
/// the same give the same report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShowmapReport {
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
    /// @brief How the execution ended.
    pub verdict: Verdict,
    /// @brief What the target said about its guards.
    pub guards: TargetGuards,
    /// @brief The paths of the modules, which [`Place::module`] counts from 0.
    ///
    /// @warning The target chose them. Escape them before they are shown.
    pub modules: Vec<Vec<u8>>,
    /// @brief The positions with a count, in their order.
    pub reached: Vec<Reached>,
    /// @brief The modules without names, and why.
    pub unnamed: Vec<(usize, String)>,
    /// @brief Who was asked for names.
    pub symbolizer: Symbolizer,
    /// @brief Whether every process that the target left was ended. If not, some
    /// may still be running.
    pub cleanup_complete: bool,
    /// @brief How much the target could use.
    pub limits: ResourceLimits,
    /// @brief Where the target ran.
    pub sandbox: SandboxReport,
}

impl ShowmapReport {
    /// @brief Gives the path of a module.
    ///
    /// @param place A place of this report.
    ///
    /// @return The path, escaped.
    #[must_use]
    pub fn module(&self, place: &Place) -> Escaped<'_> {
        Escaped::new(self.modules.get(place.module).map_or(b"", Vec::as_slice))
    }

    /// @brief Lists what deserves the look of a person.
    ///
    /// @return One sentence for each problem, in printable ASCII.
    #[must_use]
    pub fn warnings(&self) -> Vec<String> {
        let mut found: Vec<String> = report::about(self.guards)
            .into_iter()
            .map(str::to_owned)
            .collect();
        found.extend(about_names(&self.symbolizer, &self.modules, &self.unnamed));
        found.extend(limits::about(&self.limits));
        found.extend(self.sandbox.warnings());
        if !self.cleanup_complete {
            found.push(repro::LEFT_BEHIND.to_owned());
        }
        found
    }
}

/// @brief Runs a target once on an input and lists the edges that it reached.
///
/// The target is started three times: to ask how many guards it has, to ask
/// where they are, and to run the input. The first two end before its `main`.
///
/// @param options What to run, and how.
///
/// @return The verdict and the positions with a count.
///
/// @retval `Err(_)` The errors of [`repro`](crate::repro()). With
/// [`ExecError::Greeting`] the target is not instrumented, or its coverage
/// cannot be read. With [`ExecError::Table`] it did not say where its edges are.
///
/// @warning Without the sandbox of the options, or where the system allows none, the
/// target can do whatever this process can. In it, it can still read every file that
/// this process can read and that is not hidden. The
/// symbolizer reads the debug information of the target, in the same sandbox.
pub fn showmap(options: ShowmapOptions) -> Result<ShowmapReport, Error> {
    let Prepared {
        mut executor,
        input,
        program,
        table,
        modules,
        symbolizer,
        mut lookup,
        path,
        limits,
        sandbox,
    } = prepare(options)?;
    let Shown {
        verdict,
        reached,
        unnamed,
    } = splicefuzz_engine::showmap(
        &mut executor,
        &input,
        &modules,
        |position| locate(table.as_ref()?, position),
        lookup.as_mut(),
    )?;
    // An executor with coverage always knows them.
    let guards = executor.guards().unwrap_or(TargetGuards {
        guards: 0,
        late_guards: 0,
        late_module: false,
        unplaced: false,
        has_log: false,
    });
    Ok(ShowmapReport {
        input: path,
        input_len: input.len(),
        target: program,
        verdict,
        guards,
        modules,
        reached,
        unnamed: explained(unnamed),
        symbolizer,
        cleanup_complete: executor.last_sweep().is_some_and(|sweep| sweep.complete),
        limits,
        sandbox,
    })
}

/// @brief A target that has said where its code is, and has run nothing yet.
struct Prepared {
    /// @brief Runs it.
    executor: ForkExec,
    /// @brief The input.
    input: Vec<u8>,
    /// @brief The file with it.
    path: PathBuf,
    /// @brief The program.
    program: PathBuf,
    /// @brief Where its guards are.
    table: Option<AddressTable>,
    /// @brief The paths of its modules.
    modules: Vec<Vec<u8>>,
    /// @brief Who is asked for names.
    symbolizer: Symbolizer,
    /// @brief The same, ready to answer.
    lookup: Option<LlvmSymbolizer>,
    /// @brief How much it may use.
    limits: ResourceLimits,
    /// @brief Where it and the symbolizer run.
    sandbox: SandboxReport,
}

/// @brief Reads the input and asks the target about itself.
///
/// @param options What to run, and how.
///
/// @return The target.
///
/// @retval `Err(_)` The errors of [`showmap`].
fn prepare(options: ShowmapOptions) -> Result<Prepared, Error> {
    let (input, command) = repro::prepare(&options.run)?;
    let program = command.program.clone();
    let symbolizer = options.choose();
    let limits = options.run.limits.resolve(&program);
    let confined = options.run.sandbox.resolve()?.open(NOT_CONFINED);
    // The symbolizer is a program of this process, and is there although it is hidden.
    let confined = confined.about(&command.args, None);
    let settings = Settings {
        timeout: options.run.timeout,
        capture_capacity: options.run.capture_capacity,
        env: options.run.env,
        core_dumps: options.run.core_dumps,
        // `repro` reads the reports.
        sanitizers: SanitizerPolicy::default(),
        coverage: CoverageMode::Guards {
            maximum: options.max_edges,
        },
        limits,
        sandbox: confined.sandbox.clone(),
    };
    let mut executor = ForkExec::new(command, settings)?;
    let table = executor.addresses()?;
    let lookup = match &symbolizer {
        Symbolizer::Program(path) => {
            let lookup = LlvmSymbolizer::new(path.clone(), SYMBOLIZER_BUDGET);
            let lookup = lookup.map_err(|source| ExecError::System {
                step: Step::Supervise,
                source,
            })?;
            Some(lookup.within(confined.sandbox))
        }
        Symbolizer::NotFound | Symbolizer::Disabled => None,
    };
    let modules = table.as_ref().map_or_else(Vec::new, |table| {
        // The C library gives no path for the program itself.
        let own = program.as_os_str().as_bytes();
        let paths = table
            .modules()
            .iter()
            .map(|module| match module.path_bytes() {
                b"" => own.to_vec(),
                path => path.to_vec(),
            });
        paths.collect()
    });
    Ok(Prepared {
        executor,
        input,
        path: options.run.input,
        program,
        table,
        modules,
        symbolizer,
        lookup,
        limits,
        sandbox: confined.report,
    })
}

/// @brief Explains why some places have no names.
///
/// @param symbolizer Who was asked.
///
/// @param modules The paths of the modules.
///
/// @param unnamed The modules without names, and why.
///
/// @return One sentence for each problem, in printable ASCII.
fn about_names(
    symbolizer: &Symbolizer,
    modules: &[Vec<u8>],
    unnamed: &[(usize, String)],
) -> Vec<String> {
    let mut found = Vec::new();
    if *symbolizer == Symbolizer::NotFound {
        found.push(
            "no symbolizer was found, so there are no names and lines: install \
             llvm-symbolizer in PATH, or name one in SPLICEFUZZ_SYMBOLIZER"
                .to_owned(),
        );
    }
    for (index, reason) in unnamed.iter().take(NAMED) {
        let path = modules.get(*index).map_or(b"".as_slice(), Vec::as_slice);
        found.push(format!(
            "there are no names for {}: {reason}",
            Escaped::truncated(path, SHOWN)
        ));
    }
    let more = unnamed.len().saturating_sub(NAMED);
    if more > 0 {
        found.push(format!("there are no names for {more} more modules"));
    }
    found
}

/// @brief Turns the errors of a symbolizer into sentences.
///
/// @param unnamed The modules without names, and why.
///
/// @return The same, in printable ASCII.
fn explained<E: std::error::Error>(unnamed: Vec<(usize, E)>) -> Vec<(usize, String)> {
    unnamed
        .into_iter()
        .map(|(module, error)| (module, reasons(&error)))
        .collect()
}

/// @brief Finds a position in the table of addresses.
///
/// @param table The table.
///
/// @param position The position.
///
/// @return Where it is, or `None` if nobody knows.
fn locate(table: &AddressTable, position: usize) -> Option<Place> {
    let location = table.locate(u32::try_from(position).ok()?)?;
    // The table gives a reference to one of its own modules.
    let module = table
        .modules()
        .iter()
        .position(|module| std::ptr::eq(module, location.module))?;
    Some(Place {
        module,
        offset: location.offset,
        is_function: location.is_function,
        symbol: None,
    })
}

/// @brief Joins an error and its causes in one line.
///
/// @param error The error.
///
/// @return The messages, from the outermost to the first cause, in printable
/// ASCII.
fn reasons(error: &dyn std::error::Error) -> String {
    let causes = std::iter::successors(Some(error), |error| error.source());
    let messages: Vec<String> = causes
        .map(|error| Escaped::new(error.to_string().as_bytes()).to_string())
        .collect();
    messages.join(": ")
}
