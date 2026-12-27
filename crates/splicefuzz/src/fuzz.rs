/*
 * @file fuzz.rs
 * @brief Fuzzes a target, and keeps what is needed to do it again.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

//! @brief Fuzzes a target, and keeps what is needed to do it again.

use std::ffi::OsString;
use std::num::{NonZeroU64, NonZeroUsize};
use std::path::PathBuf;
use std::time::Duration;

use splicefuzz_core::coverage::Buckets;
use splicefuzz_engine::{
    Budget, CampaignConfig, CampaignError, CoverageFeedback, EventSink, Executor as _, Ports,
    ProgressInterval, StopSignal, Uniform, campaign,
};
use splicefuzz_exec::{
    CoreDumps, CoverageMode, ExecError, ForkExec, SanitizerPolicy, Settings, SpawnError,
    TargetCommand,
};
use splicefuzz_monitor::JsonLines;
use splicefuzz_mutators::{Havoc, HavocConfig};
use splicefuzz_os::{file, random};
use splicefuzz_store::{Campaign, SeedLimits, Seeds, StoreLimits, load_seeds};

use crate::{Error, target};

mod parameters;
mod ports;
pub(crate) mod report;

pub use ports::StopOnSignal;
pub use report::FuzzReport;

use ports::{Log, Stopwatch, Swept};

/// @brief The largest [`FuzzOptions::max_len`]: 256 MiB, as much as all the
/// seeds of a campaign can have together.
pub const MAX_LEN: u32 = 1 << 28;

/// @brief Most guards that a target may have by default: 1048576.
///
/// It is a limit and not a size: a campaign reserves one byte for each guard
/// that the target has. With as many as this, reading and clearing the counts
/// takes about a tenth of the time that a process needs to start and end.
pub const MAX_EDGES: u32 = 1 << 20;

/// @brief Executions between two reports of progress in a deterministic
/// campaign.
const PROGRESS_EXECUTIONS: NonZeroU64 = NonZeroU64::new(1000).unwrap();

/// @brief Time between two reports of progress in the others.
const PROGRESS_TIME: Duration = Duration::from_secs(1);

/// @brief What to fuzz, and how.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FuzzOptions {
    /// @brief The directory with the seeds. Only the regular files directly in
    /// it are read.
    pub seeds: PathBuf,
    /// @brief The output directory. It must not exist, or be empty.
    pub output: PathBuf,
    /// @brief The program. A name without a slash is looked up in the `PATH` of
    /// this process.
    pub target: OsString,
    /// @brief Its arguments. `@@` stands for the path of a file with the input.
    /// Without it, the input is the standard input.
    pub args: Vec<OsString>,
    /// @brief Its environment. It gets nothing else, apart from the options of
    /// the sanitizers.
    pub env: Vec<(OsString, OsString)>,
    /// @brief How long one execution may take. 1 second by default.
    pub timeout: Duration,
    /// @brief Most bytes of an input, up to [`MAX_LEN`]. 1 MiB by default. A
    /// longer seed is not used, and no longer input is made.
    pub max_len: u32,
    /// @brief The seed of every random decision. By default the system gives
    /// one.
    pub seed: Option<u64>,
    /// @brief When the campaign ends by itself. By default it never does.
    pub budget: Option<Budget>,
    /// @brief Whether nothing may depend on the clock. A budget that is a time
    /// is then refused, and the progress is reported by executions.
    pub deterministic: bool,
    /// @brief Most findings that are saved for each way of ending. 8 by default.
    pub max_findings: NonZeroUsize,
    /// @brief Whether the inputs that reach something new are kept, which needs a
    /// target that [`cc`](crate::cc()) built. By default they are, with at most
    /// [`MAX_EDGES`] guards. With [`CoverageMode::Off`] the campaign is blind.
    pub coverage: CoverageMode,
    /// @brief How the counts of a trace are grouped. [`Buckets::Classic`] by
    /// default. It changes nothing in a blind campaign.
    pub buckets: Buckets,
    /// @brief Most bytes that are kept of the standard error of one execution.
    /// 1 MiB by default.
    pub capture_capacity: u64,
}

impl FuzzOptions {
    /// @brief Gives the default options for a target without arguments.
    ///
    /// @param seeds The directory with the seeds.
    ///
    /// @param output The output directory.
    ///
    /// @param target The program.
    ///
    /// @return The options.
    #[must_use]
    pub fn new(
        seeds: impl Into<PathBuf>,
        output: impl Into<PathBuf>,
        target: impl Into<OsString>,
    ) -> Self {
        let engine = CampaignConfig::new(0, Budget::Executions(0));
        Self {
            seeds: seeds.into(),
            output: output.into(),
            target: target.into(),
            args: Vec::new(),
            env: Vec::new(),
            timeout: Duration::from_secs(1),
            max_len: 1 << 20,
            seed: None,
            budget: None,
            deterministic: false,
            max_findings: engine.max_findings_per_kind,
            coverage: CoverageMode::Guards { maximum: MAX_EDGES },
            buckets: engine.buckets,
            capture_capacity: 1 << 20,
        }
    }

    /// @brief Builds the configuration of the engine.
    ///
    /// @param seed The seed.
    ///
    /// @return The configuration. Without a budget it has the largest number of
    /// executions, which no campaign reaches.
    ///
    /// @retval `Err(Error::TimeBudget)` The options contradict each other.
    fn config(&self, seed: u64) -> Result<CampaignConfig, Error> {
        let budget = self.budget.unwrap_or(Budget::Executions(u64::MAX));
        let config = CampaignConfig {
            progress: if self.deterministic {
                ProgressInterval::Executions(PROGRESS_EXECUTIONS)
            } else {
                ProgressInterval::Duration(PROGRESS_TIME)
            },
            max_findings_per_kind: self.max_findings,
            buckets: self.buckets,
            ..CampaignConfig::new(seed, budget)
        };
        if self.deterministic && !config.is_deterministic() {
            return Err(Error::TimeBudget);
        }
        Ok(config)
    }

    /// @brief Prepares the executor, and finds mistakes before anything is
    /// written. With coverage, the target answers a greeting here.
    ///
    /// @return The executor, and the absolute path of the program.
    ///
    /// @retval `Err(_)` The errors of [`fuzz`] about the target.
    fn executor(&self) -> Result<(ForkExec, PathBuf), Error> {
        let command = TargetCommand {
            args: target::arguments(&self.args)?,
            program: target::resolve(&self.target)?,
        };
        let program = command.program.clone();
        let settings = Settings {
            timeout: self.timeout,
            capture_capacity: self.capture_capacity,
            env: self.env.clone(),
            // A fuzzer reaches the same crash thousands of times.
            core_dumps: CoreDumps::Suppress,
            // Names cost another process for each crash. `repro` gives them.
            sanitizers: SanitizerPolicy::default(),
            coverage: self.coverage,
        };
        file::check_program(&program).map_err(|source| ExecError::Start {
            program: program.clone(),
            source: SpawnError::Execute(source),
        })?;
        let executor = ForkExec::new(command, settings)?;
        Ok((executor, program))
    }
}

/// @brief Fuzzes a target until the budget is spent or a stop is requested.
///
/// The seeds are run first. Then random changes of them are, and an input that
/// makes the target crash or time out is saved in the output directory, with
/// where it comes from. An input that reaches something new is saved too, and is
/// changed like a seed, unless the campaign is blind. What decides the campaign is written there too, in
/// `splicefuzz/parameters`, and what happens in it, in `events.jsonl`. The
/// layout is specified in `docs/output-directory.md`.
///
/// With the same seed, seeds, options and target, two campaigns that run the
/// same number of executions save the same inputs under the same names, if what
/// the target does depends only on its input and nothing times out.
///
/// @param options What to fuzz, and how.
///
/// @param stop Asked before each execution whether to end. [`StopOnSignal`] is
/// one.
///
/// @param watcher Is told what happens, after the log. `()` ignores it.
///
/// @return What was done, and what deserves the look of a person. An error of
/// the log is part of it: it does not end the campaign.
///
/// @retval `Err(Error::Placeholder(_))` An argument has `@@` and something else.
///
/// @retval `Err(Error::TargetNotFound(_))` The program is not in `PATH`.
///
/// @retval `Err(Error::Execution(_))` The variables are not valid, or the
/// program cannot be executed. With [`ExecError::Greeting`], it is not
/// instrumented or its coverage cannot be read. Nothing was written.
///
/// @retval `Err(Error::TimeBudget)` A deterministic campaign has a budget that
/// is a time.
///
/// @retval `Err(Error::MaxLen { .. })` The maximum length is over [`MAX_LEN`].
///
/// @retval `Err(Error::Seeds(_))` The directory of the seeds cannot be read.
///
/// @retval `Err(Error::NoSeeds { .. })` It has no file that can be used.
///
/// @retval `Err(Error::NoUsableSeed { .. })` Every seed is a finding.
///
/// @retval `Err(Error::Output(_))` The output directory was refused or cannot be
/// written.
///
/// @retval `Err(Error::Random(_))` The system gave no seed.
///
/// @retval `Err(Error::Campaign(_))` The target could not be run, or something
/// could not be saved. What was saved before stays.
///
/// @warning The target is not confined. It can do whatever this process can.
///
/// @example
///
/// ```
/// use splicefuzz::{Budget, CoverageMode, FuzzOptions, StopSignal, fuzz, lineage};
///
/// /// Lets the budget end the campaign.
/// struct Never;
///
/// impl StopSignal for Never {
///     fn is_requested(&self) -> bool {
///         false
///     }
/// }
///
/// # let root = std::env::temp_dir().join(format!("fuzz-example-{}", std::process::id()));
/// # std::fs::create_dir(&root)?;
/// std::fs::create_dir(root.join("seeds"))?;
/// std::fs::write(root.join("seeds/a"), "hello\n")?;
/// // It ends with a signal if the first letter is not an `h` any more.
/// let mut options = FuzzOptions::new(root.join("seeds"), root.join("out"), "sh");
/// options.args = ["-c", "read line; case $line in h*) ;; *) kill -9 $$ ;; esac"]
///     .map(Into::into)
///     .to_vec();
/// // A shell is not built with `splicefuzz cc`.
/// options.coverage = CoverageMode::Off;
/// options.budget = Some(Budget::Executions(200));
/// options.seed = Some(1);
/// # options.timeout = std::time::Duration::from_secs(120);
/// let report = fuzz(options, Never, ())?;
/// assert_eq!(report.summary.executions, 200);
/// assert!(report.has_findings());
///
/// let saved = lineage(&root.join("out/crashes/id:000000,sig:09"))?;
/// assert_ne!(saved.bytes.first(), Some(&b'h'));
/// # std::fs::remove_dir_all(root)?;
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn fuzz<T: StopSignal, V: EventSink>(
    options: FuzzOptions,
    stop: T,
    watcher: V,
) -> Result<FuzzReport, Error> {
    if options.max_len > MAX_LEN {
        return Err(Error::MaxLen { maximum: MAX_LEN });
    }
    let seed = match options.seed {
        Some(seed) => seed,
        None => random::number()?,
    };
    let config = options.config(seed)?;
    let (executor, program) = options.executor()?;
    let limits = SeedLimits {
        max_input_len: options.max_len,
        ..SeedLimits::default()
    };
    let Seeds { seeds, skipped } = load_seeds(&options.seeds, &limits)?;
    if seeds.is_empty() {
        return Err(Error::NoSeeds {
            path: options.seeds,
            skipped,
        });
    }

    let seeds_used = seeds.len();
    let havoc = HavocConfig {
        max_len: options.max_len,
        ..HavocConfig::default()
    };
    let limits = StoreLimits {
        max_input_len: options.max_len,
        max_diagnostics_len: usize::try_from(options.capture_capacity).unwrap_or(usize::MAX),
        ..StoreLimits::default()
    };
    let parameters = parameters::describe(&options, &config, &havoc);
    let store = Campaign::create_with_parameters(&options.output, seeds, limits, &parameters)
        .map_err(Error::Output)?;
    let lines = JsonLines::new(store.create_log().map_err(Error::Output)?);

    let mut ports = Ports {
        feedback: CoverageFeedback::new(executor.map_len()),
        executor: Swept::new(executor),
        corpus: store.queue(),
        findings: store,
        scheduler: Uniform,
        mutator: Havoc::new(havoc),
        events: (Log { lines, skipped }, watcher),
        clock: Stopwatch::start(),
        stop,
    };
    let summary = campaign(&mut ports, &config).map_err(|error| match error {
        CampaignError::NoUsableSeed { seeds } => Error::NoUsableSeed {
            seeds,
            output: options.output.clone(),
        },
        error => Error::Campaign(Box::new(error)),
    })?;
    let Log { lines, skipped } = ports.events.0;
    let guards = ports.executor.guards();
    Ok(FuzzReport {
        seed,
        deterministic: options.deterministic,
        summary,
        guards,
        target: program,
        output: options.output,
        seeds_used,
        skipped,
        incomplete_sweeps: ports.executor.incomplete,
        cleanup_complete: ports.executor.last_complete,
        log_error: lines.finish().err(),
    })
}
