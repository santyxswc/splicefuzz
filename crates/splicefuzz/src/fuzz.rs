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
use std::fs::File;
use std::num::{NonZeroU32, NonZeroU64, NonZeroUsize};
use std::path::PathBuf;
use std::time::Duration;

use splicefuzz_core::coverage::Buckets;
use splicefuzz_core::dictionary::{Dictionary, DictionaryLimits};
use splicefuzz_core::mutation::CarriedBytes;
use splicefuzz_engine::{
    Budget, CampaignConfig, CampaignError, Configured, Cost, CoverageFeedback, Deadline,
    DeadlineRule, Executor as _, Mutations, Ports, ProgressInterval, Schedule, StopSignal, Summary,
    campaign,
};
use splicefuzz_exec::{
    Candidate, Confirming, CoreDumps, CoverageMode, ExecError, ForkExec, Forkserver, GreetingError,
    Launched, Persistent, ResourceLimits, Retrying, SanitizerPolicy, SessionError, SessionSettings,
    Settings, SpawnError, Tally, TargetCommand, TargetGuards,
};
use splicefuzz_monitor::JsonLines;
use splicefuzz_mutators::{HavocConfig, stages};
use splicefuzz_os::probe::{self, CorePattern};
use splicefuzz_os::reserved::Reserved;
use splicefuzz_os::{file, random};
use splicefuzz_store::{
    Campaign, Seed, SeedLimits, Seeds, StoreError, StoreLimits, load_dictionary, load_seeds,
    reserve,
};

use crate::limits::LimitOptions;
use crate::sandbox::{Confined, Needs, RESTART, SandboxOptions, SandboxReport, keep};
use crate::{Error, target};

mod parameters;
mod ports;
pub(crate) mod report;

pub use ports::{StopOnSignal, Watcher};
pub use report::{ComparisonReport, FuzzReport};

use ports::{Log, Stopwatch};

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

/// @brief How long an execution may take, if nobody chose it, until the seeds were
/// run. In a deterministic campaign it stays.
const FIRST_TIMEOUT: Duration = Duration::from_secs(1);

/// @brief The warning about crashes that start a program of the host.
const CORES: &str = "the kernel starts a program for each crash of the target, and it cannot be \
                     stopped here, because the hard limit of this process on core dumps is 0. \
                     Start splicefuzz with a hard limit that is not 0";

/// @brief Inputs that one process runs by default, if it runs many: 1000.
pub const ITERATIONS: NonZeroU32 = NonZeroU32::new(1000).unwrap();

/// @brief How a campaign runs an input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecutorKind {
    /// @brief It starts a new process. This works with every target.
    ForkExec,
    /// @brief The target is started once, and creates a copy of itself for each
    /// input. It has to be built with [`cc`](crate::cc()).
    Forkserver,
    /// @brief A copy runs many inputs, one after the other. The target has to be a
    /// harness with the driver of [`cc`](crate::cc()).
    Persistent,
}

impl ExecutorKind {
    /// @brief Gives the name.
    ///
    /// @return `forkexec`, `forkserver` or `persistent`, which is also what the
    /// command line takes.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ForkExec => "forkexec",
            Self::Forkserver => "forkserver",
            Self::Persistent => "persistent",
        }
    }
}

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
    /// @brief How an input is run. By default it is the fastest way that the target
    /// allows: [`ExecutorKind::Persistent`] for a harness,
    /// [`ExecutorKind::Forkserver`] for another instrumented target, and
    /// [`ExecutorKind::ForkExec`] in a blind campaign.
    pub executor: Option<ExecutorKind>,
    /// @brief Most inputs that one process runs with
    /// [`ExecutorKind::Persistent`]. [`ITERATIONS`] by default. With 1, nothing
    /// that an input leaves in memory reaches another one.
    pub iterations: NonZeroU32,
    /// @brief How long one execution may take. By default it is 1 second for the
    /// seeds, and then what [`DeadlineRule`] makes of the slowest of them. In a
    /// deterministic campaign it is always 1 second.
    pub timeout: Option<Duration>,
    /// @brief How long an input may run that did not end in time, when a new
    /// process runs it once more. If it does not end either, it hangs. By default
    /// it is three times the deadline of an execution, and at least 1 second.
    pub hang_timeout: Option<Duration>,
    /// @brief Most bytes of an input, up to [`MAX_LEN`]. 1 MiB by default. A
    /// longer seed is not used, and no longer input is made.
    pub max_len: u32,
    /// @brief The seed of every random decision. By default the system gives
    /// one.
    pub seed: Option<u64>,
    /// @brief When the campaign ends by itself. By default it never does.
    pub budget: Option<Budget>,
    /// @brief Whether nothing may depend on the clock. A budget that is a time
    /// is then refused, the progress is reported by executions, and an entry costs
    /// what its trace says and not the time that it takes.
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
    /// @brief Which entry is changed next, and how often. [`Schedule::Explore`] by
    /// default. A blind campaign has nothing to choose by, and it is always
    /// [`Schedule::Uniform`].
    pub schedule: Schedule,
    /// @brief Whether the cheapest entry for each edge comes before the others.
    /// `true` by default. It changes nothing with [`Schedule::Uniform`].
    pub favored: bool,
    /// @brief Whether a new entry is made shorter, as long as it reaches the same.
    /// `false` by default. A blind campaign never does it.
    pub trim: bool,
    /// @brief What the effort of an entry is measured in. By default it is
    /// [`Cost::Work`] in a deterministic campaign and [`Cost::Time`] in any other.
    /// It changes nothing with [`Schedule::Uniform`].
    pub cost: Option<Cost>,
    /// @brief Files with words that the target may compare its input with, in the
    /// form of AFL. None by default. All of them together have the limits of
    /// [`DictionaryLimits`], except for the size of the text, which is for each.
    pub dictionaries: Vec<PathBuf>,
    /// @brief What is done to an entry in its turn. [`Mutations::new`] by default.
    /// Its `tokens` is not looked at, because the dictionaries say how many words
    /// there are. Its `splice` changes nothing with [`Schedule::Uniform`]. Its
    /// `comparisons` and `auto_dictionary` change nothing if the target was built
    /// without [`CcOptions::cmp`](crate::CcOptions::cmp), or in a blind campaign.
    pub mutations: Mutations,
    /// @brief Most bytes that are kept of the standard error of one execution.
    /// 1 MiB by default.
    pub capture_capacity: u64,
    /// @brief How much it may use. [`LimitOptions::default`] by default.
    pub limits: LimitOptions,
    /// @brief Where it runs. [`SandboxOptions::default`] by default, which is no sandbox
    /// until a launcher is named.
    pub sandbox: SandboxOptions,
    /// @brief After how many inputs a target that stays alive is started again in a new
    /// sandbox, with new temporary files. [`RESTART`] by default, and `None` for never.
    /// It changes nothing without [`Layer::Pid`](crate::Layer::Pid) if nothing is hidden
    /// either.
    pub sandbox_restart: Option<NonZeroU32>,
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
            executor: None,
            iterations: ITERATIONS,
            timeout: None,
            hang_timeout: None,
            max_len: 1 << 20,
            seed: None,
            budget: None,
            deterministic: false,
            max_findings: engine.max_findings_per_kind,
            coverage: CoverageMode::Guards { maximum: MAX_EDGES },
            buckets: engine.buckets,
            schedule: engine.schedule,
            favored: engine.favored,
            trim: false,
            cost: None,
            dictionaries: Vec::new(),
            mutations: engine.mutations,
            capture_capacity: 1 << 20,
            limits: LimitOptions::default(),
            sandbox: SandboxOptions::default(),
            sandbox_restart: Some(RESTART),
        }
    }

    /// @brief Builds the configuration of the engine.
    ///
    /// @param seed The seed.
    ///
    /// @return The configuration. Without a budget it has the largest number of
    /// executions, which no campaign reaches. It has no words yet: the
    /// dictionaries were not read.
    ///
    /// @retval `Err(_)` The options contradict each other.
    fn config(&self, seed: u64) -> Result<CampaignConfig, Error> {
        let budget = self.budget.unwrap_or(Budget::Executions(u64::MAX));
        let blind = self.coverage == CoverageMode::Off;
        let default = CampaignConfig::new(seed, budget);
        let schedule = if blind {
            Schedule::Uniform
        } else {
            self.schedule
        };
        let config = CampaignConfig {
            schedule,
            favored: self.favored,
            cost: match self.cost {
                Some(Cost::Time) if self.deterministic => return Err(Error::TimeCost),
                Some(cost) => cost,
                None if self.deterministic => Cost::Work,
                None => Cost::Time,
            },
            mutations: Mutations {
                splice: self.mutations.splice && schedule != Schedule::Uniform,
                tokens: 0,
                comparisons: self.mutations.comparisons && !blind,
                auto_dictionary: self.mutations.auto_dictionary && !blind,
                ..self.mutations
            },
            trim: default.trim.filter(|_| self.trim && !blind),
            progress: if self.deterministic {
                ProgressInterval::Executions(PROGRESS_EXECUTIONS)
            } else {
                ProgressInterval::Duration(PROGRESS_TIME)
            },
            max_findings_per_kind: self.max_findings,
            buckets: self.buckets,
            deadline: if self.timeout.is_some() || self.deterministic {
                Deadline::Fixed
            } else {
                Deadline::Calibrated(DeadlineRule::default())
            },
            ..default
        };
        if self.deterministic && !config.is_deterministic() {
            return Err(Error::TimeBudget);
        }
        let timeout = self.first_timeout();
        if self.hang_timeout.is_some_and(|hang| hang < timeout) {
            return Err(Error::HangTimeout { timeout });
        }
        if let (CoverageMode::Off, Some(executor)) = (self.coverage, self.executor)
            && executor != ExecutorKind::ForkExec
        {
            return Err(Error::BlindExecutor(executor));
        }
        Ok(config)
    }

    /// @brief Reads the dictionaries.
    ///
    /// @return The words of all of them, each one once, and those that were left
    /// out because of their level.
    ///
    /// @retval `Err(Error::Dictionary(_))` One of them cannot be read or is none, or
    /// they have too many words together.
    fn words(&self) -> Result<(Dictionary, usize), Error> {
        let mut limits = DictionaryLimits::default();
        let mut tokens = Vec::new();
        let mut above_level: usize = 0;
        for path in &self.dictionaries {
            let words = load_dictionary(path, 0, &limits)?;
            let entries = words
                .tokens()
                .len()
                .saturating_add(words.repeated())
                .saturating_add(words.above_level());
            limits.max_tokens = limits.max_tokens.saturating_sub(entries);
            above_level = above_level.saturating_add(words.above_level());
            tokens.extend_from_slice(words.tokens());
        }
        Ok((Dictionary::new(tokens), above_level))
    }

    /// @brief Reads the seeds.
    ///
    /// @return At least one seed, and the entries that are not used.
    ///
    /// @retval `Err(Error::Seeds(_))` The directory cannot be read.
    ///
    /// @retval `Err(Error::NoSeeds { .. })` It has no file that can be used.
    fn load_seeds(&self) -> Result<Seeds, Error> {
        let limits = SeedLimits {
            max_input_len: self.max_len,
            ..SeedLimits::default()
        };
        let found = load_seeds(&self.seeds, &limits)?;
        if found.seeds.is_empty() {
            return Err(Error::NoSeeds {
                path: self.seeds.clone(),
                skipped: found.skipped,
            });
        }
        Ok(found)
    }

    /// @brief Decides how inputs are changed.
    ///
    /// @return The configuration.
    fn havoc(&self) -> HavocConfig {
        HavocConfig {
            max_len: self.max_len,
            blocks: self.mutations.blocks,
            ..HavocConfig::default()
        }
    }

    /// @brief Creates the output directory.
    ///
    /// @param seeds The seeds.
    ///
    /// @param parameters What decides the campaign.
    ///
    /// @return The directory.
    ///
    /// @retval `Err(Error::Output(_))` It has something in it, or cannot be created.
    fn store(&self, seeds: Vec<Seed>, parameters: &str) -> Result<Campaign, Error> {
        let limits = self.store_limits();
        Campaign::create_with_parameters(&self.output, seeds, limits, parameters)
            .map_err(Error::Output)
    }

    /// @brief Gives the limits of the output directory.
    ///
    /// @return The limits.
    fn store_limits(&self) -> StoreLimits {
        StoreLimits {
            max_input_len: self.max_len,
            max_diagnostics_len: usize::try_from(self.capture_capacity).unwrap_or(usize::MAX),
            ..StoreLimits::default()
        }
    }

    /// @brief Gives the deadline of the first execution.
    ///
    /// @return The given one, or 1 second.
    fn first_timeout(&self) -> Duration {
        self.timeout.unwrap_or(FIRST_TIMEOUT)
    }

    /// @brief Gives the most inputs of one process.
    ///
    /// @param executor The executor that was chosen.
    ///
    /// @return `None` if each input has its own.
    fn iterations_of(&self, executor: ExecutorKind) -> Option<NonZeroU32> {
        (executor == ExecutorKind::Persistent).then_some(self.iterations)
    }

    /// @brief Finds the target.
    ///
    /// @return It, with the absolute path of the program.
    ///
    /// @retval `Err(_)` An argument is wrong, or there is no program that can be
    /// executed.
    fn command(&self) -> Result<TargetCommand, Error> {
        let command = TargetCommand {
            args: target::arguments(&self.args)?,
            program: target::resolve(&self.target)?,
        };
        file::check_program(&command.program).map_err(|source| ExecError::Start {
            program: command.program.clone(),
            source: SpawnError::Execute(source),
        })?;
        Ok(command)
    }

    /// @brief Gives the settings of an executor with a new process for each input.
    ///
    /// @param limits How much the target may use.
    ///
    /// @param confined Where it runs.
    ///
    /// @return The settings.
    fn settings(&self, limits: ResourceLimits, confined: &Confined) -> Settings {
        Settings {
            timeout: self.first_timeout(),
            capture_capacity: self.capture_capacity,
            env: self.env.clone(),
            // A fuzzer reaches the same crash thousands of times.
            core_dumps: CoreDumps::Suppress,
            // Names cost another process for each crash. `repro` gives them.
            sanitizers: SanitizerPolicy::default(),
            coverage: self.coverage,
            limits,
            sandbox: confined.sandbox.clone(),
        }
    }

    /// @brief Creates the output directory, the process that starts the target, and the
    /// limits of this one. Nothing of the target was read before.
    ///
    /// @param command The target.
    ///
    /// @param limits How much it may use.
    ///
    /// @param confined Where it runs. The output is hidden there.
    ///
    /// @return The output directory, if it was not there. It is removed again if nothing
    /// is written in it.
    ///
    /// @retval `Err(_)` The output cannot be used, or the errors of [`Confined::enclose`].
    fn enclose(
        &self,
        command: &TargetCommand,
        limits: ResourceLimits,
        confined: &mut Confined,
    ) -> Result<Option<Reserved>, Error> {
        let reserved = reserve(&self.output).map_err(Error::Output)?;
        confined.hide(&self.output)?;
        let mut plans = ForkExec::plans(command, &self.settings(limits, confined))?;
        plans.extend(Launched::plans(
            command,
            &self.session(false, limits, confined),
        )?);
        confined.enclose(Needs {
            program: &command.program,
            plans,
            reads: &[],
            writes: Some(&self.output),
            reserved: reserved.as_ref(),
        })?;
        Ok(reserved)
    }

    /// @brief Gives the settings of a target that stays alive. They are the same
    /// as those of a new process.
    ///
    /// @param has_log Whether the target is asked what it compares.
    ///
    /// @param limits How much it may use.
    ///
    /// @param confined Where it runs.
    ///
    /// @return The settings.
    fn session(
        &self,
        has_log: bool,
        limits: ResourceLimits,
        confined: &Confined,
    ) -> SessionSettings {
        let default = SessionSettings::default();
        SessionSettings {
            startup: default.startup.max(self.first_timeout()),
            input_capacity: self.max_len.max(1),
            capture_capacity: self.capture_capacity,
            env: self.env.clone(),
            core_dumps: CoreDumps::Suppress,
            sanitizers: SanitizerPolicy::default(),
            has_log,
            limits,
            sandbox: confined.sandbox.clone(),
            restart: self.sandbox_restart,
        }
    }

    /// @brief Chooses the executor. If it is one of a target that stays alive, the
    /// target is started once here, to see whether it can.
    ///
    /// @param command The target.
    ///
    /// @param guards What it said about its guards. `None` in a blind campaign.
    ///
    /// @param session The settings, if it stays alive.
    ///
    /// @return The executor.
    ///
    /// @retval `Err(Error::Forkserver { .. })` The target does not say hello.
    ///
    /// @retval `Err(Error::NoDriver(_))` It has no driver, and the options need it.
    fn choose(
        &self,
        command: &TargetCommand,
        guards: Option<TargetGuards>,
        session: SessionSettings,
    ) -> Result<ExecutorKind, Error> {
        let Some(guards) = guards.filter(|_| self.executor != Some(ExecutorKind::ForkExec)) else {
            return Ok(ExecutorKind::ForkExec);
        };
        let greeted = Launched::start(command, guards.guards, session)
            .and_then(Launched::greet)
            .map_err(|source| Error::Forkserver {
                program: command.program.clone(),
                source,
            })?;
        match (self.executor, greeted.has_driver()) {
            (None, true) => Ok(ExecutorKind::Persistent),
            (None, false) => Ok(ExecutorKind::Forkserver),
            (Some(ExecutorKind::Persistent), false) => {
                Err(Error::NoDriver(command.program.clone()))
            }
            (Some(executor), _) => Ok(executor),
        }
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
/// the target does depends only on its input, nothing times out, and
/// [`CampaignConfig::schedule_has_clock`] is `false`. That is so with
/// [`FuzzOptions::deterministic`], with [`Cost::Work`], with [`Schedule::Uniform`]
/// and in a blind campaign. The words of a dictionary count as an option: they are
/// written in the output directory, so the file is not needed again.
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
/// @retval `Err(Error::Execution(_))` The variables or the limits are not valid, or the
/// program cannot be executed. With [`ExecError::Greeting`], it is not
/// instrumented or its coverage cannot be read. Nothing was written.
///
/// @retval `Err(Error::Forkserver { .. })` The target is instrumented, and does not
/// stay alive to take inputs. A version of splicefuzz before 0.4.0 can have built
/// it. Nothing was written.
///
/// @retval `Err(Error::NoDriver(_))` The options ask for
/// [`ExecutorKind::Persistent`], and the target is no harness.
///
/// @retval `Err(Error::BlindExecutor(_))` The options ask for a blind campaign with
/// another executor than [`ExecutorKind::ForkExec`].
///
/// @retval `Err(Error::HangTimeout { .. })` An input would hang before its
/// deadline.
///
/// @retval `Err(Error::TimeBudget)` A deterministic campaign has a budget that
/// is a time.
///
/// @retval `Err(Error::TimeCost)` A deterministic campaign has the time of an entry
/// as its cost.
///
/// @retval `Err(Error::Dictionary(_))` A dictionary cannot be read, or a line of it
/// is wrong. Nothing was run.
///
/// @retval `Err(Error::MaxLen { .. })` The maximum length is over [`MAX_LEN`].
///
/// @retval `Err(Error::Seeds(_))` The directory of the seeds cannot be read.
///
/// @retval `Err(Error::NoSeeds { .. })` It has no file that can be used.
///
/// @retval `Err(Error::NoUsableSeed { .. })` The target completed in time with no seed.
///
/// @retval `Err(Error::Output(_))` The output directory was refused or cannot be
/// written.
///
/// @retval `Err(Error::Random(_))` The system gave no seed.
///
/// @retval `Err(Error::Campaign(_))` The target could not be run, or something
/// could not be saved. What was saved before stays.
///
/// @warning Without a launcher in the options of the sandbox, or where the system
/// allows no layer, the target can do whatever this process can. In it, it can still
/// read every file that this process can read and that is not hidden.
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
/// # options.timeout = Some(std::time::Duration::from_secs(120));
/// let report = fuzz(options, Never, ())?;
/// assert_eq!(report.summary.executions, 200);
/// assert!(report.has_findings());
///
/// let saved = lineage(&root.join("out/crashes/id:000000,sig:09"))?;
/// assert_ne!(saved.bytes.first(), Some(&b'h'));
/// # std::fs::remove_dir_all(root)?;
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn fuzz<T: StopSignal, V: Watcher>(
    options: FuzzOptions,
    stop: T,
    mut watcher: V,
) -> Result<FuzzReport, Error> {
    if options.max_len > MAX_LEN {
        return Err(Error::MaxLen { maximum: MAX_LEN });
    }
    let seed = match options.seed {
        Some(seed) => seed,
        None => random::number()?,
    };
    let config = options.config(seed)?;
    let (words, words_above_level) = options.words()?;
    options.sandbox.keep_from([&options.output])?;
    let command = options.command()?;
    let limits = options.limits.resolve(&command.program);
    let mut confined = options.sandbox.resolve()?.about(&command.args, None);
    let Seeds { seeds, skipped } = options.load_seeds()?;
    let pattern = probe::core_pattern().ok();
    // After this, this process opens nothing outside of its output.
    let reserved = options.enclose(&command, limits, &mut confined)?;
    let settings = options.settings(limits, &confined);
    let clean = ForkExec::new(command.clone(), settings.clone())?;
    let config = known(config, &words, clean.guards());
    let session = options.session(config.compares(), limits, &confined);
    let executor = options.choose(&command, clean.guards(), session.clone())?;
    let seeds_used = seeds.len();
    let havoc = options.havoc();
    let parameters = parameters::describe(
        &options,
        &config,
        &havoc,
        &words,
        executor,
        &limits,
        &confined.report,
    );
    let store = options.store(seeds, &parameters)?;
    keep(reserved.as_ref(), &options.output)?;
    let iterations = options.iterations_of(executor);
    let log = Log {
        lines: JsonLines::new(store.create_log().map_err(Error::Output)?),
        skipped,
        executor,
        iterations,
    };
    announce(&mut watcher, executor, &confined.report, pattern.as_ref());

    let program = command.program.clone();
    let around = Around {
        options: &options,
        program: program.clone(),
        limits,
        config,
        havoc,
        words,
        clean,
        store,
        log,
        watcher,
        stop,
    };
    let guards = around.clean.guards().map_or(0, |known| known.guards);
    let timeout = options.first_timeout();
    let done = match executor {
        ExecutorKind::ForkExec => around.run(ForkExec::new(command, settings)?),
        ExecutorKind::Forkserver => around.run(Retrying::new(Forkserver::new(
            command, guards, timeout, session,
        ))),
        ExecutorKind::Persistent => around.run(Retrying::new(Persistent::new(
            command,
            guards,
            timeout,
            options.iterations,
            session,
        ))),
    }?;
    let tally = done.tally;
    Ok(FuzzReport {
        seed,
        deterministic: options.deterministic,
        config,
        executor,
        iterations,
        timeout: done.timeout,
        confirmations: tally.confirmations,
        suspicious: tally.suspicious,
        last_suspicion: tally.last_suspicion,
        summary: done.summary,
        guards: done.guards,
        target: program,
        output: options.output,
        dictionaries: options.dictionaries,
        words_above_level,
        comparisons: done.comparisons,
        seeds_used,
        skipped: done.log.skipped,
        incomplete_sweeps: tally.incomplete_sweeps,
        cleanup_complete: !tally.left_behind,
        limits,
        sandbox: confined.report,
        sandbox_restart: options.sandbox_restart,
        no_room: done.no_room,
        log_error: done.log.lines.finish().err(),
    })
}

/// @brief Says how the target is run, before the first input.
///
/// @param watcher Who is told.
///
/// @param executor The executor.
///
/// @param sandbox Where the target runs.
///
/// @param pattern What the kernel does with a core dump, if it is known.
fn announce(
    watcher: &mut impl Watcher,
    executor: ExecutorKind,
    sandbox: &SandboxReport,
    pattern: Option<&CorePattern>,
) {
    watcher.chosen(executor);
    watcher.confined(sandbox);
    for warning in sandbox.warnings() {
        watcher.warned(&warning);
    }
    if hands_over_cores(pattern, probe::core_limit_is_zero()) {
        watcher.warned(CORES);
    }
}

/// @brief Tells whether each crash of a campaign starts a program of the host.
///
/// @param pattern What the kernel does with a core dump, if it is known.
///
/// @param limit_is_zero Whether the hard limit of this process is zero.
///
/// @return Whether the kernel gives the dumps to a program and nobody here can stop it.
const fn hands_over_cores(pattern: Option<&CorePattern>, limit_is_zero: bool) -> bool {
    limit_is_zero && matches!(pattern, Some(CorePattern::Pipe(_)))
}

/// @brief Completes a configuration with what only the files and the target say.
///
/// @param config What follows from the options.
///
/// @param words The words of the dictionaries.
///
/// @param guards What the target said. `None` in a blind campaign.
///
/// @return The configuration, which uses no comparisons if the target cannot tell
/// them.
fn known(
    mut config: CampaignConfig,
    words: &Dictionary,
    guards: Option<TargetGuards>,
) -> CampaignConfig {
    config.mutations.tokens = words.tokens().len();
    if !guards.is_some_and(|guards| guards.has_log) {
        config.mutations.comparisons = false;
        config.mutations.auto_dictionary = false;
    }
    config
}

/// @brief Saves the words of the target, if it gave some.
///
/// @param store The output directory.
///
/// @param words The words.
///
/// @return Nothing.
///
/// @retval `Err(_)` They could not be written. The campaign has everything else.
fn save_words(store: &Campaign, words: &[CarriedBytes]) -> Result<(), StoreError> {
    if words.is_empty() {
        return Ok(());
    }
    store.save_dictionary(&parameters::dictionary(words))
}

/// @brief What a campaign needs besides the executor of its inputs.
struct Around<'a, T, V> {
    /// @brief What to fuzz.
    options: &'a FuzzOptions,
    /// @brief The program.
    program: PathBuf,
    /// @brief How much it may use.
    limits: ResourceLimits,
    /// @brief The configuration of the engine.
    config: CampaignConfig,
    /// @brief The one of the mutator.
    havoc: HavocConfig,
    /// @brief The words of the dictionaries.
    words: Dictionary,
    /// @brief The executor whose word is the last one.
    clean: ForkExec,
    /// @brief The output directory.
    store: Campaign,
    /// @brief The log.
    log: Log<File>,
    /// @brief Is told what happens, after the log.
    watcher: V,
    /// @brief Says when to end.
    stop: T,
}

/// @brief What is known when a campaign ended without an error.
struct Done {
    /// @brief What the engine did.
    summary: Summary,
    /// @brief The deadline at the end.
    timeout: Duration,
    /// @brief What is known about the guards.
    guards: Option<TargetGuards>,
    /// @brief What the comparisons were used for.
    comparisons: Option<ComparisonReport>,
    /// @brief What the executors did besides.
    tally: Tally,
    /// @brief The log.
    log: Log<File>,
    /// @brief The limit under which a sanitizer could not start.
    no_room: Option<u64>,
}

impl<T: StopSignal, V: Watcher> Around<'_, T, V> {
    /// @brief Runs the campaign.
    ///
    /// @tparam F The type of the executor.
    ///
    /// @param fast The executor of the inputs.
    ///
    /// @return What it did.
    ///
    /// @retval `Err(_)` The errors of [`fuzz`] after the start.
    fn run<F>(self, fast: F) -> Result<Done, Error>
    where
        F: Candidate,
        SessionError: From<F::Error>,
    {
        let timeout = self.options.first_timeout();
        let executor = Confirming::new(fast, self.clean, timeout, self.options.hang_timeout);
        let mut ports = Ports {
            feedback: CoverageFeedback::new(executor.map_len()),
            executor,
            corpus: self.store.queue(),
            findings: self.store,
            scheduler: Configured::new(&self.config),
            stages: stages(&self.config.mutations, self.havoc, &self.words),
            events: (self.log, self.watcher),
            clock: Stopwatch::start(),
            stop: self.stop,
        };
        let ended = campaign(&mut ports, &self.config);
        // The words are worth keeping also if the campaign failed.
        let comparisons = ports.stages.comparing().map(|stage| ComparisonReport {
            work: stage.work(),
            words: stage.learned().len(),
            error: save_words(&ports.findings, stage.learned()).err(),
        });
        // Without coverage nobody asked the target before whether it can start.
        let no_room = self.limits.hides_sanitizer(ports.executor.diagnostics());
        let summary = ended.map_err(|error| match (error, no_room) {
            (CampaignError::NoUsableSeed { .. }, Some(limit)) => {
                Error::Execution(ExecError::Greeting {
                    program: self.program,
                    source: GreetingError::NoAddressSpace(limit),
                })
            }
            (CampaignError::NoUsableSeed { seeds }, None) => Error::NoUsableSeed {
                seeds,
                output: self.options.output.clone(),
            },
            (error, _) => Error::Campaign(Box::new(error)),
        })?;
        let mut executor = ports.executor;
        executor.stop();
        Ok(Done {
            summary,
            timeout: executor.timeout(),
            guards: executor.guards(),
            comparisons,
            tally: executor.into_tally(),
            log: ports.events.0,
            no_room,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_program_that_cannot_be_stopped_gets_the_cores() {
        let pipe = CorePattern::Pipe("/bin/collect".into());
        let file = CorePattern::File("core".into());
        assert!(hands_over_cores(Some(&pipe), true));
        assert!(!hands_over_cores(Some(&pipe), false));
        assert!(!hands_over_cores(Some(&file), true));
        assert!(!hands_over_cores(None, true));
    }
}
