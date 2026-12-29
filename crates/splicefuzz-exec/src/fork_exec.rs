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
use std::mem;
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt as _;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use splicefuzz_core::coverage::{Raw, Trace};
use splicefuzz_core::{Escaped, Verdict};
use splicefuzz_engine::{ComparisonLog, Execution, Executor};
use splicefuzz_os::memfd::{CappedCapture, SealedInput};
use splicefuzz_os::sandbox::Sandbox;
use splicefuzz_os::shared::SharedRegion;
use splicefuzz_os::spawn::{CoreDumps, Exit, Launch, Plan, SpawnError, Supervisor, Sweep, Word};
use splicefuzz_proto::layout::{
    LOG_VARIABLE, MAP_HEADER_LEN, MAP_VARIABLE, TABLE_VARIABLE, VARIABLES, table_len,
};
use splicefuzz_proto::{AddressTable, ProtoError};
use thiserror::Error;

use crate::comparison_log::LogRegion;
use crate::coverage::{self, CoverageMap, CoverageMode, GreetingError, TargetGuards};
use crate::limits::ResourceLimits;
use crate::sanitizer_options::{
    self, ASAN_OPTIONS, Allocator, HWASAN_OPTIONS, MSAN_OPTIONS, OptionsError, Symbolize,
    TSAN_OPTIONS, UBSAN_OPTIONS,
};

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

impl TargetCommand {
    /// @brief Describes a start of the target, without its descriptors.
    ///
    /// @param env Its environment, without the variables of the protocol.
    ///
    /// @param shared The variables of the protocol, each with the number of a
    /// descriptor.
    ///
    /// @param core_dumps Whether it may leave a core dump.
    ///
    /// @param limits How much it may use.
    ///
    /// @return The description. It is the same for each input.
    pub(crate) fn plan(
        &self,
        env: &[(OsString, OsString)],
        shared: &[&'static str],
        core_dumps: CoreDumps,
        limits: &ResourceLimits,
    ) -> Plan {
        // The input is the first of them, or the standard input.
        let by_path = self.args.contains(&Arg::InputPath);
        let first = usize::from(by_path);
        let args = self.args.iter().map(|arg| match arg {
            Arg::Literal(text) => text.into(),
            Arg::InputPath => Word::PathOf("", 0),
        });
        let given = env.iter().map(|(name, value)| (name.clone(), value.into()));
        let regions = (first..)
            .zip(shared)
            .map(|(place, name)| ((*name).into(), Word::NumberOf(place)));
        Plan {
            program: self.program.clone(),
            args: args.collect(),
            env: given.chain(regions).collect(),
            stdin: !by_path,
            stdout: false,
            inherit: first.saturating_add(shared.len()),
            core_dumps,
            limits: limits.of_process(),
        }
    }

    /// @brief Adds the descriptors to a description.
    ///
    /// @param plan What [`TargetCommand::plan`] gave.
    ///
    /// @param reader The file with the input.
    ///
    /// @param stderr The standard error.
    ///
    /// @param shared The descriptors of the variables, in the same order.
    ///
    /// @return What to start.
    pub(crate) fn connect(
        plan: Plan,
        reader: OwnedFd,
        stderr: OwnedFd,
        shared: impl IntoIterator<Item = OwnedFd>,
    ) -> Launch {
        let (stdin, input) = if plan.stdin {
            (Some(reader), None)
        } else {
            (None, Some(reader))
        };
        Launch::of(
            plan,
            stdin,
            stderr,
            input.into_iter().chain(shared).collect(),
        )
    }
}

/// @brief What to do about the options of the sanitizers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SanitizerPolicy {
    /// @brief Set them so that an error ends with SIGABRT.
    Enforce(Symbolize),
    /// @brief Set none, also not the ones of [`ResourceLimits::memory`]. The
    /// variables in [`Settings::env`] pass unchanged.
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
    /// @brief Whether to ask it what an input reaches.
    pub coverage: CoverageMode,
    /// @brief How much it may use.
    pub limits: ResourceLimits,
    /// @brief Where it runs. `None` is where this process runs.
    pub sandbox: Option<Sandbox>,
}

impl Default for Settings {
    /// @brief Gives one second, 1 MiB of standard error, an empty environment,
    /// no core dumps, the options of the sanitizers, no coverage, no limits, and no
    /// sandbox.
    ///
    /// @return The settings.
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(1),
            capture_capacity: 1 << 20,
            env: Vec::new(),
            core_dumps: CoreDumps::default(),
            sanitizers: SanitizerPolicy::default(),
            coverage: CoverageMode::default(),
            limits: ResourceLimits::default(),
            sandbox: None,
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
    /// @brief Creating or reading the memory that the target shares.
    Share,
    /// @brief Waiting for the target.
    Wait,
    /// @brief Ending what the target left behind.
    Sweep,
    /// @brief Creating or using the pipes to a forkserver.
    Talk,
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
            Self::Share => "share memory with the target",
            Self::Wait => "wait for the target",
            Self::Sweep => "end the processes that the target left",
            Self::Talk => "talk to the target",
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
    /// @brief A variable belongs to the protocol between the fuzzer and the
    /// target, so nobody else can set it.
    #[error("the variable {0} is only for splicefuzz")]
    ReservedVariable(&'static str),
    /// @brief The target could not write all of the standard error that is kept.
    #[error(
        "the limit on the size of a file is {limit} bytes, and it has to be more than the \
         {capacity} bytes that are kept of the standard error. A lower hard limit of this \
         process takes its place"
    )]
    FileSizeLimit {
        /// @brief The limit.
        limit: u64,
        /// @brief Most bytes that are kept.
        capacity: u64,
    },
    /// @brief The target could not be started.
    #[error("cannot start {}", Escaped::truncated(program.as_os_str().as_bytes(), 4096))]
    Start {
        /// @brief The program.
        program: PathBuf,
        /// @brief The reason.
        source: SpawnError,
    },
    /// @brief The target did not start in the sandbox: something that it needs is
    /// hidden. It is only looked for in the first run.
    #[error(
        "{} cannot start in the sandbox: {}. These are hidden: {}. Show what it needs with \
         `--sandbox-show PATH`, or run it with `--sandbox off`",
        Escaped::truncated(program.as_os_str().as_bytes(), 4096),
        missing,
        list(hidden)
    )]
    Hidden {
        /// @brief The program.
        program: PathBuf,
        /// @brief What was not found.
        missing: Missing,
        /// @brief The paths that are hidden or empty.
        hidden: Vec<PathBuf>,
    },
    /// @brief The target did not say how many guards it has, or the answer is
    /// not usable. No input was run.
    #[error(
        "cannot read the coverage of {}",
        Escaped::truncated(program.as_os_str().as_bytes(), 4096)
    )]
    Greeting {
        /// @brief The program.
        program: PathBuf,
        /// @brief The reason.
        source: GreetingError,
    },
    /// @brief The target did not say where its guards are, or the answer is not
    /// usable.
    #[error(
        "cannot read the addresses of {}",
        Escaped::truncated(program.as_os_str().as_bytes(), 4096)
    )]
    Table {
        /// @brief The program.
        program: PathBuf,
        /// @brief The reason.
        source: ProtoError,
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

/// @brief What a target needs to start and did not find.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Missing {
    /// @brief A shared library, as the loader of the target said.
    Library,
    /// @brief The interpreter of a script, or the loader of a program.
    Interpreter,
}

impl fmt::Display for Missing {
    /// @brief Writes what is missing.
    ///
    /// @param f Destination.
    ///
    /// @return The result of writing.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Library => "a shared library was not found",
            Self::Interpreter => "its interpreter or its loader was not found",
        })
    }
}

impl Missing {
    /// @brief Exit code of a program whose loader did not find a library.
    const NOT_LOADED: u8 = 127;

    /// @brief Looks for the message of a loader.
    ///
    /// @param verdict How the target ended.
    ///
    /// @param diagnostics What it wrote.
    ///
    /// @return What is missing, if that is why it ended.
    fn find(verdict: Verdict, diagnostics: &[u8]) -> Option<Self> {
        // Of glibc, and of musl.
        let messages: [&[u8]; 2] = [
            b"error while loading shared libraries",
            b"Error loading shared library",
        ];
        let ended = verdict
            == Verdict::Completed {
                exit_code: Self::NOT_LOADED,
            };
        let said = |message: &&[u8]| diagnostics.windows(message.len()).any(|at| at == *message);
        (ended && messages.iter().any(said)).then_some(Self::Library)
    }
}

/// @brief Writes a list of paths.
///
/// @param paths The paths.
///
/// @return The paths with a comma between them.
fn list(paths: &[PathBuf]) -> String {
    let paths = paths.iter().map(|path| {
        let path = path.as_os_str().as_bytes();
        Escaped::truncated(path, 4096).to_string()
    });
    paths.collect::<Vec<_>>().join(", ")
}

/// @brief Names the step in which the system failed.
///
/// @param step The step.
///
/// @return A function that wraps the error.
pub(crate) fn during(step: Step) -> impl FnOnce(io::Error) -> ExecError {
    move |source| ExecError::System { step, source }
}

/// @brief Starts a new process for each input.
///
/// The input reaches the target in a sealed file that it cannot change, and
/// its standard error comes back in a file of limited size. Each execution has
/// new files, so nothing that survives one can write into the next.
///
/// With [`CoverageMode::Guards`] each execution also counts what the input
/// reaches, in memory that is taken when no process of the target is left. If
/// one is, the next execution gets other memory.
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
    /// @brief How much it may use.
    limits: ResourceLimits,
    /// @brief Starts the processes.
    supervisor: Supervisor,
    /// @brief What the last execution wrote to its standard error.
    diagnostics: Vec<u8>,
    /// @brief What the last execution left behind.
    sweep: Option<Sweep>,
    /// @brief The process of the last execution.
    pid: Option<u32>,
    /// @brief Where the target counts, if it was asked to.
    map: Option<CoverageMap>,
    /// @brief Where the target records what it compares. It is created when that is
    /// asked for the first time.
    log: Option<LogRegion>,
    /// @brief Whether the comparisons are wanted.
    wanted: bool,
    /// @brief The comparisons of the last execution.
    comparisons: ComparisonLog,
    /// @brief Whether the target has not started yet.
    first: bool,
}

impl ForkExec {
    /// @brief Prepares an executor.
    ///
    /// With coverage it starts the target once, with an empty input and the same
    /// deadline and cleaning as an execution, to ask how many guards it has. An
    /// instrumented target answers and ends before its `main`. Without
    /// coverage, the target is not started.
    ///
    /// @param command The target.
    ///
    /// @param settings How to run it.
    ///
    /// @return The executor. The length of its map never changes.
    ///
    /// @retval `Err(ExecError::Options(_))` The options of the sanitizers in the
    /// environment contradict the required ones, or are malformed.
    ///
    /// @retval `Err(ExecError::VariableName(_))` A name is empty or has an equals
    /// sign.
    ///
    /// @retval `Err(ExecError::ReservedVariable(_))` A variable of the protocol
    /// is in the environment.
    ///
    /// @retval `Err(ExecError::FileSizeLimit { .. })` The limit is not above what is
    /// kept of the standard error.
    ///
    /// @retval `Err(ExecError::Greeting { .. })` The target cannot say what an
    /// input reaches. With [`GreetingError::NotInstrumented`], it has no runtime
    /// of splicefuzz.
    ///
    /// @retval `Err(ExecError::Start { .. })` The target cannot be started, and
    /// the executor needs its coverage.
    ///
    /// @retval `Err(ExecError::System { .. })` This process cannot adopt orphans,
    /// or the greeting failed around the target.
    pub fn new(command: TargetCommand, settings: Settings) -> Result<Self, ExecError> {
        check_capture(&settings.limits, settings.capture_capacity)?;
        let mut executor = Self {
            command,
            env: environment(settings.env, &settings.sanitizers, &settings.limits)?,
            timeout: settings.timeout,
            capture_capacity: settings.capture_capacity,
            core_dumps: settings.core_dumps,
            limits: settings.limits,
            supervisor: Supervisor::install()
                .map_err(during(Step::Supervise))?
                .within(settings.sandbox),
            diagnostics: Vec::new(),
            sweep: None,
            pid: None,
            map: None,
            log: None,
            wanted: false,
            comparisons: ComparisonLog::NotAsked,
            first: true,
        };
        if let CoverageMode::Guards { maximum } = settings.coverage {
            let guards = executor.greet(maximum, None)?;
            let map = CoverageMap::new(guards).map_err(during(Step::Share))?;
            executor.map = Some(map);
        }
        Ok(executor)
    }

    /// @brief Describes every start that an executor with these settings can ask for,
    /// for a process that has to know them before.
    ///
    /// @param command The target.
    ///
    /// @param settings How to run it.
    ///
    /// @return The starts: the greeting and an input, with and without the comparison
    /// log. What [`ForkExec::addresses`] needs is not there.
    ///
    /// @retval `Err(_)` The environment is wrong, as in [`ForkExec::new`].
    pub fn plans(command: &TargetCommand, settings: &Settings) -> Result<Vec<Plan>, ExecError> {
        let env = environment(settings.env.clone(), &settings.sanitizers, &settings.limits)?;
        let shared: &[&[&'static str]] = match settings.coverage {
            CoverageMode::Off => &[&[]],
            CoverageMode::Guards { .. } => &[&[MAP_VARIABLE], &[MAP_VARIABLE, LOG_VARIABLE]],
        };
        let plan = |shared: &&[&'static str]| {
            command.plan(&env, shared, settings.core_dumps, &settings.limits)
        };
        Ok(shared.iter().map(plan).collect())
    }

    /// @brief Tells what is known about the guards of the target.
    ///
    /// @return The number that it announced, and what the executions until now
    /// said about others. `None` without coverage.
    #[must_use]
    pub fn guards(&self) -> Option<TargetGuards> {
        self.map.as_ref().map(CoverageMap::guards)
    }

    /// @brief Asks the target where its guards are, in another greeting.
    ///
    /// @return The table. `None` without coverage.
    ///
    /// @retval `Err(ExecError::Greeting { .. })` The target did not answer as it
    /// did the first time.
    ///
    /// @retval `Err(ExecError::Table { .. })` The table is missing or makes no
    /// sense, or the target has another number of guards now.
    ///
    /// @retval `Err(_)` The target cannot be started, or the system failed.
    pub fn addresses(&mut self) -> Result<Option<AddressTable>, ExecError> {
        let Some(TargetGuards { guards, .. }) = self.guards() else {
            return Ok(None);
        };
        let table = table_len(guards)
            .ok_or_else(|| io::ErrorKind::OutOfMemory.into())
            .and_then(SharedRegion::new)
            .map_err(during(Step::Share))?;
        let found = self.greet(guards, Some(&table))?.guards;
        let decoded = if found == guards {
            AddressTable::decode(&coverage::copy_of(&table), guards)
        } else {
            Err(ProtoError::OtherGuards {
                found,
                expected: guards,
            })
        };
        decoded.map(Some).map_err(|source| ExecError::Table {
            program: self.command.program.clone(),
            source,
        })
    }

    /// @brief Starts the target only to ask about its guards.
    ///
    /// @param maximum Most guards that are accepted.
    ///
    /// @param table Receives their addresses, if they are wanted.
    ///
    /// @return How many guards there are, and whether it has the comparison log.
    ///
    /// @retval `Err(_)` There is no answer, or it is not usable.
    fn greet(
        &mut self,
        maximum: u32,
        table: Option<&SharedRegion>,
    ) -> Result<TargetGuards, ExecError> {
        let region = SharedRegion::new(MAP_HEADER_LEN).map_err(during(Step::Share))?;
        let mut shared = vec![(MAP_VARIABLE, descriptor(&region)?)];
        if let Some(table) = table {
            shared.push((TABLE_VARIABLE, descriptor(table)?));
        }
        let ended = self.execute(b"", shared);
        let hidden = self.limits.hides_sanitizer(&self.diagnostics);
        // It was no execution of an input, so nobody has to see it as one.
        self.forget();
        coverage::judge(ended?.verdict, &region, maximum, self.timeout).map_err(|source| {
            ExecError::Greeting {
                program: self.command.program.clone(),
                // Why it did not answer says more than that it did not.
                source: hidden.map_or(source, GreetingError::NoAddressSpace),
            }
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
    /// @return The PID that it had for itself, to compare with the one that a report
    /// claims. In a sandbox it is a number of the namespace. The process has ended, so
    /// by now the number can belong to another one. `None`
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
    /// @param shared The memory that it gets, and the variables that name it.
    ///
    /// @return What to start.
    ///
    /// @retval `Err(_)` There are no descriptors left.
    fn launch(
        &self,
        input: &SealedInput,
        capture: &CappedCapture,
        shared: Vec<(&'static str, OwnedFd)>,
    ) -> Result<Launch, ExecError> {
        let reader = input.reader().map_err(during(Step::Input))?;
        let (variables, regions): (Vec<_>, Vec<_>) = shared.into_iter().unzip();
        let (env, core_dumps) = (&self.env, self.core_dumps);
        let plan = self.command.plan(env, &variables, core_dumps, &self.limits);
        let stderr = capture.writer().map_err(during(Step::Capture))?;
        Ok(TargetCommand::connect(plan, reader, stderr, regions))
    }

    /// @brief Forgets what the last execution left to be asked for.
    fn forget(&mut self) {
        self.diagnostics.clear();
        self.sweep = None;
        self.pid = None;
        self.comparisons = ComparisonLog::NotAsked;
    }

    /// @brief Prepares the comparison log for an execution, if it is wanted.
    ///
    /// @return A descriptor of it for the target. `None` if nobody wants it or the
    /// target does not have it.
    ///
    /// @retval `Err(_)` There is no memory for it, or no descriptor.
    fn arm(&mut self) -> Result<Option<OwnedFd>, ExecError> {
        if !self.wanted || !self.guards().is_some_and(|known| known.has_log) {
            return Ok(None);
        }
        let log = match &mut self.log {
            Some(log) => log,
            none => none.insert(LogRegion::new().map_err(during(Step::Share))?),
        };
        let region = log.prepare(true).map_err(during(Step::Share))?;
        descriptor(region).map(Some)
    }

    /// @brief Starts the target once, and ends everything that it leaves.
    ///
    /// @param input The input.
    ///
    /// @param shared The memory that it gets, and the variables that name it.
    ///
    /// @return The verdict and the time. The rest is in the fields that
    /// [`ForkExec::forget`] clears.
    ///
    /// @retval `Err(_)` The execution did not take place, or the system failed
    /// around it.
    fn execute(
        &mut self,
        input: &[u8],
        shared: Vec<(&'static str, OwnedFd)>,
    ) -> Result<Execution, ExecError> {
        let sealed = SealedInput::new(input).map_err(during(Step::Input))?;
        let capture = CappedCapture::new(self.capture_capacity).map_err(during(Step::Capture))?;
        let launch = self.launch(&sealed, &capture, shared)?;

        let start = Instant::now();
        let running = self
            .supervisor
            .spawn(launch)
            .map_err(|source| self.not_started(source))?;
        let pid = running.own_id();
        let ended = running.wait(self.timeout);
        let elapsed = start.elapsed();

        // The sweep comes before any error is returned, and before the capture
        // is read, so that nobody is writing to it any more.
        let sweep = self.supervisor.reap_orphans();
        let verdict = match ended.map_err(during(Step::Wait))? {
            Exit::Code(exit_code) => Verdict::Completed { exit_code },
            Exit::Signal(signal) => self.limits.judge(signal),
            Exit::TimedOut => Verdict::TimedOut,
        };
        let sweep = sweep.map_err(during(Step::Sweep))?;
        self.diagnostics = capture.contents().map_err(during(Step::Capture))?;
        self.sweep = Some(sweep);
        self.pid = Some(pid);
        // Later it would be a target that says so, to stop the fuzzer.
        if mem::take(&mut self.first)
            && let Some(missing) = Missing::find(verdict, &self.diagnostics)
            && let Some(error) = self.hidden(missing)
        {
            return Err(error);
        }
        Ok(Execution::firm(verdict, elapsed))
    }

    /// @brief Explains why the target was not started.
    ///
    /// @param source The error of the start.
    ///
    /// @return The error. The kernel says that a program does not exist also if it is
    /// its interpreter that does not.
    fn not_started(&self, source: SpawnError) -> ExecError {
        let program = &self.command.program;
        if let SpawnError::Execute(error) = &source
            && error.kind() == io::ErrorKind::NotFound
            && program.exists()
            && let Some(error) = self.hidden(Missing::Interpreter)
        {
            return error;
        }
        ExecError::Start {
            program: program.clone(),
            source,
        }
    }

    /// @brief Describes a target that needs something that may be hidden.
    ///
    /// @param missing What it needs.
    ///
    /// @return The error, or `None` if nothing is hidden.
    fn hidden(&self, missing: Missing) -> Option<ExecError> {
        let sandbox = self.supervisor.sandbox()?;
        let mut hidden = sandbox.hidden().to_vec();
        for directory in sandbox.temporary() {
            if !hidden.contains(directory) {
                hidden.push(directory.clone());
            }
        }
        (!hidden.is_empty()).then(|| ExecError::Hidden {
            program: self.command.program.clone(),
            missing,
            hidden,
        })
    }
}

impl Executor for ForkExec {
    type Error = ExecError;

    /// @brief Gives the length of the map.
    ///
    /// @return One more than the target has guards, or zero without coverage.
    fn map_len(&self) -> usize {
        self.map.as_ref().map_or(0, CoverageMap::positions)
    }

    /// @brief Runs the target once in a new process.
    ///
    /// @param input The input.
    ///
    /// @param\[out\] trace What the shared memory holds when every process of the
    /// target has ended. It has the length of the map, also if the target
    /// damaged the header. Without coverage it has no positions.
    ///
    /// @return The verdict, and the time from before the process is created
    /// until it has been reaped.
    fn run(&mut self, input: &[u8], trace: &mut Trace<Raw>) -> Result<Execution, ExecError> {
        self.forget();
        trace.reset(self.map_len());
        let log = self.arm()?;
        let asked = log.is_some();
        let mut shared = match &mut self.map {
            Some(map) => {
                let region = map.prepare().map_err(during(Step::Share))?;
                vec![(MAP_VARIABLE, descriptor(region)?)]
            }
            None => Vec::new(),
        };
        shared.extend(log.map(|log| (LOG_VARIABLE, log)));
        let ended = self.execute(input, shared);
        let quiet = self.sweep.is_some_and(|sweep| sweep.complete);
        // Also after an error, so that no count is left for the next execution.
        if let Some(map) = &mut self.map {
            map.collect(trace, quiet).map_err(during(Step::Share))?;
        }
        match self.log.as_mut().filter(|_| asked) {
            Some(log) => {
                self.comparisons = log.collect(quiet).map_err(during(Step::Share))?;
            }
            None if self.wanted => self.comparisons = ComparisonLog::Unsupported,
            None => {}
        }
        ended
    }

    /// @brief Gives what the target wrote to its standard error.
    ///
    /// @return The bytes, up to the capacity. Zeros at the end are lost.
    fn diagnostics(&self) -> &[u8] {
        &self.diagnostics
    }

    /// @brief Changes how long one execution may take.
    ///
    /// @param timeout The deadline. It is also the one of another greeting.
    fn set_timeout(&mut self, timeout: Duration) {
        self.timeout = timeout;
    }

    /// @brief Asks the target to tell what it compares, from the next execution on.
    ///
    /// @param wanted Whether the comparisons are wanted.
    fn log_comparisons(&mut self, wanted: bool) {
        self.wanted = wanted;
    }

    /// @brief Gives what the target compared in the last execution.
    ///
    /// @return [`ComparisonLog::Unsupported`] without coverage, or if the target did
    /// not say in the greeting that it has the log.
    fn comparisons(&self) -> &ComparisonLog {
        &self.comparisons
    }
}

/// @brief Gives a descriptor of shared memory for the target.
///
/// @param region The memory.
///
/// @return The descriptor.
///
/// @retval `Err(_)` There are none left.
pub(crate) fn descriptor(region: &SharedRegion) -> Result<OwnedFd, ExecError> {
    region.descriptor().map_err(during(Step::Share))
}

/// @brief Builds the environment of the target.
///
/// @param given The variables of the caller.
///
/// @param policy What to do about the options of the sanitizers.
///
/// @param limits What the target may use, and the sanitizers that it has.
///
/// @return The variables, each name once.
///
/// @retval `Err(ExecError::VariableName(_))` A name is not possible.
///
/// @retval `Err(ExecError::ReservedVariable(_))` A name is one of the protocol.
///
/// @retval `Err(ExecError::Options(_))` The options cannot be joined.
pub(crate) fn environment(
    given: Vec<(OsString, OsString)>,
    policy: &SanitizerPolicy,
    limits: &ResourceLimits,
) -> Result<Vec<(OsString, OsString)>, ExecError> {
    let mut variables = BTreeMap::new();
    for (name, value) in given {
        if name.is_empty() || name.as_bytes().contains(&b'=') {
            return Err(ExecError::VariableName(name));
        }
        for reserved in VARIABLES {
            if name == reserved {
                return Err(ExecError::ReservedVariable(reserved));
            }
        }
        variables.insert(name, value);
    }
    if let SanitizerPolicy::Enforce(symbolize) = policy {
        let user = |name: &str| {
            variables
                .get(OsStr::new(name))
                .map_or(OsStr::new(""), OsString::as_os_str)
        };
        let allocator = limits.allocator();
        let mut options = vec![
            (
                ASAN_OPTIONS,
                sanitizer_options::asan(user(ASAN_OPTIONS), symbolize, allocator)?,
            ),
            (
                UBSAN_OPTIONS,
                sanitizer_options::ubsan(user(UBSAN_OPTIONS), symbolize)?,
            ),
        ];
        // The others keep what they do by themselves, unless something was asked.
        if allocator != Allocator::default() {
            for (variable, there) in [
                (MSAN_OPTIONS, limits.runtimes.memory),
                (TSAN_OPTIONS, limits.runtimes.thread),
                (HWASAN_OPTIONS, limits.runtimes.hwaddress),
            ] {
                if there {
                    let joined =
                        sanitizer_options::allocation(variable, user(variable), allocator)?;
                    options.push((variable, joined));
                }
            }
        }
        for (variable, value) in options {
            variables.insert(variable.into(), value);
        }
    }
    Ok(variables.into_iter().collect())
}

/// @brief Checks that a target can fill the file for its standard error.
///
/// At the limit it would get the signal before the file is full, and a target that
/// only writes much text would seem to use up the disk.
///
/// @param limits What the target may use.
///
/// @param capacity Most bytes that are kept.
///
/// @return Nothing.
///
/// @retval `Err(ExecError::FileSizeLimit { .. })` The limit is not above that.
pub(crate) fn check_capture(limits: &ResourceLimits, capacity: u64) -> Result<(), ExecError> {
    match limits.file_size {
        Some(limit) if limit <= capacity => Err(ExecError::FileSizeLimit { limit, capacity }),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::limits::{MemoryLimit, Runtimes};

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
        environment(given, policy, &ResourceLimits::default()).map(|variables| {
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
    fn a_sanitizer_that_the_target_has_is_told_about_its_allocator() {
        let runtimes = Runtimes {
            memory: true,
            hwaddress: true,
            ..Runtimes::default()
        };
        let names = |limits: ResourceLimits| -> Vec<OsString> {
            environment(Vec::new(), &SanitizerPolicy::default(), &limits)
                .unwrap()
                .into_iter()
                .map(|(name, _)| name)
                .collect()
        };
        let none = ResourceLimits {
            runtimes,
            ..ResourceLimits::default()
        };
        assert_eq!(names(none), ["ASAN_OPTIONS", "UBSAN_OPTIONS"]);
        let all = [
            "ASAN_OPTIONS",
            "HWASAN_OPTIONS",
            "MSAN_OPTIONS",
            "UBSAN_OPTIONS",
        ];
        let limited = ResourceLimits {
            memory: MemoryLimit::new(1, runtimes),
            ..none
        };
        assert_eq!(names(limited), all);
        let strict = ResourceLimits {
            oom_is_bug: true,
            ..none
        };
        assert_eq!(names(strict), all);
    }

    #[test]
    fn a_file_has_to_have_room_for_the_standard_error() {
        let limits = |file_size| ResourceLimits {
            file_size,
            ..ResourceLimits::default()
        };
        for file_size in [None, Some(4097)] {
            assert!(check_capture(&limits(file_size), 4096).is_ok());
        }
        // At the same size, one byte too many is a signal and no error of a write.
        let error = check_capture(&limits(Some(4096)), 4096).unwrap_err();
        assert_eq!(
            error.to_string(),
            "the limit on the size of a file is 4096 bytes, and it has to be more than the 4096 \
             bytes that are kept of the standard error. A lower hard limit of this process \
             takes its place"
        );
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
    fn a_variable_of_the_protocol_is_refused() {
        for name in [
            "SPLICEFUZZ_MAP_FD",
            "SPLICEFUZZ_TABLE_FD",
            "SPLICEFUZZ_CONTROL_FD",
            "SPLICEFUZZ_STATUS_FD",
            "SPLICEFUZZ_INPUT_FD",
        ] {
            let error = build(&[(name, "3")], &SanitizerPolicy::Untouched).unwrap_err();
            assert_eq!(
                error.to_string(),
                format!("the variable {name} is only for splicefuzz")
            );
        }
    }

    #[test]
    fn a_loader_that_finds_no_library_is_told_from_an_exit() {
        let code = |exit_code| Verdict::Completed { exit_code };
        let glibc = b"x: error while loading shared libraries: liby.so: cannot open";
        assert_eq!(Missing::find(code(127), glibc), Some(Missing::Library));
        let musl = b"Error loading shared library liby.so: No such file";
        assert_eq!(Missing::find(code(127), musl), Some(Missing::Library));
        assert_eq!(Missing::find(code(1), glibc), None);
        assert_eq!(Missing::find(code(127), b"command not found"), None);
        assert_eq!(Missing::find(Verdict::TimedOut, glibc), None);
        let error = ExecError::Hidden {
            program: "/a".into(),
            missing: Missing::Interpreter,
            hidden: vec!["/home/u".into(), "/tmp\n".into()],
        };
        let text = error.to_string();
        assert!(text.contains("/home/u, /tmp\\x0a. "), "{text}");
        assert!(text.contains("--sandbox-show") && text.contains("--sandbox off"));
    }

    #[test]
    fn a_failure_of_the_system_names_the_step() {
        for step in [
            Step::Supervise,
            Step::Input,
            Step::Capture,
            Step::Share,
            Step::Wait,
            Step::Sweep,
            Step::Talk,
        ] {
            let error = during(step)(io::ErrorKind::Other.into());
            assert_eq!(error.to_string(), format!("cannot {step}"));
        }
    }
}
