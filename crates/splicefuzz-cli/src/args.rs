/*
 * @file args.rs
 * @brief Definition of the command line arguments.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

//! @brief Definition of the command line arguments.
//!
//! The texts of the help are given in attributes. Without them clap would take
//! the documentation comments, tags included.

use std::ffi::OsString;
use std::num::{NonZeroU32, NonZeroUsize};
use std::path::PathBuf;
use std::time::Duration;

use clap::builder::{OsStringValueParser, TypedValueParser as _};
use clap::parser::ValueSource;
use clap::{
    ArgMatches, Args, CommandFactory as _, FromArgMatches as _, Parser, Subcommand, ValueEnum,
};
use splicefuzz::fuzz::MAX_EDGES;
use splicefuzz::sandbox::THIS_PROGRAM;
use splicefuzz::triage::{Precision, SignaturePolicy};
use splicefuzz::{
    BlockSizes, Buckets, Budget, CHECKPOINT_EVERY, Cost, ExecutorKind, ITERATIONS, LimitOptions,
    SandboxMode, SandboxOptions, Schedule, Setting,
};

use crate::value::{Bound, Checkpoint, Restart};
use crate::{exit, value};

/// @brief The arguments of the program.
#[derive(Debug, Parser)]
#[command(
    name = "splicefuzz",
    version,
    about = "A coverage-guided fuzzer for C and C++ programs whose campaigns can be repeated exactly",
    after_help = exit::HELP
)]
pub struct Arguments {
    /// @brief The command to run.
    #[command(subcommand)]
    pub command: Command,
}

impl Arguments {
    /// @brief Reads the arguments of this process.
    ///
    /// @return The arguments, and which options of a campaign were given. An option that
    /// was not has its default, and nothing else tells the two apart.
    ///
    /// @retval `Err(_)` The program ends with a text: the help, or what is wrong.
    pub fn read() -> Result<(Self, Vec<Setting>), clap::Error> {
        let mut command = Self::command();
        let matches = command.try_get_matches_from_mut(std::env::args_os())?;
        let given = matches.subcommand_matches("fuzz").map(given);
        let arguments =
            Self::from_arg_matches(&matches).map_err(|error| error.format(&mut command))?;
        Ok((arguments, given.unwrap_or_default()))
    }
}

/// @brief Lists the options of a campaign that the command line has.
///
/// @param matches What was read for `fuzz`.
///
/// @return The settings.
fn given(matches: &ArgMatches) -> Vec<Setting> {
    /// @brief The names of the fields of [`FuzzArguments`], and what they set.
    const NAMES: [(&str, Setting); 24] = [
        ("seed", Setting::Seed),
        ("deterministic", Setting::Deterministic),
        ("max_len", Setting::MaxLen),
        ("max_findings", Setting::MaxFindings),
        ("blind", Setting::Coverage),
        ("max_edges", Setting::Coverage),
        ("buckets", Setting::Buckets),
        ("schedule", Setting::Schedule),
        ("no_favored", Setting::Favored),
        ("cost", Setting::Cost),
        ("trim", Setting::Trim),
        ("no_trim", Setting::Trim),
        ("block_sizes", Setting::BlockSizes),
        ("no_splice", Setting::Splice),
        ("walk", Setting::Walk),
        ("cmp", Setting::Comparisons),
        ("no_cmp", Setting::Comparisons),
        ("auto_dictionary", Setting::AutoDictionary),
        ("no_auto_dictionary", Setting::AutoDictionary),
        ("dictionaries", Setting::Dictionaries),
        ("executor", Setting::Executor),
        ("iterations", Setting::Iterations),
        ("timeout", Setting::Timeout),
        ("hang_timeout", Setting::HangTimeout),
    ];
    let is_given = |name| matches.value_source(name) == Some(ValueSource::CommandLine);
    let given = NAMES.into_iter().filter(|(name, _)| is_given(*name));
    given.map(|(_, setting)| setting).collect()
}

/// @brief The commands.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// @brief `splicefuzz cc`.
    #[command(
        about = "Compile and link a C target with clang, with the instrumentation that reports its \
                 coverage",
        after_help = exit::CC_HELP
    )]
    Cc(CcArguments),
    /// @brief `splicefuzz c++`.
    #[command(
        name = "c++",
        about = "The same as cc, with clang++ for C++",
        after_help = exit::CC_HELP
    )]
    Cxx(CcArguments),
    /// @brief `splicefuzz fuzz`.
    #[command(
        about = "Run a target on random changes of the seeds, keep the inputs that reach new code, \
                 and save the ones that make it crash or hang",
        after_help = exit::HELP
    )]
    Fuzz(FuzzArguments),
    /// @brief `splicefuzz lineage`.
    #[command(
        about = "Rebuild a saved input from its seed, and say how it was made. It runs nothing",
        after_help = exit::HELP
    )]
    Lineage(LineageArguments),
    /// @brief `splicefuzz repro`.
    #[command(
        about = "Run a target once on an input, say how it ended and read its sanitizer report",
        after_help = exit::HELP
    )]
    Repro(RunArguments),
    /// @brief `splicefuzz showmap`.
    #[command(
        about = "Run a target once on an input, and list the edges of the program that it reaches",
        after_help = exit::HELP
    )]
    Showmap(ShowmapArguments),
    /// @brief `splicefuzz cmin`.
    #[command(
        about = "Copy a few files of a corpus that together reach what all of them do",
        after_help = exit::HELP
    )]
    Cmin(CminArguments),
    /// @brief `splicefuzz triage`.
    #[command(
        about = "Run the crashes and the hangs of a campaign again, and say which ones are \
                 probably the same bug",
        after_help = exit::HELP
    )]
    Triage(TriageArguments),
    /// @brief `splicefuzz tmin`.
    #[command(
        about = "Make an input smaller while it shows the same bug, or reaches the same",
        after_help = exit::HELP
    )]
    Tmin(TminArguments),
    /// @brief `splicefuzz doctor`.
    #[command(
        about = "Say what this host offers, and what splicefuzz does about it today",
        after_help = exit::HELP
    )]
    Doctor(DoctorArguments),
}

/// @brief The arguments of `splicefuzz cc` and of `splicefuzz c++`.
#[derive(Debug, Args)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each one is an option of its own, and they combine"
)]
pub struct CcArguments {
    /// @brief Whether AddressSanitizer is added.
    #[arg(long, help = "Add AddressSanitizer")]
    pub asan: bool,
    /// @brief Whether UndefinedBehaviorSanitizer is added.
    #[arg(
        long,
        help = "Add UndefinedBehaviorSanitizer, and end the program at the first error"
    )]
    pub ubsan: bool,
    /// @brief Whether the program gets the `main` of a harness.
    #[arg(
        long,
        help = "Link a main that calls LLVMFuzzerTestOneInput, as -fsanitize=fuzzer does"
    )]
    pub driver: bool,
    /// @brief Whether the program can tell what it compares.
    #[arg(
        long,
        help = "Let `fuzz` and `showmap --cmp` see what the program compares. Use it for every \
                file and for the link"
    )]
    pub cmp: bool,
    /// @brief The arguments of the compiler.
    #[arg(
        last = true,
        required = true,
        value_name = "ARGUMENT",
        help = "The arguments of the compiler, passed on as they are"
    )]
    pub arguments: Vec<OsString>,
}

/// @brief The arguments of `splicefuzz fuzz`.
#[expect(
    clippy::struct_excessive_bools,
    reason = "each one is a switch of the command line"
)]
#[derive(Debug, Args)]
pub struct FuzzArguments {
    /// @brief The directory of the seeds.
    #[arg(
        short = 'i',
        long,
        value_name = "SEEDS",
        required_unless_present = "resume",
        conflicts_with = "resume",
        help = "Directory with the seeds. Only the regular files directly in it are used"
    )]
    pub input: Option<PathBuf>,
    /// @brief The output directory.
    #[arg(
        short = 'o',
        long,
        value_name = "OUTPUT",
        help = "Directory for the results. It must not exist, or be empty. With --resume, the one \
                of the campaign"
    )]
    pub output: PathBuf,
    /// @brief Whether a campaign goes on.
    #[arg(
        long,
        help = "Go on with the campaign of the output directory from its last checkpoint, and do \
                again what came after it. It needs the same target, and no seeds. The options \
                that it began with are kept; only the budget, the limits, the sandbox and the \
                checkpoints can be other ones"
    )]
    pub resume: bool,
    /// @brief Executions between two checkpoints.
    #[arg(
        long,
        value_name = "N",
        default_value_t = Checkpoint(Some(CHECKPOINT_EVERY)),
        value_parser = value::checkpoint,
        help = "Write down where the campaign is after so many executions, so that --resume can \
                go on from there. It also does so after the seeds and at the end. With none it \
                never does, and the campaign cannot be resumed"
    )]
    pub checkpoint_every: Checkpoint,
    /// @brief The seed of the random decisions.
    #[arg(
        long,
        value_name = "N",
        value_parser = value::seed,
        help = "Seed of the random decisions: a number of 64 bits, decimal or 0x and hexadecimal. \
                By default the system gives one, and it is reported"
    )]
    pub seed: Option<u64>,
    /// @brief When the campaign ends.
    #[arg(
        long,
        value_name = "BUDGET",
        value_parser = value::budget,
        help = "End after a number of executions, as 1000000x, or after a time, as 90s, 30m or \
                2h. By default it runs until it is interrupted"
    )]
    pub budget: Option<Budget>,
    /// @brief Whether nothing may depend on the clock.
    #[arg(
        long,
        help = "Let nothing depend on the clock: refuse a budget that is a time, report the \
                progress by executions, and do not measure how long an entry takes"
    )]
    pub deterministic: bool,
    /// @brief Findings of each kind that are saved.
    #[arg(
        long,
        value_name = "K",
        default_value = "8",
        value_parser = value::count,
        help = "Save at most so many inputs for each way of ending: a timeout, a signal, or a \
                signal that a new process did not get again"
    )]
    pub max_findings: NonZeroUsize,
    /// @brief Whether the coverage is not looked at.
    #[arg(
        long,
        conflicts_with = "max_edges",
        help = "Do not look at the coverage: the target does not have to be built with splicefuzz \
                cc, and only the seeds are changed"
    )]
    pub blind: bool,
    /// @brief Most guards of the target.
    #[arg(
        long,
        value_name = "N",
        default_value_t = MAX_EDGES,
        value_parser = clap::value_parser!(u32).range(1..),
        help = "Refuse a target with more edges than this. A campaign reserves one byte for each \
                edge that the target has"
    )]
    pub max_edges: u32,
    /// @brief How the counts of a trace are grouped.
    #[arg(
        long,
        value_enum,
        default_value_t = BucketTable::Classic,
        help = "Which counts of a position are the same behaviour: classic tells 2 from 3, and v5 \
                tells 32 from 64. It changes nothing with --blind"
    )]
    pub buckets: BucketTable,
    /// @brief How the queue is gone through.
    #[command(flatten)]
    pub queue: QueueArguments,
    /// @brief What is done to an entry.
    #[command(flatten)]
    pub mutation: MutationArguments,
    /// @brief What the comparisons of the target are used for.
    #[command(flatten)]
    pub comparison: ComparisonArguments,
    /// @brief Whether the progress is not shown.
    #[arg(long, help = "Do not write the progress on the standard error")]
    pub quiet: bool,
    /// @brief How an input is run.
    #[arg(
        long,
        value_enum,
        default_value_t = Executor::Auto,
        help = "How an input is run. With --blind it is always forkexec"
    )]
    pub executor: Executor,
    /// @brief Most inputs of one process.
    #[arg(
        long,
        value_name = "N",
        default_value_t = ITERATIONS,
        help = "With the persistent executor, run so many inputs in one process before another one \
                takes its place. With 1, no input sees what another one left in memory"
    )]
    pub iterations: NonZeroU32,
    /// @brief How long one execution may take.
    #[arg(
        long,
        value_name = "TIME",
        value_parser = value::duration,
        help = "How long one execution may take: 1s, 250ms, or a number of seconds. By default it \
                is 1s for the seeds, and then ten times what the slowest of them took, between \
                100ms and 1s; with --deterministic it stays at 1s"
    )]
    pub timeout: Option<Duration>,
    /// @brief How long an input may take the second time.
    #[arg(
        long,
        value_name = "TIME",
        value_parser = value::duration,
        help = "How long an input that did not end in time may take in a new process, before it is \
                saved as a hang. By default three times the other deadline, and at least 1s"
    )]
    pub hang_timeout: Option<Duration>,
    /// @brief Largest input.
    #[arg(
        long,
        value_name = "SIZE",
        default_value = "1MiB",
        value_parser = value::length,
        help = "Make no larger input and use no larger seed: 64KiB, 1MiB, or a number of bytes, \
                up to 256MiB"
    )]
    pub max_len: u32,
    /// @brief Variables of the target.
    #[arg(
        long,
        value_name = "NAME=VALUE",
        value_parser = OsStringValueParser::new().try_map(value::variable),
        help = "Set a variable of the target. It gets no other, apart from the options of the \
                sanitizers. It is written in the output directory. Can be repeated"
    )]
    pub env: Vec<(OsString, OsString)>,
    /// @brief How much the target may use.
    #[command(flatten)]
    pub limits: LimitArguments,
    /// @brief Where the target runs.
    #[command(flatten)]
    pub sandbox: SandboxArguments,
    /// @brief After how many inputs the sandbox is replaced.
    #[arg(
        long,
        value_name = "N",
        default_value = "50000",
        value_parser = value::restart,
        help = "Start a target that stays alive again after N inputs, in a new sandbox with empty \
                temporary directories, or none for never"
    )]
    pub sandbox_restart: Restart,
    /// @brief How to write the summary.
    #[arg(long, value_enum, default_value_t = Format::Text, help = "Format of the summary")]
    pub format: Format,
    /// @brief The target and its arguments.
    #[arg(
        last = true,
        required = true,
        value_name = "TARGET",
        help = "The program and its arguments. The argument @@ is replaced with the path of the \
                input; without it, the input is the standard input"
    )]
    pub target: Vec<OsString>,
}

/// @brief The arguments of `splicefuzz fuzz` about the entries of the queue.
#[derive(Debug, Args)]
pub struct QueueArguments {
    /// @brief Which entry is changed next.
    #[arg(
        long,
        value_enum,
        default_value_t = Order::Explore,
        help = "Which entry of the queue is changed next, and how often. With --blind it is always \
                uniform"
    )]
    pub schedule: Order,
    /// @brief Whether no entry comes first.
    #[arg(
        long,
        help = "Treat every entry the same, and not the cheapest one for each edge first. It \
                changes nothing with --schedule uniform"
    )]
    pub no_favored: bool,
    /// @brief Whether a new entry is made shorter.
    #[arg(
        long,
        help = "Look for a shorter form of each new entry that reaches the same, with up to 512 \
                executions. A blind campaign never does it"
    )]
    pub trim: bool,
    /// @brief Whether no entry is made shorter.
    #[arg(
        long,
        overrides_with = "trim",
        help = "Keep a new entry as it is, which is the default. Of this and --trim, the last one \
                counts"
    )]
    pub no_trim: bool,
    /// @brief What an entry costs.
    #[arg(
        long,
        value_enum,
        value_name = "COST",
        help = "What makes an entry cheap, besides being short. By default it is time, and work \
                with --deterministic. It changes nothing with --schedule uniform"
    )]
    pub cost: Option<Effort>,
}

/// @brief The arguments of `splicefuzz fuzz` about how an entry is changed.
#[derive(Debug, Args)]
pub struct MutationArguments {
    /// @brief The dictionaries.
    #[arg(
        short = 'x',
        long = "dictionary",
        value_name = "FILE",
        help = "Use the words of this file, a dictionary in the form of AFL. Can be repeated"
    )]
    pub dictionaries: Vec<PathBuf>,
    /// @brief Whether entries are not joined.
    #[arg(
        long,
        help = "Do not join an entry with others when a whole cycle found nothing. It changes \
                nothing with --schedule uniform"
    )]
    pub no_splice: bool,
    /// @brief Whether an entry gets every small change.
    #[arg(
        long,
        help = "Make every small change of a new entry once, in order, before the random ones. \
                AFL calls these the deterministic stages; --deterministic is something else"
    )]
    pub walk: bool,
    /// @brief How long the blocks are.
    #[arg(
        long,
        value_enum,
        default_value_t = Blocks::Small,
        value_name = "SIZES",
        help = "How long the blocks are that a random change inserts, removes or overwrites"
    )]
    pub block_sizes: Blocks,
}

/// @brief The arguments of `splicefuzz fuzz` about what the target compares.
#[expect(
    clippy::struct_excessive_bools,
    reason = "each one is a switch of the command line, and two of them only undo the others"
)]
#[derive(Debug, Args)]
pub struct ComparisonArguments {
    /// @brief Whether the values that the target compared are replaced.
    #[arg(
        long,
        help = "Write in each new entry what the target compared parts of it with. The target has \
                to be built with `splicefuzz cc --cmp`, and else it changes nothing"
    )]
    pub cmp: bool,
    /// @brief Whether they are not.
    #[arg(
        long,
        overrides_with = "cmp",
        help = "Do not, which is the default. Of this and --cmp, the last one counts"
    )]
    pub no_cmp: bool,
    /// @brief Whether they give words.
    #[arg(
        long,
        help = "Use what the target compared as words of a dictionary. The target has to be built \
                with `splicefuzz cc --cmp`, and else it changes nothing"
    )]
    pub auto_dictionary: bool,
    /// @brief Whether they do not.
    #[arg(
        long,
        overrides_with = "auto_dictionary",
        help = "Do not, which is the default. Of this and --auto-dictionary, the last one counts"
    )]
    pub no_auto_dictionary: bool,
}

/// @brief The values of `--cost`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Effort {
    /// @brief How long it takes.
    #[value(help = "How long the target takes. The campaign cannot be repeated then")]
    Time,
    /// @brief What the trace says.
    #[value(help = "How many edges the target passes, which is the same in each run")]
    Work,
}

impl From<Effort> for Cost {
    /// @brief Gives the cost of a name.
    ///
    /// @param effort The value of the option.
    ///
    /// @return The cost.
    fn from(effort: Effort) -> Self {
        match effort {
            Effort::Time => Self::Time,
            Effort::Work => Self::Work,
        }
    }
}

/// @brief The values of `--block-sizes`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Blocks {
    /// @brief Most of them are short.
    #[value(help = "Up to 31 bytes in 3 of 4 blocks, and up to 4096 in 1 of 16")]
    Small,
    /// @brief Short and long ones are as frequent.
    #[value(help = "Every power of two up to 4096 as often, as version 0.4.0 did")]
    Even,
}

impl From<Blocks> for BlockSizes {
    /// @brief Gives the sizes of a name.
    ///
    /// @param blocks The value of the option.
    ///
    /// @return The sizes.
    fn from(blocks: Blocks) -> Self {
        match blocks {
            Blocks::Small => Self::Small,
            Blocks::Even => Self::Even,
        }
    }
}

/// @brief The values of `--executor`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Executor {
    /// @brief The fastest one that the target allows.
    #[value(help = "persistent for a harness, and forkserver for any other target")]
    Auto,
    /// @brief A new process for each input.
    #[value(name = "forkexec", help = "Start the program again for each input")]
    ForkExec,
    /// @brief A copy of the target for each input.
    #[value(help = "Start the program once, and let it create a copy of itself for each input")]
    Forkserver,
    /// @brief A copy of the target for many inputs.
    #[value(help = "Run many inputs in each copy. Only for a harness with the driver")]
    Persistent,
}

impl Executor {
    /// @brief Gives the choice of a name.
    ///
    /// @return The executor, or `None` if the target decides.
    pub const fn kind(self) -> Option<ExecutorKind> {
        match self {
            Self::Auto => None,
            Self::ForkExec => Some(ExecutorKind::ForkExec),
            Self::Forkserver => Some(ExecutorKind::Forkserver),
            Self::Persistent => Some(ExecutorKind::Persistent),
        }
    }
}

/// @brief The values of `--schedule`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Order {
    /// @brief The queue in cycles, by how good an entry looks.
    #[value(
        help = "Go through the queue in cycles, and change quick, new and deep entries, and \
                    those that reach much, more often"
    )]
    Explore,
    /// @brief The queue in cycles, by how rare a path is.
    #[value(help = "The same, with more for the entries whose path few inputs take")]
    Fast,
    /// @brief Any entry.
    #[value(help = "Take any entry each time, and change it once, as version 0.4.0 did")]
    Uniform,
}

impl From<Order> for Schedule {
    /// @brief Gives the schedule of a name.
    ///
    /// @param order The value of the option.
    ///
    /// @return The schedule.
    fn from(order: Order) -> Self {
        match order {
            Order::Explore => Self::Explore,
            Order::Fast => Self::Fast,
            Order::Uniform => Self::Uniform,
        }
    }
}

/// @brief The values of `--buckets`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum BucketTable {
    /// @brief The ones of the original AFL.
    #[value(help = "1, 2, 3, 4-7, 8-15, 16-31, 32-127, 128 or more: the ones of the original AFL")]
    Classic,
    /// @brief The ones of AFL++ since its version 5.00c.
    #[value(help = "1, 2-3, 4-7, 8-15, 16-31, 32-63, 64-127, 128 or more: the ones of AFL++ 5")]
    V5,
}

impl From<BucketTable> for Buckets {
    /// @brief Gives the table of a name.
    ///
    /// @param table The value of the option.
    ///
    /// @return The table.
    fn from(table: BucketTable) -> Self {
        match table {
            BucketTable::Classic => Self::Classic,
            BucketTable::V5 => Self::V5,
        }
    }
}

/// @brief The arguments of `splicefuzz lineage`.
#[derive(Debug, Args)]
pub struct LineageArguments {
    /// @brief The saved input.
    #[arg(
        value_name = "INPUT",
        help = "An input inside the output directory of a campaign, such as \
                out/crashes/id:000000,sig:06"
    )]
    pub input: PathBuf,
    /// @brief Where the rebuilt bytes go.
    #[arg(
        short = 'o',
        long,
        value_name = "FILE",
        help = "Write the rebuilt bytes to this file, which must not exist"
    )]
    pub output: Option<PathBuf>,
    /// @brief How to write the result.
    #[arg(long, value_enum, default_value_t = Format::Text, help = "Format of the output")]
    pub format: Format,
}

/// @brief The arguments of the commands that run a target once: all the ones of
/// `splicefuzz repro`.
#[derive(Debug, Args)]
pub struct RunArguments {
    /// @brief The file with the input.
    #[arg(
        value_name = "INPUT",
        help = "File with the input. It must be a regular file and not a link"
    )]
    pub input: PathBuf,
    /// @brief How long the target may run.
    #[arg(
        long,
        value_name = "TIME",
        default_value = "5s",
        value_parser = value::duration,
        help = "How long the target may run: 5s, 250ms, or a number of seconds"
    )]
    pub timeout: Duration,
    /// @brief Largest input.
    #[arg(
        long,
        value_name = "SIZE",
        default_value = "1MiB",
        value_parser = value::size,
        help = "Refuse a larger input: 64KiB, 1MiB, or a number of bytes"
    )]
    pub max_len: u64,
    /// @brief Variables of the target.
    #[arg(
        long,
        value_name = "NAME=VALUE",
        value_parser = OsStringValueParser::new().try_map(value::variable),
        help = "Set a variable of the target. It gets no other, apart from the options of the \
                sanitizers. Can be repeated"
    )]
    pub env: Vec<(OsString, OsString)>,
    /// @brief How much the target may use.
    #[command(flatten)]
    pub limits: LimitArguments,
    /// @brief Where the target runs.
    #[command(flatten)]
    pub sandbox: SandboxArguments,
    /// @brief Whether addresses stay without names.
    #[arg(
        long,
        help = "Do not look for llvm-symbolizer: the output has addresses and no names"
    )]
    pub no_symbolize: bool,
    /// @brief Whether core dumps are suppressed.
    #[arg(
        long,
        help = "Suppress the core dump of the target. By default your own limits apply"
    )]
    pub no_core: bool,
    /// @brief How to write the result.
    #[arg(long, value_enum, default_value_t = Format::Text, help = "Format of the output")]
    pub format: Format,
    /// @brief The target and its arguments.
    #[arg(
        last = true,
        required = true,
        value_name = "TARGET",
        help = "The program and its arguments. The argument @@ is replaced with the path of the \
                input; without it, the input is the standard input"
    )]
    pub target: Vec<OsString>,
}

/// @brief The arguments of `splicefuzz showmap`.
#[derive(Debug, Args)]
pub struct ShowmapArguments {
    /// @brief The input, the target and how to run it.
    #[command(flatten)]
    pub run: RunArguments,
    /// @brief Most guards of the target.
    #[arg(
        long,
        value_name = "N",
        default_value_t = MAX_EDGES,
        value_parser = clap::value_parser!(u32).range(1..),
        help = "Refuse a target with more edges than this"
    )]
    pub max_edges: u32,
    /// @brief Whether the comparisons are listed in place of the edges.
    #[arg(
        long,
        help = "List what the target compared, and not its edges. It has to be built with \
                `splicefuzz cc --cmp`"
    )]
    pub cmp: bool,
}

/// @brief The arguments of `splicefuzz cmin`.
#[derive(Debug, Args)]
pub struct CminArguments {
    /// @brief The directory with the corpus.
    #[arg(
        short = 'i',
        long,
        value_name = "CORPUS",
        help = "Directory with the corpus. Only the regular files directly in it are used, and \
                none is changed"
    )]
    pub input: PathBuf,
    /// @brief The directory for the result.
    #[arg(
        short = 'o',
        long,
        value_name = "REDUCED",
        help = "Directory for the files that are kept. It must not exist, or be empty"
    )]
    pub output: PathBuf,
    /// @brief How long the target may run with a file.
    #[arg(
        long,
        value_name = "TIME",
        default_value = "5s",
        value_parser = value::duration,
        help = "How long the target may run with one file: 5s, 250ms, or a number of seconds"
    )]
    pub timeout: Duration,
    /// @brief Largest file.
    #[arg(
        long,
        value_name = "SIZE",
        default_value = "1MiB",
        value_parser = value::length,
        help = "Do not use a larger file: 64KiB, 1MiB, or a number of bytes, up to 256MiB"
    )]
    pub max_len: u32,
    /// @brief Most guards of the target.
    #[arg(
        long,
        value_name = "N",
        default_value_t = MAX_EDGES,
        value_parser = clap::value_parser!(u32).range(1..),
        help = "Refuse a target with more edges than this"
    )]
    pub max_edges: u32,
    /// @brief How the counts of a trace are grouped.
    #[arg(
        long,
        value_enum,
        default_value_t = BucketTable::Classic,
        help = "Which counts of a position are the same behaviour. Use the table of the campaigns \
                that the corpus is for"
    )]
    pub buckets: BucketTable,
    /// @brief Whether each file is run only once.
    #[arg(
        long,
        help = "Run each file once and not twice. It takes half the time, and a file that does not \
                reach the same each time is not noticed"
    )]
    pub no_check: bool,
    /// @brief Variables of the target.
    #[arg(
        long,
        value_name = "NAME=VALUE",
        value_parser = OsStringValueParser::new().try_map(value::variable),
        help = "Set a variable of the target. It gets no other, apart from the options of the \
                sanitizers. Can be repeated"
    )]
    pub env: Vec<(OsString, OsString)>,
    /// @brief How much the target may use.
    #[command(flatten)]
    pub limits: LimitArguments,
    /// @brief Where the target runs.
    #[command(flatten)]
    pub sandbox: SandboxArguments,
    /// @brief How to write the result.
    #[arg(long, value_enum, default_value_t = Format::Text, help = "Format of the output")]
    pub format: Format,
    /// @brief The target and its arguments.
    #[arg(
        last = true,
        required = true,
        value_name = "TARGET",
        help = "The program and its arguments. The argument @@ is replaced with the path of the \
                input; without it, the input is the standard input"
    )]
    pub target: Vec<OsString>,
}

/// @brief The arguments about how much a target may use.
#[derive(Debug, Args)]
pub struct LimitArguments {
    /// @brief Most bytes of a file.
    #[arg(
        long,
        value_name = "SIZE",
        default_value = "1GiB",
        value_parser = value::bound,
        help = "End the target when it writes a larger file: 64MiB, 1GiB, a number of bytes, or \
                none. It is no finding. It has to be more than 1MiB, which is what is kept of the \
                standard error"
    )]
    pub file_size_limit: Bound,
    /// @brief Most memory.
    #[arg(
        long,
        value_name = "SIZE",
        default_value = "2GiB",
        value_parser = value::bound,
        help = "Refuse more memory than this to the target, or none for no limit. If its file \
                shows a sanitizer that needs much address space, such as AddressSanitizer, this is \
                the limit of one allocation, and many small ones have none"
    )]
    pub memory_limit: Bound,
    /// @brief Whether an allocation that is refused is an error.
    #[arg(
        long,
        help = "Let a sanitizer report an allocation that cannot be made as an error. By default \
                malloc gives a null pointer. Without a sanitizer it changes nothing"
    )]
    pub oom_is_bug: bool,
}

impl From<LimitArguments> for LimitOptions {
    /// @brief Gives the limits of the options.
    ///
    /// @param arguments The options.
    ///
    /// @return The limits.
    fn from(arguments: LimitArguments) -> Self {
        Self {
            file_size: arguments.file_size_limit.0,
            memory: arguments.memory_limit.0,
            oom_is_bug: arguments.oom_is_bug,
        }
    }
}

/// @brief The arguments about where a target runs.
#[derive(Debug, Args)]
pub struct SandboxArguments {
    /// @brief Whether there is a sandbox.
    #[arg(
        long = "sandbox",
        value_enum,
        value_name = "MODE",
        default_value_t = Confinement::Auto,
        help = "Whether the target gets namespaces of its own and is denied files by Landlock: \
                writes only in temporary directories of its own, no network, only its own \
                processes, and your home, /root, /run, /mnt, /media and the output directory \
                hidden"
    )]
    pub mode: Confinement,
    /// @brief What else is hidden.
    #[arg(
        long = "sandbox-hide",
        value_name = "PATH",
        help = "Hide this file or directory from the target too. Can be repeated"
    )]
    pub hide: Vec<PathBuf>,
    /// @brief What is shown.
    #[arg(
        long = "sandbox-show",
        value_name = "PATH",
        help = "Show this file or directory to the target, read-only, although it is hidden: a \
                library that it needs, for example. The program is always there. Can be repeated"
    )]
    pub show: Vec<PathBuf>,
    /// @brief What can be written.
    #[arg(
        long = "sandbox-write",
        value_name = "PATH",
        help = "Let the target write in this file or directory, also if it is hidden. It cannot be \
                the output, in it, or above it. Can be repeated"
    )]
    pub write: Vec<PathBuf>,
    /// @brief Most bytes in the temporary directories.
    #[arg(
        long = "sandbox-tmp-size",
        value_name = "SIZE",
        default_value = "64MiB",
        value_parser = value::size,
        help = "Most bytes in /tmp, /var/tmp and /dev/shm together, which are new and empty for \
                the target"
    )]
    pub temporary_size: u64,
    /// @brief Most processes.
    #[arg(
        long,
        value_name = "N",
        default_value = "256",
        value_parser = value::number,
        help = "Most processes and threads of the target at the same time, or none. It needs the \
                sandbox, because without it the others of the user would count"
    )]
    pub process_limit: Bound,
}

impl From<SandboxArguments> for SandboxOptions {
    /// @brief Gives the sandbox of the options.
    ///
    /// @param arguments The options.
    ///
    /// @return The options of the library, with this program as the launcher.
    fn from(arguments: SandboxArguments) -> Self {
        Self {
            mode: match arguments.mode {
                Confinement::Auto => SandboxMode::Auto,
                Confinement::Require => SandboxMode::Require,
                Confinement::Off => SandboxMode::Off,
            },
            launcher: Some(THIS_PROGRAM.into()),
            hide: arguments.hide,
            show: arguments.show,
            write: arguments.write,
            temporary_size: arguments.temporary_size,
            processes: arguments.process_limit.0,
            // This process has one thread, and does nothing after its command.
            confine_engine: true,
        }
    }
}

/// @brief The values of `--sandbox`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Confinement {
    /// @brief What this machine allows.
    #[value(help = "What this machine allows. The output says what is in place and what is not")]
    Auto,
    /// @brief All of it.
    #[value(help = "All of it, or the target is not run")]
    Require,
    /// @brief None of it.
    #[value(help = "None of it: the target can do what you can")]
    Off,
}

/// @brief The arguments about how a signature is made.
#[derive(Debug, Args)]
pub struct SignatureArguments {
    /// @brief Most frames of the stack.
    #[arg(
        id = "frames",
        long = "signature-frames",
        value_name = "N",
        default_value = "3",
        value_parser = clap::value_parser!(u8).range(0..=64),
        help = "How many frames of the stack are part of a signature, from 0 to 64. With more, one \
                bug has more signatures"
    )]
    pub frames: u8,
    /// @brief What a frame is known by.
    #[arg(
        id = "precision",
        long = "signature-by",
        value_name = "WHAT",
        value_enum,
        default_value_t = By::Function,
        help = "What a frame of a signature is known by"
    )]
    pub precision: By,
}

impl From<SignatureArguments> for SignaturePolicy {
    /// @brief Gives the policy of the options.
    ///
    /// @param arguments The options.
    ///
    /// @return The policy.
    fn from(arguments: SignatureArguments) -> Self {
        Self {
            frames: arguments.frames.into(),
            precision: match arguments.precision {
                By::Function => Precision::Function,
                By::Line => Precision::Line,
            },
        }
    }
}

/// @brief The values of `--signature-by`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum By {
    /// @brief Its function.
    #[value(help = "Its function. Two bugs of the same kind in one function are one")]
    Function,
    /// @brief Its function and its line.
    #[value(help = "Its function and its line. One bug that is reached at two lines is two")]
    Line,
}

/// @brief The arguments of `splicefuzz triage`.
#[derive(Debug, Args)]
pub struct TriageArguments {
    /// @brief The output directory of the campaign.
    #[arg(
        value_name = "DIRECTORY",
        help = "The output directory of a campaign. Nothing in it is changed"
    )]
    pub directory: PathBuf,
    /// @brief The directory for the report.
    #[arg(
        long,
        value_name = "REPORT",
        help = "Write the report in all its forms to this directory, with an example of each \
                group and how to run it. It must not exist, or be empty"
    )]
    pub report: Option<PathBuf>,
    /// @brief The directory with the source code.
    #[arg(
        long,
        value_name = "SOURCE",
        help = "The directory with the source code, as the compiler saw it. The files in SARIF are \
                relative to it, and one outside it has no place there"
    )]
    pub source_root: Option<PathBuf>,
    /// @brief How the signatures are made.
    #[command(flatten)]
    pub signature: SignatureArguments,
    /// @brief Most inputs.
    #[arg(
        long,
        value_name = "N",
        default_value = "10000",
        value_parser = value::count,
        help = "Look at no more inputs than this: first the crashes and then the hangs, the \
                smallest ones first. The others are counted"
    )]
    pub max_findings: NonZeroUsize,
    /// @brief Most groups.
    #[arg(
        long,
        value_name = "N",
        default_value = "1000",
        value_parser = value::count,
        help = "Make no more groups than this. A finding that would need another one is listed"
    )]
    pub max_groups: NonZeroUsize,
    /// @brief How long the target may run.
    #[arg(
        long,
        value_name = "TIME",
        default_value = "5s",
        value_parser = value::duration,
        help = "How long the target may run with one input: 5s, 250ms, or a number of seconds"
    )]
    pub timeout: Duration,
    /// @brief How long it may run with a hang.
    #[arg(
        long,
        value_name = "TIME",
        value_parser = value::duration,
        help = "The same for the inputs that did not end in time. By default it is the other \
                deadline, and it cannot be shorter"
    )]
    pub hang_timeout: Option<Duration>,
    /// @brief Largest input.
    #[arg(
        long,
        value_name = "SIZE",
        default_value = "1MiB",
        value_parser = value::length,
        help = "Do not run a larger input: 64KiB, 1MiB, or a number of bytes, up to 256MiB"
    )]
    pub max_len: u32,
    /// @brief Variables of the target.
    #[arg(
        long,
        value_name = "NAME=VALUE",
        value_parser = OsStringValueParser::new().try_map(value::variable),
        help = "Set a variable of the target. It gets no other, apart from the options of the \
                sanitizers. Can be repeated"
    )]
    pub env: Vec<(OsString, OsString)>,
    /// @brief How much the target may use.
    #[command(flatten)]
    pub limits: LimitArguments,
    /// @brief Where the target runs.
    #[command(flatten)]
    pub sandbox: SandboxArguments,
    /// @brief Whether addresses stay without names.
    #[arg(
        long,
        help = "Do not look for llvm-symbolizer: it is faster, and the signatures are made of \
                addresses, which change with each build"
    )]
    pub no_symbolize: bool,
    /// @brief Whether core dumps are suppressed.
    #[arg(
        long,
        help = "Suppress the core dumps of the target. By default your own limits apply"
    )]
    pub no_core: bool,
    /// @brief How to write the result.
    #[arg(
        long,
        value_enum,
        default_value_t = ReportFormat::Text,
        help = "Format of the output"
    )]
    pub format: ReportFormat,
    /// @brief The target and its arguments.
    #[arg(
        last = true,
        required = true,
        value_name = "TARGET",
        help = "The program and its arguments. The argument @@ is replaced with the path of the \
                input; without it, the input is the standard input"
    )]
    pub target: Vec<OsString>,
}

/// @brief Formats of the report of a triage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ReportFormat {
    /// @brief A short text for people.
    #[value(help = "A line for each group, for people")]
    Text,
    /// @brief A page in Markdown.
    #[value(help = "The whole report, in Markdown")]
    Md,
    /// @brief One JSON object.
    #[value(help = "One JSON object for programs")]
    Json,
    /// @brief A log of SARIF.
    #[value(help = "A log in SARIF 2.1.0, for code scanning")]
    Sarif,
}

/// @brief The arguments of `splicefuzz tmin`.
#[derive(Debug, Args)]
pub struct TminArguments {
    /// @brief The file with the input.
    #[arg(
        value_name = "INPUT",
        help = "File with the input. It must be a regular file and not a link"
    )]
    pub input: PathBuf,
    /// @brief The file for the result.
    #[arg(
        short = 'o',
        long,
        value_name = "MINIMAL",
        help = "Write the smaller input to this file, which must not exist"
    )]
    pub output: PathBuf,
    /// @brief What is kept.
    #[arg(
        long,
        value_enum,
        value_name = "WHAT",
        default_value_t = ToKeep::Signature,
        help = "What the smaller input has in common with the first one"
    )]
    pub keep: ToKeep,
    /// @brief Most smaller inputs that are run.
    #[arg(
        long,
        value_name = "N",
        help = "Run at most so many smaller inputs. It can be 0. By default 10000, or 200 if the \
                input makes the target hang, because each one can take the whole deadline"
    )]
    pub budget: Option<u64>,
    /// @brief How the signatures are made.
    #[command(flatten)]
    pub signature: SignatureArguments,
    /// @brief Most guards of the target.
    #[arg(
        long,
        value_name = "N",
        default_value_t = MAX_EDGES,
        value_parser = clap::value_parser!(u32).range(1..),
        help = "With --keep edges, refuse a target with more edges than this"
    )]
    pub max_edges: u32,
    /// @brief How long the target may run.
    #[arg(
        long,
        value_name = "TIME",
        default_value = "5s",
        value_parser = value::duration,
        help = "How long the target may run with one input: 5s, 250ms, or a number of seconds"
    )]
    pub timeout: Duration,
    /// @brief Largest input.
    #[arg(
        long,
        value_name = "SIZE",
        default_value = "1MiB",
        value_parser = value::size,
        help = "Refuse a larger input: 64KiB, 1MiB, or a number of bytes"
    )]
    pub max_len: u64,
    /// @brief Variables of the target.
    #[arg(
        long,
        value_name = "NAME=VALUE",
        value_parser = OsStringValueParser::new().try_map(value::variable),
        help = "Set a variable of the target. It gets no other, apart from the options of the \
                sanitizers. Can be repeated"
    )]
    pub env: Vec<(OsString, OsString)>,
    /// @brief How much the target may use.
    #[command(flatten)]
    pub limits: LimitArguments,
    /// @brief Where the target runs.
    #[command(flatten)]
    pub sandbox: SandboxArguments,
    /// @brief Whether addresses stay without names.
    #[arg(
        long,
        help = "Do not look for llvm-symbolizer: each run of a crash is faster, and the signature \
                is made of addresses"
    )]
    pub no_symbolize: bool,
    /// @brief How to write the result.
    #[arg(long, value_enum, default_value_t = Format::Text, help = "Format of the output")]
    pub format: Format,
    /// @brief The target and its arguments.
    #[arg(
        last = true,
        required = true,
        value_name = "TARGET",
        help = "The program and its arguments. The argument @@ is replaced with the path of the \
                input; without it, the input is the standard input"
    )]
    pub target: Vec<OsString>,
}

/// @brief The values of `--keep`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ToKeep {
    /// @brief The signature.
    #[value(help = "The signature of the crash or of the hang, so that it is the same bug")]
    Signature,
    /// @brief The edges.
    #[value(
        help = "The edges that it reaches, however often. The target has to complete, and to be \
                built with splicefuzz cc"
    )]
    Edges,
}

/// @brief The arguments of `splicefuzz doctor`.
#[derive(Debug, Args)]
pub struct DoctorArguments {
    /// @brief How to write the result.
    #[arg(long, value_enum, default_value_t = Format::Text, help = "Format of the output")]
    pub format: Format,
}

/// @brief Formats of the output.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Format {
    /// @brief Text for people.
    #[value(help = "Text for people")]
    Text,
    /// @brief One JSON object.
    #[value(help = "One JSON object for programs")]
    Json,
}
