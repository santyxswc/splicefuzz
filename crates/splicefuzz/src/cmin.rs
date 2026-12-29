/*
 * @file cmin.rs
 * @brief Reduces a corpus to a few files that reach the same.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.5.0
 * @copyright Apache-2.0
 */

//! @brief Reduces a corpus to a few files that reach the same.

use std::ffi::OsString;
use std::path::PathBuf;
use std::time::Duration;

use splicefuzz_core::coverage::Buckets;
use splicefuzz_core::{Escaped, Resource, Signal};
use splicefuzz_engine::{CminConfig, Fate};
use splicefuzz_exec::{
    CoreDumps, CoverageMode, ForkExec, ResourceLimits, SanitizerPolicy, Settings, TargetCommand,
    TargetGuards,
};
use splicefuzz_os::reserved::Reserved;
use splicefuzz_store::{
    CorpusDirectory, FileName, Seed, SeedLimits, Seeds, Skipped, load_seeds, reserve,
};

use crate::fuzz::{MAX_EDGES, MAX_LEN, report};
use crate::limits::{self, LimitOptions};
use crate::repro::LEFT_BEHIND;
use crate::sandbox::{Confined, Needs, SandboxOptions, SandboxReport, keep};
use crate::watched::Watched;
use crate::{Error, target};

mod json;

/// @brief Most files of a kind that have a warning of their own.
const NAMED: usize = 10;

/// @brief What to reduce, and how.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CminOptions {
    /// @brief The directory with the corpus. Only the regular files directly in it are
    /// read.
    pub input: PathBuf,
    /// @brief The directory for the files that are kept. It must not exist, or be
    /// empty.
    pub output: PathBuf,
    /// @brief Most bytes of a file, up to [`MAX_LEN`]. 1 MiB by default. A larger one
    /// is not used.
    pub max_len: u32,
    /// @brief The program. A name without a slash is looked up in the `PATH` of this
    /// process. It has to be one that [`cc`](crate::cc()) built.
    pub target: OsString,
    /// @brief Its arguments. `@@` stands for the path of a file with the input. Without
    /// it, the input is the standard input.
    pub args: Vec<OsString>,
    /// @brief How long it may run with one file. 5 seconds by default.
    pub timeout: Duration,
    /// @brief Its environment. It gets nothing else, apart from the options of the
    /// sanitizers.
    pub env: Vec<(OsString, OsString)>,
    /// @brief Most guards that it may have. [`MAX_EDGES`] by default.
    pub max_edges: u32,
    /// @brief How the counts of a trace are grouped. [`Buckets::Classic`] by default,
    /// as in a campaign.
    pub buckets: Buckets,
    /// @brief Whether each file that completes is run a second time, to report the ones
    /// that do not reach the same. It is by default.
    pub check: bool,
    /// @brief How much it may use. [`LimitOptions::default`] by default.
    pub limits: LimitOptions,
    /// @brief Where it runs. [`SandboxOptions::default`] by default, which is no sandbox
    /// until a launcher is named.
    pub sandbox: SandboxOptions,
}

impl CminOptions {
    /// @brief Gives the default options for a target without arguments.
    ///
    /// @param input The directory with the corpus.
    ///
    /// @param output The directory for the result.
    ///
    /// @param target The program.
    ///
    /// @return The options.
    #[must_use]
    pub fn new(
        input: impl Into<PathBuf>,
        output: impl Into<PathBuf>,
        target: impl Into<OsString>,
    ) -> Self {
        let engine = CminConfig::default();
        Self {
            input: input.into(),
            output: output.into(),
            max_len: 1 << 20,
            target: target.into(),
            args: Vec::new(),
            timeout: Duration::from_secs(5),
            env: Vec::new(),
            max_edges: MAX_EDGES,
            buckets: engine.buckets,
            check: engine.check,
            limits: LimitOptions::default(),
            sandbox: SandboxOptions::default(),
        }
    }

    /// @brief Creates the output, confines this process to it, and starts the target
    /// once, to ask what it has.
    ///
    /// @return The executor, the path of the program, the sandbox, and the output if it
    /// was not there.
    ///
    /// @retval `Err(_)` The arguments are not valid, or the output or the target cannot be
    /// used.
    fn executor(&self) -> Result<(Watched, PathBuf, Confined, Option<Reserved>), Error> {
        self.sandbox.keep_from([&self.output])?;
        let command = TargetCommand {
            args: target::arguments(&self.args)?,
            program: target::resolve(&self.target)?,
        };
        let program = command.program.clone();
        let limits = self.limits.resolve(&program);
        let mut confined = self.sandbox.resolve()?.about(&command.args, None);
        let reserved = reserve(&self.output).map_err(Error::Output)?;
        confined.hide(&self.output)?;
        let mut settings = Settings {
            timeout: self.timeout,
            env: self.env.clone(),
            // Nobody reads what the target writes, and a corpus can have thousands
            // of files that crash it.
            core_dumps: CoreDumps::Suppress,
            sanitizers: SanitizerPolicy::default(),
            coverage: CoverageMode::Guards {
                maximum: self.max_edges,
            },
            limits,
            sandbox: confined.sandbox.clone(),
            ..Settings::default()
        };
        confined.enclose(Needs {
            program: &program,
            plans: ForkExec::plans(&command, &settings)?,
            // The corpus is in the memory.
            reads: &[],
            writes: Some(&self.output),
            reserved: reserved.as_ref(),
        })?;
        settings.sandbox.clone_from(&confined.sandbox);
        let executor = ForkExec::new(command, settings)?;
        Ok((Watched::new(executor, limits), program, confined, reserved))
    }
}

/// @brief A file that is part of the result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeptFile {
    /// @brief Its name in the corpus.
    pub from: FileName,
    /// @brief Its name in the result. It is another one if the first one is not plain
    /// ASCII without spaces.
    pub name: FileName,
    /// @brief Its size in bytes.
    pub size: usize,
}

/// @brief What became of a corpus.
///
/// `Serialize` writes the object that `docs/cli.md` describes. There is no time in it,
/// so that two reductions that give the same have the same report.
#[derive(Debug)]
pub struct CminReport {
    /// @brief The directory with the corpus.
    ///
    /// @warning Its name can hold anything. Escape it before it is shown.
    pub input: PathBuf,
    /// @brief The directory with the result.
    ///
    /// @warning Its name can hold anything. Escape it before it is shown.
    pub output: PathBuf,
    /// @brief Absolute path of the program that was executed.
    ///
    /// @warning Its name can hold anything. Escape it before it is shown.
    pub target: PathBuf,
    /// @brief What the target said about its guards.
    pub guards: TargetGuards,
    /// @brief How the counts of a trace were grouped.
    pub buckets: Buckets,
    /// @brief How many files were run.
    pub files: usize,
    /// @brief Their size in bytes, together.
    pub size: u64,
    /// @brief The files of the result, in the order of their names in the corpus.
    pub kept: Vec<KeptFile>,
    /// @brief The files that make the target crash, and the signal.
    pub crashed: Vec<(FileName, Signal)>,
    /// @brief The files with which it did not end in time.
    pub timed_out: Vec<FileName>,
    /// @brief The files with which it went over a limit, and which one. They are not
    /// kept, and are no findings.
    pub limited: Vec<(FileName, Resource)>,
    /// @brief The files that did not reach the same in two runs. They can be kept or
    /// not.
    pub unstable: Vec<FileName>,
    /// @brief The entries of the directory that were not used, and why.
    pub skipped: Vec<Skipped>,
    /// @brief How many positions the files that completed reach.
    pub positions: usize,
    /// @brief How many pairs of a position and a bucket they reach, which are the ones
    /// that the result reaches.
    pub pairs: usize,
    /// @brief How often the target was run with a file.
    pub executions: u64,
    /// @brief Whether every process that the target left was ended. If not, some may
    /// still be running.
    pub cleanup_complete: bool,
    /// @brief How much the target could use.
    pub limits: ResourceLimits,
    /// @brief Where the target ran.
    pub sandbox: SandboxReport,
}

impl CminReport {
    /// @brief Tells whether the target crashed or did not end in time with some file.
    ///
    /// @return Whether it did.
    #[must_use]
    pub fn has_findings(&self) -> bool {
        !(self.crashed.is_empty() && self.timed_out.is_empty())
    }

    /// @brief Counts the bytes of the result.
    ///
    /// @return The size of its files, together.
    #[must_use]
    pub fn kept_size(&self) -> u64 {
        total(self.kept.iter().map(|file| file.size))
    }

    /// @brief Lists what deserves the look of a person.
    ///
    /// @return One sentence for each problem, in printable ASCII. Of the files of each
    /// kind only the first ones have a sentence, and the fields have them all.
    #[must_use]
    pub fn warnings(&self) -> Vec<String> {
        let mut found: Vec<String> = report::about(self.guards)
            .into_iter()
            .map(str::to_owned)
            .collect();
        let skipped = self.skipped.iter().map(|Skipped { name, reason }| {
            let reason = reason.to_string();
            let reason = Escaped::new(reason.as_bytes());
            format!("the file {name} is not used: {reason}")
        });
        first_ones(&mut found, skipped, "files are not used");
        let unstable = self
            .unstable
            .iter()
            .map(|name| format!("the file {name} does not reach the same each time"));
        first_ones(
            &mut found,
            unstable,
            "files do not reach the same each time",
        );
        let limited = self.limited.iter().map(|(name, resource)| match resource {
            Resource::FileSize => format!(
                "the file {name} is not kept: with it the target ends at the limit on the size of a \
                 file, and `--file-size-limit` changes it"
            ),
        });
        first_ones(&mut found, limited, "files end at a limit and are not kept");
        found.extend(limits::about(&self.limits));
        found.extend(self.sandbox.warnings());
        if self.kept.is_empty() {
            found.push("no file is kept: none completed and reached something".to_owned());
        }
        if !self.cleanup_complete {
            found.push(LEFT_BEHIND.to_owned());
        }
        found
    }
}

/// @brief Adds the first sentences of a kind, and one about the rest.
///
/// @param\[in,out\] found The sentences.
///
/// @param all One sentence for each file.
///
/// @param rest What the number of the others is followed by.
fn first_ones(found: &mut Vec<String>, mut all: impl Iterator<Item = String>, rest: &str) {
    found.extend(all.by_ref().take(NAMED));
    match all.count() {
        0 => {}
        more => found.push(format!("{more} more {rest}")),
    }
}

/// @brief Adds sizes.
///
/// @param sizes The sizes.
///
/// @return Their sum.
fn total(sizes: impl Iterator<Item = usize>) -> u64 {
    sizes
        .map(|size| u64::try_from(size).unwrap_or(u64::MAX))
        .fold(0, u64::saturating_add)
}

/// @brief Finds a few files of a corpus that together reach what all of them do, and
/// copies them to a new directory.
///
/// The set of positions and buckets that the result reaches is the one of all the files
/// that complete. Each file gets a process of its own, because what an input reaches in
/// a process that ran others before can depend on them, and a difference of one count is
/// enough to keep a file or not.
///
/// The corpus is only read. Nothing is written before every file was run, except the
/// empty directory.
///
/// @param options What to reduce, and how.
///
/// @return What became of each file.
///
/// @retval `Err(Error::MaxLen { .. })` The maximum length is over [`MAX_LEN`].
///
/// @retval `Err(Error::Placeholder(_))` An argument has `@@` and something else.
///
/// @retval `Err(Error::TargetNotFound(_))` The program is not in `PATH`.
///
/// @retval `Err(Error::Execution(_))` The target could not be run, or was not built with
/// [`cc`](crate::cc()).
///
/// @retval `Err(Error::Seeds(_))` The corpus cannot be read, or has too many entries.
///
/// @retval `Err(Error::NoSeeds { .. })` It has no file that can be used.
///
/// @retval `Err(Error::Output(_))` The output directory has something in it, or cannot
/// be created.
///
/// @retval `Err(Error::Reduced(_))` A file of the result was not written.
///
/// @warning Without the sandbox of the options, or where the system allows none, the
/// target can do whatever this process can. In it, it can still read every file that
/// this process can read and that is not hidden.
pub fn cmin(options: CminOptions) -> Result<CminReport, Error> {
    if options.max_len > MAX_LEN {
        return Err(Error::MaxLen { maximum: MAX_LEN });
    }
    let limits = SeedLimits {
        max_input_len: options.max_len,
        ..SeedLimits::default()
    };
    let Seeds { seeds, skipped } = load_seeds(&options.input, &limits)?;
    if seeds.is_empty() {
        return Err(Error::NoSeeds {
            path: options.input,
            skipped,
        });
    }
    let (mut executor, program, confined, reserved) = options.executor()?;
    let directory = CorpusDirectory::create(&options.output).map_err(Error::Output)?;
    keep(reserved.as_ref(), &options.output)?;

    let inputs: Vec<&[u8]> = seeds.iter().map(|seed| seed.bytes.as_slice()).collect();
    let config = CminConfig {
        buckets: options.buckets,
        check: options.check,
    };
    let reduced = splicefuzz_engine::cmin(&mut executor, &inputs, config)?;

    let mut few: Vec<&Seed> = Vec::new();
    let mut crashed = Vec::new();
    let mut timed_out = Vec::new();
    let mut limited = Vec::new();
    for (seed, fate) in seeds.iter().zip(&reduced.fates) {
        match fate {
            Fate::Kept => few.push(seed),
            Fate::Covered => {}
            Fate::Crashed { signal } => crashed.push((seed.name.clone(), *signal)),
            Fate::TimedOut => timed_out.push(seed.name.clone()),
            Fate::LimitReached { resource } => limited.push((seed.name.clone(), *resource)),
        }
    }
    let names = directory.write(&few)?;
    let kept = few.iter().zip(names).map(|(seed, name)| KeptFile {
        from: seed.name.clone(),
        name,
        size: seed.bytes.len(),
    });
    let name_of = |index: &usize| Some(seeds.get(*index)?.name.clone());
    Ok(CminReport {
        kept: kept.collect(),
        crashed,
        timed_out,
        limited,
        unstable: reduced.unstable.iter().filter_map(name_of).collect(),
        files: seeds.len(),
        size: total(inputs.iter().map(|input| input.len())),
        input: options.input,
        output: options.output,
        target: program,
        // An executor with coverage always knows them.
        guards: executor.executor.guards().unwrap_or(TargetGuards {
            guards: 0,
            late_guards: 0,
            late_module: false,
            unplaced: false,
            has_log: false,
        }),
        buckets: options.buckets,
        skipped,
        positions: reduced.positions,
        pairs: reduced.pairs,
        executions: reduced.executions,
        cleanup_complete: !executor.left_behind,
        limits: executor.limits,
        sandbox: confined.report,
    })
}
