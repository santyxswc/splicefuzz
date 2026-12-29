/*
 * @file resuming.rs
 * @brief What a campaign that goes on keeps, what can change, and what is refused.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.8.0
 * @copyright Apache-2.0
 */

//! @brief What a campaign that goes on keeps, what can change, and what is refused.
//!
//! An output directory can come from somebody else. So nothing in it names what is run or
//! what the target may do: the program, its arguments, its variables, the limits and the
//! sandbox always come from the options. The directory only says with what they have to
//! agree.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read as _;
use std::num::{NonZeroU32, NonZeroUsize};
use std::path::Path;
use std::str::FromStr;
use std::time::Duration;

use splicefuzz_core::Fnv;
use splicefuzz_core::coverage::Buckets;
use splicefuzz_core::dictionary::{self, Dictionary, DictionaryLimits};
use splicefuzz_engine::{BlockSizes, Cost, MementoError, Mutations, Schedule, Subject};
use splicefuzz_exec::CoverageMode;
use splicefuzz_monitor::json;
use splicefuzz_os::file;
use thiserror::Error;

use super::{ExecutorKind, FuzzOptions, parameters};

/// @brief Bytes of a program that are read at once.
const CHUNK: usize = 1 << 16;

/// @brief Lines of the parameters that can be other ones when a campaign goes on: the
/// budget, how much the target may use, and where it runs.
const CHANGEABLE: [&str; 11] = [
    "budget-executions",
    "file-size-limit",
    "memory-limit",
    "memory-limit-kind",
    "sandbox",
    "sandbox-tmp-size",
    "process-limit",
    "sandbox-restart",
    "sandbox-hide",
    "sandbox-show",
    "sandbox-write",
];

/// @brief An option of a campaign that decides what it does. It stays the same for the
/// whole campaign.
///
/// The options that are not here either say nothing about the results, or can change when
/// a campaign goes on, or always have to be given again.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Setting {
    /// @brief [`FuzzOptions::seed`].
    Seed,
    /// @brief [`FuzzOptions::deterministic`].
    Deterministic,
    /// @brief [`FuzzOptions::max_len`].
    MaxLen,
    /// @brief [`FuzzOptions::max_findings`].
    MaxFindings,
    /// @brief [`FuzzOptions::coverage`].
    Coverage,
    /// @brief [`FuzzOptions::buckets`].
    Buckets,
    /// @brief [`FuzzOptions::schedule`].
    Schedule,
    /// @brief [`FuzzOptions::favored`].
    Favored,
    /// @brief [`FuzzOptions::cost`].
    Cost,
    /// @brief [`FuzzOptions::trim`].
    Trim,
    /// @brief [`Mutations::blocks`].
    BlockSizes,
    /// @brief [`Mutations::splice`].
    Splice,
    /// @brief [`Mutations::walk`].
    Walk,
    /// @brief [`Mutations::comparisons`].
    Comparisons,
    /// @brief [`Mutations::auto_dictionary`].
    AutoDictionary,
    /// @brief [`FuzzOptions::dictionaries`].
    Dictionaries,
    /// @brief [`FuzzOptions::executor`].
    Executor,
    /// @brief [`FuzzOptions::iterations`].
    Iterations,
    /// @brief [`FuzzOptions::timeout`].
    Timeout,
    /// @brief [`FuzzOptions::hang_timeout`].
    HangTimeout,
}

/// @brief Why a campaign does not go on. Nothing in its directory was changed.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ResumeError {
    /// @brief The file with the parameters is not one that a campaign writes.
    #[error("splicefuzz/parameters is not what a campaign writes: see its line `{line}`")]
    Parameters {
        /// @brief The name of the line that is missing or wrong.
        line: &'static str,
    },
    /// @brief Another version began the campaign, and it can decide something in another
    /// way.
    #[error("version {found} began the campaign, and only the same one can go on with it")]
    Version {
        /// @brief The version, escaped.
        found: String,
    },
    /// @brief An option says something else than when the campaign began.
    #[error(
        "`{option}` cannot change when a campaign goes on: it began with `{recorded}`, and the \
         options say `{given}`"
    )]
    Contradiction {
        /// @brief The option of the command line.
        option: &'static str,
        /// @brief The line of the parameters.
        recorded: String,
        /// @brief The line that the options give.
        given: String,
    },
    /// @brief A variable of the target has another value, or is only there now or then.
    #[error(
        "`--env` cannot change when a campaign goes on, and has to be given again: the variable \
         {name} is not as it was"
    )]
    Variable {
        /// @brief The name, escaped. The value may be a secret.
        name: String,
    },
    /// @brief The program is not the one that the campaign began with.
    #[error("the target is another program than when the campaign began")]
    Program,
    /// @brief The file with the parameters was changed after the campaign began.
    #[error("splicefuzz/parameters was changed after the campaign began")]
    Changed,
    /// @brief The checkpoint cannot be used.
    #[error("the checkpoint of the campaign cannot be used")]
    Checkpoint(#[from] MementoError),
}

/// @brief What a campaign began with, as its file with the parameters says it.
#[derive(Debug)]
pub(super) struct Recorded {
    /// @brief The values of each line, in their order.
    lines: BTreeMap<String, Vec<String>>,
    /// @brief The hash of the text.
    pub(super) hash: u64,
}

impl Recorded {
    /// @brief Splits a text into its lines. Whether they mean something is not looked at.
    ///
    /// @param text The text.
    ///
    /// @return The lines.
    pub(super) fn new(text: &str) -> Self {
        let mut lines: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for line in text.lines() {
            let (name, value) = line.split_once(' ').unwrap_or((line, ""));
            lines
                .entry(name.to_owned())
                .or_default()
                .push(value.to_owned());
        }
        Self {
            lines,
            hash: Fnv::of(text.as_bytes()),
        }
    }

    /// @brief Gives the value of a line that is there once.
    ///
    /// @param line Its name.
    ///
    /// @return The value.
    ///
    /// @retval `Err(ResumeError::Parameters { .. })` It is missing, or there are more.
    fn value(&self, line: &'static str) -> Result<&str, ResumeError> {
        match self.lines.get(line).map(Vec::as_slice) {
            Some([value]) => Ok(value),
            _ => Err(ResumeError::Parameters { line }),
        }
    }

    /// @brief Reads a value.
    ///
    /// @tparam N Its type.
    ///
    /// @param line The name of the line.
    ///
    /// @return The value.
    ///
    /// @retval `Err(ResumeError::Parameters { .. })` It has another form.
    fn number<N: FromStr>(&self, line: &'static str) -> Result<N, ResumeError> {
        let value = self.value(line)?.parse();
        value.map_err(|_| ResumeError::Parameters { line })
    }

    /// @brief Reads a value that may be a word that stands for nothing.
    ///
    /// @tparam N Its type.
    ///
    /// @param line The name of the line.
    ///
    /// @param nothing The word.
    ///
    /// @return The value, or `None` for the word.
    ///
    /// @retval `Err(ResumeError::Parameters { .. })` It is neither.
    fn option<N: FromStr>(
        &self,
        line: &'static str,
        nothing: &str,
    ) -> Result<Option<N>, ResumeError> {
        if self.value(line)? == nothing {
            Ok(None)
        } else {
            self.number(line).map(Some)
        }
    }

    /// @brief Reads a value that is one of some names.
    ///
    /// @tparam T What has a name.
    ///
    /// @param line The name of the line.
    ///
    /// @param all What it can be.
    ///
    /// @param name Gives the name of one.
    ///
    /// @return The one with that name.
    ///
    /// @retval `Err(ResumeError::Parameters { .. })` None has it.
    fn named<T: Copy, const N: usize>(
        &self,
        line: &'static str,
        all: [T; N],
        name: impl Fn(T) -> &'static str,
    ) -> Result<T, ResumeError> {
        let value = self.value(line)?;
        let found = all.into_iter().find(|one| name(*one) == value);
        found.ok_or(ResumeError::Parameters { line })
    }

    /// @brief Reads a switch.
    ///
    /// @param line The name of the line.
    ///
    /// @return Whether it is on.
    ///
    /// @retval `Err(ResumeError::Parameters { .. })` It is neither on nor off.
    fn switch(&self, line: &'static str) -> Result<bool, ResumeError> {
        self.named(line, [false, true], |on| if on { "on" } else { "off" })
    }

    /// @brief Reads a time in microseconds.
    ///
    /// @param line The name of the line.
    ///
    /// @param nothing The word that stands for none.
    ///
    /// @return The time.
    ///
    /// @retval `Err(ResumeError::Parameters { .. })` It is none.
    fn time(&self, line: &'static str, nothing: &str) -> Result<Option<Duration>, ResumeError> {
        let time = self.option(line, nothing)?;
        Ok(time.map(Duration::from_micros))
    }

    /// @brief Gives every option that nobody named the value that it had.
    ///
    /// @param options The options.
    ///
    /// @param given Those that somebody named. They stay, and [`Recorded::check`] tells
    /// whether they agree.
    ///
    /// @return The options, and the words of the dictionaries if no file was named.
    ///
    /// @retval `Err(ResumeError::Version { .. })` Another version wrote the text.
    ///
    /// @retval `Err(ResumeError::Parameters { .. })` It is no text of a campaign.
    ///
    /// @post Nothing in the options that comes from the text names a file or a program, or
    /// says what the target may do.
    pub(super) fn complete(
        &self,
        mut options: FuzzOptions,
        given: &[Setting],
    ) -> Result<(FuzzOptions, Option<Dictionary>), ResumeError> {
        if self.value("splicefuzz-parameters")? != "1" {
            return Err(ResumeError::Parameters {
                line: "splicefuzz-parameters",
            });
        }
        let found = self.value("version")?;
        if found != env!("CARGO_PKG_VERSION") {
            let found = self.shown("version").replacen("version ", "", 1);
            return Err(ResumeError::Version { found });
        }
        let is_missing = |setting| !given.contains(&setting);
        if is_missing(Setting::Seed) {
            options.seed = Some(self.number("seed")?);
        }
        if is_missing(Setting::Deterministic) {
            options.deterministic = self.switch("deterministic")?;
        }
        // This one and the coverage are compared at once: other errors would hide what is
        // wrong, such as an entry of the queue that is too long.
        if is_missing(Setting::MaxLen) {
            options.max_len = self.number("max-len")?;
        } else {
            self.agree("max-len", &options.max_len.to_string())?;
        }
        if is_missing(Setting::MaxFindings) {
            options.max_findings = self.number::<NonZeroUsize>("max-findings")?;
        }
        if is_missing(Setting::Coverage) {
            let maximum = self.option("max-edges", "none")?;
            options.coverage = maximum.map_or(CoverageMode::Off, |maximum| CoverageMode::Guards {
                maximum,
            });
        } else {
            self.agree("coverage", parameters::coverage(options.coverage))?;
        }
        if is_missing(Setting::Buckets) {
            let all = [Buckets::Classic, Buckets::V5];
            options.buckets = self.named("buckets", all, json::buckets)?;
        }
        if is_missing(Setting::Schedule) {
            let all = [Schedule::Explore, Schedule::Fast, Schedule::Uniform];
            options.schedule = self.named("schedule", all, Schedule::name)?;
        }
        if is_missing(Setting::Favored) {
            options.favored = self.switch("favored")?;
        }
        if is_missing(Setting::Cost) {
            options.cost = if self.value("cost")? == "none" {
                None
            } else {
                Some(self.named("cost", [Cost::Time, Cost::Work], Cost::name)?)
            };
        }
        if is_missing(Setting::Trim) {
            options.trim = self.option::<u32>("trim-executions", "none")?.is_some();
        }
        self.complete_mutations(&mut options.mutations, &is_missing)?;
        if is_missing(Setting::Executor) {
            let all = [
                ExecutorKind::ForkExec,
                ExecutorKind::Forkserver,
                ExecutorKind::Persistent,
            ];
            options.executor = Some(self.named("executor", all, ExecutorKind::name)?);
        }
        if is_missing(Setting::Iterations)
            && let Some(iterations) = self.option("iterations", "none")?
        {
            options.iterations = iterations;
        }
        if is_missing(Setting::Timeout) {
            options.timeout = self.time("timeout-us", "calibrated")?;
        }
        if is_missing(Setting::HangTimeout) {
            options.hang_timeout = self.time("hang-timeout-us", "default")?;
        }
        let words = is_missing(Setting::Dictionaries).then(|| self.words());
        Ok((options, words.transpose()?))
    }

    /// @brief Does the same with what is done to an entry.
    ///
    /// @param\[in,out\] mutations The options.
    ///
    /// @param is_missing Tells whether nobody named an option.
    ///
    /// @return Nothing.
    ///
    /// @retval `Err(ResumeError::Parameters { .. })` A line is missing or wrong.
    fn complete_mutations(
        &self,
        mutations: &mut Mutations,
        is_missing: &impl Fn(Setting) -> bool,
    ) -> Result<(), ResumeError> {
        if is_missing(Setting::BlockSizes) {
            let all = [BlockSizes::Small, BlockSizes::Even];
            mutations.blocks = self.named("block-sizes", all, BlockSizes::name)?;
        }
        if is_missing(Setting::Splice) {
            mutations.splice = self.switch("splice")?;
        }
        if is_missing(Setting::Walk) {
            mutations.walk = self.option::<NonZeroU32>("walk-inputs", "none")?;
        }
        if is_missing(Setting::Comparisons) {
            mutations.comparisons = self.switch("comparisons")?;
        }
        if is_missing(Setting::AutoDictionary) {
            mutations.auto_dictionary = self.switch("auto-dictionary")?;
        }
        Ok(())
    }

    /// @brief Reads the words of the dictionaries.
    ///
    /// @return They, in their order.
    ///
    /// @retval `Err(ResumeError::Parameters { .. })` A line is no word.
    fn words(&self) -> Result<Dictionary, ResumeError> {
        let lines = self.lines.get("token").map(Vec::as_slice);
        let text = lines.unwrap_or_default().join("\n");
        let limits = DictionaryLimits {
            max_text_len: usize::MAX,
            ..DictionaryLimits::default()
        };
        dictionary::parse(text.as_bytes(), 0, &limits)
            .map_err(|_| ResumeError::Parameters { line: "token" })
    }

    /// @brief Compares one line with what the options say.
    ///
    /// @param line The name of the line.
    ///
    /// @param given Its value, as the options give it.
    ///
    /// @return Nothing.
    ///
    /// @retval `Err(ResumeError::Contradiction { .. })` It is another one.
    fn agree(&self, line: &str, given: &str) -> Result<(), ResumeError> {
        self.compare(&Self::new(&format!("{line} {given}")), line)
    }

    /// @brief Compares the target and its environment, before anything is started.
    ///
    /// @param options The options.
    ///
    /// @return Nothing.
    ///
    /// @retval `Err(ResumeError::Contradiction { .. })` The program or an argument has
    /// another name.
    ///
    /// @retval `Err(ResumeError::Variable { .. })` A variable is not the same.
    pub(super) fn check_target(&self, options: &FuzzOptions) -> Result<(), ResumeError> {
        let mut text = String::new();
        parameters::target(options, &mut text);
        let given = Self::new(&text);
        for line in ["target", "argument", "env"] {
            self.compare(&given, line)?;
        }
        Ok(())
    }

    /// @brief Compares all that decides the campaign.
    ///
    /// @param text The parameters that the options give.
    ///
    /// @return What is another one, of what can be, as sentences for a person.
    ///
    /// @retval `Err(_)` Something else is another one.
    pub(super) fn check(&self, text: &str) -> Result<Vec<String>, ResumeError> {
        let given = Self::new(text);
        let mut changed = Vec::new();
        let names: BTreeSet<_> = self.lines.keys().chain(given.lines.keys()).collect();
        for name in names {
            if !CHANGEABLE.contains(&name.as_str()) {
                self.compare(&given, name)?;
            } else if name.as_str() != "budget-executions"
                && self.lines.get(name) != given.lines.get(name)
            {
                changed.push(format!(
                    "the campaign began with `{}`, and goes on with `{}`",
                    self.shown(name),
                    given.shown(name)
                ));
            }
        }
        Ok(changed)
    }

    /// @brief Compares the lines with one name.
    ///
    /// @param given What the options give.
    ///
    /// @param name The name.
    ///
    /// @return Nothing.
    ///
    /// @retval `Err(_)` They are not the same.
    fn compare(&self, given: &Self, name: &str) -> Result<(), ResumeError> {
        let (before, now) = (self.lines.get(name), given.lines.get(name));
        if before == now {
            return Ok(());
        }
        if name == "env" {
            let empty = Vec::new();
            let (before, now) = (before.unwrap_or(&empty), now.unwrap_or(&empty));
            let other = |one: &[String], two: &[String]| {
                let missing = one.iter().enumerate();
                let mut missing = missing.filter(|(at, variable)| two.get(*at) != Some(variable));
                missing.next().map(|(_, variable)| variable.clone())
            };
            let variable = other(before, now).or_else(|| other(now, before));
            let variable = variable.unwrap_or_default();
            let name = variable.split_once('=').map_or("", |(name, _)| name);
            return Err(ResumeError::Variable {
                name: harmless(name),
            });
        }
        let Some(option) = option(name) else {
            return Err(ResumeError::Parameters {
                line: fixed(name).unwrap_or("another one"),
            });
        };
        Err(ResumeError::Contradiction {
            option,
            recorded: self.shown(name),
            given: given.shown(name),
        })
    }

    /// @brief Writes the lines with one name, for a message.
    ///
    /// @param name The name.
    ///
    /// @return The lines, in printable ASCII, as far as they are not too long.
    fn shown(&self, name: &str) -> String {
        match self.lines.get(name) {
            Some(values) => harmless(&format!("{name} {}", values.join(" "))),
            None => harmless(&format!("no {name}")),
        }
    }
}

/// @brief Prepares a part of the parameters for a message. Whoever changed the file could
/// have put anything in it.
///
/// @param text The part. A campaign writes it with its escapes.
///
/// @return It in printable ASCII, and only its start if it is long.
fn harmless(text: &str) -> String {
    /// @brief Most characters that are shown.
    const SHOWN: usize = 200;
    // The backslashes of a campaign are not escaped twice.
    let text = json::escaped(text.as_bytes()).replace("\\\\", "\\");
    match text.get(..SHOWN) {
        Some(start) if text.len() > SHOWN => format!("{start}..."),
        _ => text,
    }
}

/// @brief Names the option that gives a line of the parameters.
///
/// @param line The name of the line.
///
/// @return The option, or `None` if no option does.
fn option(line: &str) -> Option<&'static str> {
    Some(match line {
        "seed" => "--seed",
        "deterministic" => "--deterministic",
        "max-len" => "--max-len",
        "max-findings" => "--max-findings",
        "coverage" => "--blind",
        "max-edges" => "--max-edges",
        "buckets" => "--buckets",
        "schedule" => "--schedule",
        "favored" => "--no-favored",
        "cost" => "--cost",
        "trim-executions" => "--trim",
        "block-sizes" => "--block-sizes",
        "splice" => "--no-splice",
        "walk-inputs" => "--walk",
        "comparisons" => "--cmp",
        "auto-dictionary" => "--auto-dictionary",
        "dictionary-tokens" | "token" => "--dictionary",
        "executor" => "--executor",
        "iterations" => "--iterations",
        "timeout-us" => "--timeout",
        "hang-timeout-us" => "--hang-timeout",
        "oom-is-bug" => "--oom-is-bug",
        "target" | "argument" => "TARGET",
        _ => return None,
    })
}

/// @brief Gives the name of a line that no option decides.
///
/// @param line The name, as it was read.
///
/// @return The same name, if it is one of a campaign.
fn fixed(line: &str) -> Option<&'static str> {
    let all = [
        "splicefuzz-parameters",
        "version",
        "max-block",
        "max-stack",
        "calibration-runs",
    ];
    all.into_iter().find(|name| *name == line)
}

/// @brief Describes what a campaign is about, for its checkpoints.
///
/// @param program The program.
///
/// @param parameters The hash of the text of the parameters.
///
/// @return The numbers. A program that can be executed and not read has only its size. Of
/// the libraries that it loads nothing is known.
pub(super) fn subject(program: &Path, parameters: u64) -> Subject {
    let hash = || {
        let mut file = file::open_regular(program).ok()?;
        let mut hash = Fnv::new();
        let mut len: u64 = 0;
        let mut chunk = vec![0; CHUNK];
        loop {
            let read = file.read(&mut chunk).ok()?;
            if read == 0 {
                return Some((len, hash.number()));
            }
            hash.write(chunk.get(..read)?);
            len = len.saturating_add(u64::try_from(read).ok()?);
        }
    };
    let (program_len, program) = hash().unwrap_or_else(|| {
        let size = program.metadata().map_or(0, |metadata| metadata.len());
        (size, 0)
    });
    Subject {
        program_len,
        program,
        parameters,
    }
}

#[cfg(test)]
mod tests;
