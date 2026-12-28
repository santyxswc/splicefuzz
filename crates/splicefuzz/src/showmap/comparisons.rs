/*
 * @file comparisons.rs
 * @brief What an input makes a target compare.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.6.0
 * @copyright Apache-2.0
 */

//! @brief What an input makes a target compare.

use std::path::PathBuf;

use serde::{Serialize, Serializer};
use splicefuzz_core::comparison::{Dropped, Kind, Operand};
use splicefuzz_engine::{Compared, ComparisonLog, ShownComparisons};
use splicefuzz_monitor::json::Ending;
use splicefuzz_triage::Text;

use super::json::{Asked, Input};
use super::{Prepared, ShowmapOptions, about_names, explained, prepare};
use crate::limits::InPlace;
use crate::repro::{self, Symbolizer};
use crate::sandbox::{self, SandboxReport};
use crate::target::escaped_path;
use crate::{Error, Escaped, ResourceLimits, Verdict, limits};

/// @brief Name and version of the format.
const SCHEMA: &str = "splicefuzz.comparisons/1";

/// @brief What an input made a target compare.
///
/// `Serialize` writes the object that `docs/cli.md` describes. There is no time,
/// no process number and no address of the process in it, so two runs that compare
/// the same give the same report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComparisonsReport {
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
    /// @brief The paths of the modules, in the order in which they were loaded.
    ///
    /// @warning The target chose them. Escape them before they are shown.
    pub modules: Vec<Vec<u8>>,
    /// @brief What the target left: how many comparisons are not in the list, or why
    /// there is none. The list of its own is empty.
    pub log: ComparisonLog,
    /// @brief The comparisons, in the order in which each one came for the first
    /// time.
    pub compared: Vec<Compared>,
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

impl ComparisonsReport {
    /// @brief Gives the path of the module of a comparison.
    ///
    /// @param compared A comparison of this report.
    ///
    /// @return The path, escaped, or `None` if the target named a module that it
    /// does not have.
    #[must_use]
    pub fn module(&self, compared: &Compared) -> Option<Escaped<'_>> {
        let path = self.modules.get(compared.place.module)?;
        Some(Escaped::new(path))
    }

    /// @brief Counts the places with a comparison.
    ///
    /// @return How many different ones there are.
    #[must_use]
    pub fn sites(&self) -> usize {
        let mut sites: Vec<_> = self
            .compared
            .iter()
            .map(|compared| compared.comparison.site)
            .collect();
        sites.sort_unstable();
        sites.dedup();
        sites.len()
    }

    /// @brief Tells what is not in the list.
    ///
    /// @return How many comparisons were already there, and how many are missing.
    /// Zeros, if the log was refused.
    #[must_use]
    pub fn left_out(&self) -> (u64, Dropped) {
        match &self.log {
            ComparisonLog::Read(found) => (found.repeated, found.dropped),
            _ => (0, Dropped::default()),
        }
    }

    /// @brief Lists what deserves the look of a person.
    ///
    /// @return One sentence for each problem, in printable ASCII.
    #[must_use]
    pub fn warnings(&self) -> Vec<String> {
        let mut found = Vec::new();
        if let ComparisonLog::Refused(reason) = &self.log {
            found.push(format!("the comparison log cannot be used: {reason}"));
        }
        let (_, dropped) = self.left_out();
        if dropped.malformed > 0 {
            found.push(format!(
                "{} records of the comparison log make no sense, and are left out",
                dropped.malformed
            ));
        }
        if dropped.unplaced > 0 {
            found.push(format!(
                "{} comparisons are in libraries that were loaded after the start, and are left \
                 out",
                dropped.unplaced
            ));
        }
        found.extend(about_names(&self.symbolizer, &self.modules, &self.unnamed));
        found.extend(limits::about(&self.limits));
        found.extend(self.sandbox.warnings());
        if !self.cleanup_complete {
            found.push(repro::LEFT_BEHIND.to_owned());
        }
        found
    }
}

/// @brief Runs a target once on an input and lists what it compared.
///
/// The target is started three times, as by [`showmap`](super::showmap()), and
/// records only what it compares while it runs the input.
///
/// @param options What to run, and how.
///
/// @return The verdict and the comparisons. A log that makes no sense is a warning
/// of the report and not an error.
///
/// @retval `Err(Error::NoComparisonLog(_))` The target was not built with the
/// comparison log.
///
/// @retval `Err(_)` The errors of [`showmap`](super::showmap()).
///
/// @warning What a target can do is the same as for [`showmap`](super::showmap()).
pub fn comparisons(options: ShowmapOptions) -> Result<ComparisonsReport, Error> {
    let Prepared {
        mut executor,
        input,
        path,
        program,
        modules,
        symbolizer,
        mut lookup,
        limits,
        sandbox,
        ..
    } = prepare(options)?;
    if !executor.guards().is_some_and(|known| known.has_log) {
        return Err(Error::NoComparisonLog(program));
    }
    let ShownComparisons {
        verdict,
        log,
        compared,
        unnamed,
    } = splicefuzz_engine::comparisons(&mut executor, &input, &modules, lookup.as_mut())?;
    Ok(ComparisonsReport {
        input: path,
        input_len: input.len(),
        target: program,
        verdict,
        modules,
        log,
        compared,
        unnamed: explained(unnamed),
        symbolizer,
        cleanup_complete: executor.last_sweep().is_some_and(|sweep| sweep.complete),
        limits,
        sandbox,
    })
}

/// @brief The whole object.
#[derive(Serialize)]
struct Document {
    /// @brief Name and version of the format.
    schema: &'static str,
    /// @brief How the target ended.
    verdict: Ending,
    /// @brief Whether it is a crash or a timeout.
    finding: bool,
    /// @brief The input.
    input: Input,
    /// @brief The program.
    target: String,
    /// @brief How much the target could use.
    limits: InPlace,
    /// @brief Where the target ran.
    sandbox: sandbox::InPlace,
    /// @brief Whether nothing of the target was left.
    cleanup_complete: bool,
    /// @brief Who was asked for names.
    symbolizer: Asked,
    /// @brief Why there are no comparisons, if the log was refused.
    refused: Option<String>,
    /// @brief How many places compared something.
    sites: usize,
    /// @brief Comparisons that were already in the list.
    repeated: u64,
    /// @brief Comparisons that are missing.
    dropped: Missing,
    /// @brief The comparisons.
    comparisons: Vec<Described>,
    /// @brief Sentences for a person.
    warnings: Vec<String>,
}

/// @brief How many comparisons are missing, for each reason.
#[derive(Serialize)]
struct Missing {
    /// @brief The site had as many as are kept.
    full_site: u64,
    /// @brief There were as many sites as are kept.
    full_sites: u64,
    /// @brief The log was full.
    full_log: u64,
    /// @brief The code was loaded after the start.
    unplaced: u64,
    /// @brief Another one was being recorded.
    contended: u64,
    /// @brief The record made no sense.
    malformed: u64,
}

/// @brief A comparison.
#[derive(Serialize)]
struct Described {
    /// @brief `integer`, `case`, `memory` or `text`.
    kind: &'static str,
    /// @brief Bytes of the numbers or of the blocks, or the limit of the strings.
    size: Option<u64>,
    /// @brief Whether the first operand is known to be a constant.
    first_is_constant: bool,
    /// @brief Whether upper and lower case are the same.
    ignores_case: bool,
    /// @brief The first operand.
    first: Side,
    /// @brief The second one.
    second: Side,
    /// @brief The program or library.
    module: Option<String>,
    /// @brief Address in its file, in hexadecimal.
    offset: String,
    /// @brief The function.
    function: Option<String>,
    /// @brief The file with the source code.
    file: Option<String>,
    /// @brief The line.
    line: Option<u32>,
    /// @brief The column.
    column: Option<u32>,
}

/// @brief An operand.
#[derive(Serialize)]
struct Side {
    /// @brief Its bytes, escaped.
    bytes: String,
    /// @brief The number, in hexadecimal, if it is one.
    number: Option<String>,
    /// @brief Whether the target compared more bytes.
    cut: bool,
}

impl Side {
    /// @brief Describes an operand.
    ///
    /// @param operand The operand.
    ///
    /// @param is_number Whether it is a number.
    ///
    /// @return Its serialized form.
    fn new(operand: &Operand, is_number: bool) -> Self {
        let number = operand.number().filter(|_| is_number);
        Self {
            bytes: Escaped::new(operand.bytes()).to_string(),
            // Not all of them fit in the numbers of every reader of JSON.
            number: number.map(|number| format!("{number:#x}")),
            cut: operand.is_cut(),
        }
    }
}

impl ComparisonsReport {
    /// @brief Describes a comparison.
    ///
    /// @param compared The comparison.
    ///
    /// @return Its serialized form.
    fn describe(&self, compared: &Compared) -> Described {
        let Compared { comparison, place } = compared;
        let (kind, size, first_is_constant, ignores_case) = match comparison.kind {
            Kind::Integer {
                width,
                is_first_constant,
            } => (
                "integer",
                Some(width.bytes().into()),
                is_first_constant,
                false,
            ),
            Kind::Case { width } => ("case", Some(width.bytes().into()), true, false),
            Kind::Memory { len } => ("memory", Some(len), false, false),
            Kind::Text {
                limit,
                ignores_case,
            } => ("text", limit, false, ignores_case),
        };
        let is_number = matches!(comparison.kind, Kind::Integer { .. } | Kind::Case { .. });
        let symbol = place.symbol.as_ref();
        let source = symbol.and_then(|symbol| symbol.source.as_ref());
        Described {
            kind,
            size,
            first_is_constant,
            ignores_case,
            first: Side::new(&comparison.first, is_number),
            second: Side::new(&comparison.second, is_number),
            module: self.module(compared).map(|module| module.to_string()),
            offset: format!("{:#x}", place.offset),
            function: symbol.and_then(|symbol| symbol.function.as_ref().map(Text::to_string)),
            file: source.map(|source| source.file.to_string()),
            // The parser gives 0 for a line that is not known.
            line: source.map(|source| source.line).filter(|line| *line > 0),
            column: source.and_then(|source| source.column),
        }
    }
}

impl Serialize for ComparisonsReport {
    /// @brief Writes the object that `docs/cli.md` describes.
    ///
    /// @param serializer Destination.
    ///
    /// @return The result of writing.
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let (repeated, dropped) = self.left_out();
        Document {
            schema: SCHEMA,
            verdict: self.verdict.into(),
            finding: self.verdict.is_finding(),
            input: Input::new(&self.input, self.input_len),
            target: escaped_path(&self.target),
            limits: (&self.limits).into(),
            sandbox: (&self.sandbox).into(),
            cleanup_complete: self.cleanup_complete,
            symbolizer: (&self.symbolizer).into(),
            refused: match &self.log {
                ComparisonLog::Refused(reason) => Some(reason.to_string()),
                _ => None,
            },
            sites: self.sites(),
            repeated,
            dropped: Missing {
                full_site: dropped.full_site,
                full_sites: dropped.full_sites,
                full_log: dropped.full_log,
                unplaced: dropped.unplaced,
                contended: dropped.contended,
                malformed: dropped.malformed,
            },
            comparisons: self
                .compared
                .iter()
                .map(|compared| self.describe(compared))
                .collect(),
            warnings: self.warnings(),
        }
        .serialize(serializer)
    }
}
