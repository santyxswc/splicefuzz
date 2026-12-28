/*
 * @file json.rs
 * @brief The serialized form of what an input reaches.
 * @author Santiago Caicedo
 * @date 2026-12-26
 * @since 0.3.0
 * @copyright Apache-2.0
 */

//! @brief The serialized form of what an input reaches.
//!
//! The names of the fields are part of the interface. Text that the target or
//! the user chose is always a value, escaped, and never a name.

use std::path::Path;

use serde::{Serialize, Serializer};
use splicefuzz_engine::{Place, Reached};
use splicefuzz_monitor::json::Ending;
use splicefuzz_triage::Text;

use super::ShowmapReport;
use crate::fuzz::report::Guards;
use crate::limits::InPlace;
use crate::repro::Symbolizer;
use crate::sandbox;
use crate::target::escaped_path;

/// @brief Name and version of the format.
const SCHEMA: &str = "splicefuzz.showmap/1";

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
    /// @brief What it said about its guards.
    guards: Guards,
    /// @brief How much the target could use.
    limits: InPlace,
    /// @brief Where the target ran.
    sandbox: sandbox::InPlace,
    /// @brief Whether nothing of the target was left.
    cleanup_complete: bool,
    /// @brief Who was asked for names.
    symbolizer: Asked,
    /// @brief The positions with a count.
    positions: Vec<Edge>,
    /// @brief Sentences for a person.
    warnings: Vec<String>,
}

/// @brief The input.
#[derive(Serialize)]
pub(super) struct Input {
    /// @brief The file.
    path: String,
    /// @brief Its size in bytes.
    size: usize,
}

/// @brief Who was asked for names.
#[derive(Serialize)]
pub(super) struct Asked {
    /// @brief `program`, `not_found` or `disabled`.
    status: &'static str,
    /// @brief Path of the program.
    path: Option<String>,
}

/// @brief A position with a count.
#[derive(Serialize)]
struct Edge {
    /// @brief Its number.
    position: usize,
    /// @brief The count, from 1 to 255.
    count: u8,
    /// @brief The program or library.
    module: Option<String>,
    /// @brief Address in its file, in hexadecimal.
    offset: Option<String>,
    /// @brief Whether it is the start of a function.
    function_start: Option<bool>,
    /// @brief The function.
    function: Option<String>,
    /// @brief The file with the source code.
    file: Option<String>,
    /// @brief The line.
    line: Option<u32>,
    /// @brief The column.
    column: Option<u32>,
}

impl Input {
    /// @brief Describes an input.
    ///
    /// @param path The file.
    ///
    /// @param size Its size in bytes.
    ///
    /// @return Its serialized form.
    pub(super) fn new(path: &Path, size: usize) -> Self {
        Self {
            path: escaped_path(path),
            size,
        }
    }
}

impl From<&Symbolizer> for Asked {
    /// @brief Describes who was asked for names.
    ///
    /// @param symbolizer Who.
    ///
    /// @return Its serialized form.
    fn from(symbolizer: &Symbolizer) -> Self {
        let (status, path) = match symbolizer {
            Symbolizer::Program(path) => ("program", Some(escaped_path(path))),
            Symbolizer::NotFound => ("not_found", None),
            Symbolizer::Disabled => ("disabled", None),
        };
        Self { status, path }
    }
}

impl ShowmapReport {
    /// @brief Describes a position.
    ///
    /// @param reached The position.
    ///
    /// @return Its serialized form.
    fn describe(&self, reached: &Reached) -> Edge {
        let place = reached.place.as_ref();
        let symbol = place.and_then(|place| place.symbol.as_ref());
        let source = symbol.and_then(|symbol| symbol.source.as_ref());
        Edge {
            position: reached.position,
            count: reached.count,
            module: place.map(|place: &Place| self.module(place).to_string()),
            offset: place.map(|place| format!("{:#x}", place.offset)),
            function_start: place.map(|place| place.is_function),
            function: symbol.and_then(|symbol| symbol.function.as_ref().map(Text::to_string)),
            file: source.map(|source| source.file.to_string()),
            // The parser gives 0 for a line that is not known.
            line: source.map(|source| source.line).filter(|line| *line > 0),
            column: source.and_then(|source| source.column),
        }
    }
}

impl Serialize for ShowmapReport {
    /// @brief Writes the object that `docs/cli.md` describes.
    ///
    /// @param serializer Destination.
    ///
    /// @return The result of writing.
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        Document {
            schema: SCHEMA,
            verdict: self.verdict.into(),
            finding: self.verdict.is_finding(),
            input: Input::new(&self.input, self.input_len),
            target: escaped_path(&self.target),
            guards: self.guards.into(),
            limits: (&self.limits).into(),
            sandbox: (&self.sandbox).into(),
            cleanup_complete: self.cleanup_complete,
            symbolizer: (&self.symbolizer).into(),
            positions: self
                .reached
                .iter()
                .map(|reached| self.describe(reached))
                .collect(),
            warnings: self.warnings(),
        }
        .serialize(serializer)
    }
}
