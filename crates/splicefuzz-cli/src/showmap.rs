/*
 * @file showmap.rs
 * @brief The `showmap` command.
 * @author Santiago Caicedo
 * @date 2026-12-26
 * @since 0.3.0
 * @copyright Apache-2.0
 */

//! @brief The `showmap` command.

use splicefuzz::ShowmapOptions;

use crate::args::{Format, ShowmapArguments};
use crate::exit::Exit;
use crate::output::{self, Style};
use crate::{repro, text};

/// @brief Variable that names another symbolizer than `llvm-symbolizer`.
const SYMBOLIZER: &str = "SPLICEFUZZ_SYMBOLIZER";

/// @brief Runs a target once and lists what the input reached.
///
/// @param arguments The arguments of the command.
///
/// @return The exit code.
pub fn run(arguments: ShowmapArguments) -> Exit {
    let format = arguments.run.format;
    let mut options = ShowmapOptions {
        max_edges: arguments.max_edges,
        ..ShowmapOptions::new(repro::options(arguments.run))
    };
    if let Some(symbolizer) = std::env::var_os(SYMBOLIZER).filter(|name| !name.is_empty()) {
        options.symbolizer = symbolizer;
    }
    let report = match splicefuzz::showmap(options) {
        Ok(report) => report,
        Err(error) => {
            output::complain(&output::chain(&error));
            return error.class().into();
        }
    };
    for warning in report.warnings() {
        output::complain(&format!("warning: {warning}"));
    }
    let written = match format {
        Format::Text => output::print(&text::showmap(&report, Style::detect())),
        Format::Json => output::print_json(serde_json::to_string_pretty(&report)),
    };
    output::finish(written, Exit::from(&report))
}
