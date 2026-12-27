/*
 * @file showmap.rs
 * @brief The `showmap` command.
 * @author Santiago Caicedo
 * @date 2026-12-26
 * @since 0.3.0
 * @copyright Apache-2.0
 */

//! @brief The `showmap` command, also with `--cmp`.

use std::io;

use splicefuzz::{ComparisonsReport, Error, ShowmapOptions, ShowmapReport};

use crate::args::{Format, ShowmapArguments};
use crate::exit::Exit;
use crate::output::{self, Style};
use crate::{repro, text};

/// @brief Variable that names another symbolizer than `llvm-symbolizer`.
const SYMBOLIZER: &str = "SPLICEFUZZ_SYMBOLIZER";

/// @brief Runs a target once and lists what the input reached, or what the target
/// compared.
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
    if arguments.cmp {
        show(
            splicefuzz::comparisons(options),
            ComparisonsReport::warnings,
            |report| match format {
                Format::Text => output::print(&text::comparisons(report, Style::detect())),
                Format::Json => output::print_json(serde_json::to_string_pretty(report)),
            },
        )
    } else {
        show(
            splicefuzz::showmap(options),
            ShowmapReport::warnings,
            |report| match format {
                Format::Text => output::print(&text::showmap(report, Style::detect())),
                Format::Json => output::print_json(serde_json::to_string_pretty(report)),
            },
        )
    }
}

/// @brief Writes a list and its warnings.
///
/// @tparam R The list.
///
/// @param result The list, or why there is none.
///
/// @param warnings Lists what deserves the look of a person.
///
/// @param write Writes the list to the standard output.
///
/// @return The exit code.
fn show<R>(
    result: Result<R, Error>,
    warnings: impl FnOnce(&R) -> Vec<String>,
    write: impl FnOnce(&R) -> io::Result<()>,
) -> Exit
where
    for<'a> Exit: From<&'a R>,
{
    let report = match result {
        Ok(report) => report,
        Err(error) => {
            output::complain(&output::chain(&error));
            return error.class().into();
        }
    };
    for warning in warnings(&report) {
        output::complain(&format!("warning: {warning}"));
    }
    output::finish(write(&report), Exit::from(&report))
}
