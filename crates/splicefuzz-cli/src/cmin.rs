/*
 * @file cmin.rs
 * @brief The `cmin` command.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.5.0
 * @copyright Apache-2.0
 */

//! @brief The `cmin` command.

use splicefuzz::CminOptions;

use crate::args::{CminArguments, Format};
use crate::exit::Exit;
use crate::output::{self, Style};
use crate::text;

/// @brief Reduces a corpus and writes what became of its files.
///
/// @param arguments The arguments of the command.
///
/// @return The exit code.
pub fn run(arguments: CminArguments) -> Exit {
    let format = arguments.format;
    let mut words = arguments.target.into_iter();
    // The argument parser requires at least one word. An empty name is refused
    // like any other that does not exist.
    let target = words.next().unwrap_or_default();
    let options = CminOptions {
        max_len: arguments.max_len,
        limits: arguments.limits.into(),
        sandbox: arguments.sandbox.into(),
        args: words.collect(),
        timeout: arguments.timeout,
        env: arguments.env,
        max_edges: arguments.max_edges,
        buckets: arguments.buckets.into(),
        check: !arguments.no_check,
        ..CminOptions::new(arguments.input, arguments.output, target)
    };
    let report = match splicefuzz::cmin(options) {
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
        Format::Text => output::print(&text::cmin(&report, Style::detect())),
        Format::Json => output::print_json(serde_json::to_string_pretty(&report)),
    };
    output::finish(written, Exit::from(&report))
}
