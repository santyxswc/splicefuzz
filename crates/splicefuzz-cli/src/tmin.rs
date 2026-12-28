/*
 * @file tmin.rs
 * @brief The `tmin` command.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.7.0
 * @copyright Apache-2.0
 */

//! @brief The `tmin` command.

use splicefuzz::{Keep, ReproOptions, TminOptions};

use crate::args::{Format, TminArguments, ToKeep};
use crate::exit::Exit;
use crate::output::{self, Style};
use crate::text;

/// @brief Makes an input smaller and writes what became of it.
///
/// @param arguments The arguments of the command.
///
/// @return The exit code.
pub fn run(arguments: TminArguments) -> Exit {
    let format = arguments.format;
    let mut words = arguments.target.into_iter();
    // The argument parser requires at least one word. An empty name is refused
    // like any other that does not exist.
    let target = words.next().unwrap_or_default();
    let run = ReproOptions {
        max_len: arguments.max_len,
        limits: arguments.limits.into(),
        sandbox: arguments.sandbox.into(),
        args: words.collect(),
        timeout: arguments.timeout,
        env: arguments.env,
        symbolize: !arguments.no_symbolize,
        ..ReproOptions::new(arguments.input, target)
    };
    let options = TminOptions {
        keep: match arguments.keep {
            ToKeep::Signature => Keep::Signature(arguments.signature.into()),
            ToKeep::Edges => Keep::Edges {
                max_edges: arguments.max_edges,
            },
        },
        budget: arguments.budget,
        ..TminOptions::new(run, arguments.output)
    };
    let report = match splicefuzz::tmin(options) {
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
        Format::Text => output::print(&text::tmin(&report, Style::detect())),
        Format::Json => output::print_json(serde_json::to_string_pretty(&report)),
    };
    output::finish(written, Exit::Clean)
}
