/*
 * @file repro.rs
 * @brief The `repro` command.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

//! @brief The `repro` command.

use splicefuzz::{CoreDumps, ReproOptions};

use crate::args::{Format, RunArguments};
use crate::exit::Exit;
use crate::output::{self, Style};
use crate::text;

/// @brief Gives the options that the commands which run a target once share.
///
/// @param arguments The arguments of the command, without the format, which is
/// not an option of a run.
///
/// @return The options.
pub fn options(arguments: RunArguments) -> ReproOptions {
    let mut words = arguments.target.into_iter();
    // The argument parser requires at least one word. An empty name is refused
    // like any other that does not exist.
    let target = words.next().unwrap_or_default();
    ReproOptions {
        max_len: arguments.max_len,
        limits: arguments.limits.into(),
        sandbox: arguments.sandbox.into(),
        args: words.collect(),
        timeout: arguments.timeout,
        env: arguments.env,
        symbolize: !arguments.no_symbolize,
        core_dumps: if arguments.no_core {
            CoreDumps::Suppress
        } else {
            CoreDumps::Allow
        },
        ..ReproOptions::new(arguments.input, target)
    }
}

/// @brief Runs a target once and writes what is known about the run.
///
/// @param arguments The arguments of the command.
///
/// @return The exit code.
pub fn run(arguments: RunArguments) -> Exit {
    let format = arguments.format;
    let report = match splicefuzz::repro(options(arguments)) {
        Ok(report) => report,
        Err(error) => {
            output::complain(&output::chain(&error));
            return error.class().into();
        }
    };
    let written = match format {
        Format::Text => output::print(&text::repro(&report, Style::detect())),
        Format::Json => output::print_json(serde_json::to_string_pretty(&report)),
    };
    if report.result.is_contradictory() {
        output::complain(
            "the verdict cannot be trusted: the target completed and left a sanitizer report",
        );
    }
    output::finish(written, Exit::from(&report))
}
