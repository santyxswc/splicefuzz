/*
 * @file lineage.rs
 * @brief The `lineage` command.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

//! @brief The `lineage` command.

use crate::args::{Format, LineageArguments};
use crate::exit::Exit;
use crate::output;
use crate::text;

/// @brief Rebuilds a saved input and writes how it was made.
///
/// @param arguments The arguments of the command.
///
/// @return The exit code. It is [`Exit::Clean`] only if the rebuilt bytes are
/// the stored ones.
pub fn run(arguments: &LineageArguments) -> Exit {
    let result = splicefuzz::lineage(&arguments.input).and_then(|report| {
        if let Some(path) = &arguments.output {
            splicefuzz::save_new(path, &report.bytes)?;
        }
        Ok(report)
    });
    let report = match result {
        Ok(report) => report,
        Err(error) => {
            output::complain(&output::chain(&error));
            return error.class().into();
        }
    };
    let written = match arguments.format {
        Format::Text => output::print(&text::lineage(&report)),
        Format::Json => output::print_json(serde_json::to_string_pretty(&report)),
    };
    output::finish(written, Exit::Clean)
}
