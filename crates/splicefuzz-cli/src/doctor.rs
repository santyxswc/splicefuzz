/*
 * @file doctor.rs
 * @brief The `doctor` command.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

//! @brief The `doctor` command.

use splicefuzz::sandbox::THIS_PROGRAM;

use crate::args::{DoctorArguments, Format};
use crate::exit::Exit;
use crate::output::{self, Style};
use crate::text;

/// @brief Looks at the host and writes what it offers.
///
/// @param arguments The arguments of the command.
///
/// @return The exit code. Something that is missing is not an error.
pub fn run(arguments: &DoctorArguments) -> Exit {
    let report = splicefuzz::doctor(Some(THIS_PROGRAM.as_ref()));
    let written = match arguments.format {
        Format::Text => output::print(&text::doctor(&report, Style::detect())),
        Format::Json => output::print_json(serde_json::to_string_pretty(&report)),
    };
    output::finish(written, Exit::Clean)
}
