/*
 * @file main.rs
 * @brief Entry point of the command line.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

//! @brief Entry point of the command line.
//!
//! It parses the arguments, writes the output and sets the exit code. What is
//! done and what is said about the target comes from the `splicefuzz` library.

// The code that ships must not panic. The tests of the modules are compiled
// apart, and a panic is how they fail.
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects,
        clippy::unreachable,
        clippy::todo,
        clippy::unimplemented,
        clippy::as_conversions,
        // They panic when the output is closed. The `output` module does not.
        clippy::print_stdout,
        clippy::print_stderr
    )
)]

mod args;
mod cc;
mod cmin;
mod doctor;
mod exit;
mod fuzz;
mod lineage;
mod output;
mod repro;
mod showmap;
mod text;
mod tmin;
mod triage;
mod value;

use std::process::ExitCode;

use clap::Parser;
use clap::error::ErrorKind;
use splicefuzz::{Escaped, Language};

use crate::args::{Arguments, Command};
use crate::exit::Exit;

/// @brief Runs the command given in the arguments, or the compiler if that is
/// what the name of the program asks for.
///
/// With the private first argument that only a fuzzer gives, it is the launcher of a
/// target and does nothing else.
///
/// @return The exit code. See [`Exit`].
fn main() -> ExitCode {
    // The launcher of a target is this program too. It has to have one thread and no
    // state, so nothing comes before this.
    splicefuzz::sandbox::enter(std::env::args_os());
    let mut words = std::env::args_os();
    if let Some(language) = words.next().as_deref().and_then(cc::language) {
        return cc::run_as_compiler(language, words.collect());
    }
    let exit = match Arguments::try_parse() {
        Ok(arguments) => match arguments.command {
            Command::Cc(options) => return cc::run(Language::C, options),
            Command::Cxx(options) => return cc::run(Language::Cxx, options),
            Command::Fuzz(options) => fuzz::run(options),
            Command::Lineage(options) => lineage::run(&options),
            Command::Repro(options) => repro::run(options),
            Command::Showmap(options) => showmap::run(options),
            Command::Cmin(options) => cmin::run(options),
            Command::Triage(options) => triage::run(options),
            Command::Tmin(options) => tmin::run(options),
            Command::Doctor(options) => doctor::run(&options),
        },
        Err(error) => explain(&error),
    };
    exit.into()
}

/// @brief Handles what the argument parser does not turn into a command: help,
/// version and usage errors.
///
/// @param error Result of the argument parser. It repeats the arguments, and the
/// name of an input can come from somebody else.
///
/// @return The exit code.
fn explain(error: &clap::Error) -> Exit {
    let text = error.render().to_string();
    match error.kind() {
        ErrorKind::DisplayHelp | ErrorKind::DisplayVersion => {
            output::finish(output::print(&text), Exit::Clean)
        }
        ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand => {
            output::print_error(&text);
            Exit::Rejected
        }
        _ => {
            // The first paragraph is the message; hints and usage follow.
            let message = text.split("\n\n").next().unwrap_or_default();
            let message = message.strip_prefix("error: ").unwrap_or(message);
            let lines: Vec<&str> = message.lines().map(str::trim).collect();
            let message = lines.join(" ");
            let message = Escaped::new(message.as_bytes());
            output::complain(&format!("{message} (see splicefuzz --help)"));
            Exit::Rejected
        }
    }
}
