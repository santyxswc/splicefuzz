/*
 * @file args.rs
 * @brief Definition of the command line arguments.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

//! @brief Definition of the command line arguments.
//!
//! The texts of the help are given in attributes. Without them clap would take
//! the documentation comments, tags included.

use std::ffi::OsString;
use std::path::PathBuf;
use std::time::Duration;

use clap::builder::{OsStringValueParser, TypedValueParser as _};
use clap::{Args, Parser, Subcommand, ValueEnum};

use crate::{exit, value};

/// @brief The arguments of the program.
#[derive(Debug, Parser)]
#[command(
    name = "splicefuzz",
    version,
    about = "Runs a program once on an input and says how it ended. There is no fuzzer yet",
    after_help = exit::HELP
)]
pub struct Arguments {
    /// @brief The command to run.
    #[command(subcommand)]
    pub command: Command,
}

/// @brief The commands.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// @brief `splicefuzz repro`.
    #[command(
        about = "Run a target once on an input, say how it ended and read its sanitizer report",
        after_help = exit::HELP
    )]
    Repro(ReproArguments),
    /// @brief `splicefuzz doctor`.
    #[command(
        about = "Say what this host offers, and what splicefuzz does about it today",
        after_help = exit::HELP
    )]
    Doctor(DoctorArguments),
}

/// @brief The arguments of `splicefuzz repro`.
#[derive(Debug, Args)]
pub struct ReproArguments {
    /// @brief The file with the input.
    #[arg(
        value_name = "INPUT",
        help = "File with the input. It must be a regular file and not a link"
    )]
    pub input: PathBuf,
    /// @brief How long the target may run.
    #[arg(
        long,
        value_name = "TIME",
        default_value = "5s",
        value_parser = value::duration,
        help = "How long the target may run: 5s, 250ms, or a number of seconds"
    )]
    pub timeout: Duration,
    /// @brief Largest input.
    #[arg(
        long,
        value_name = "SIZE",
        default_value = "1MiB",
        value_parser = value::size,
        help = "Refuse a larger input: 64KiB, 1MiB, or a number of bytes"
    )]
    pub max_len: u64,
    /// @brief Variables of the target.
    #[arg(
        long,
        value_name = "NAME=VALUE",
        value_parser = OsStringValueParser::new().try_map(value::variable),
        help = "Set a variable of the target. It gets no other, apart from the options of the \
                sanitizers. Can be repeated"
    )]
    pub env: Vec<(OsString, OsString)>,
    /// @brief Whether reports keep their addresses.
    #[arg(
        long,
        help = "Do not look for llvm-symbolizer in PATH: reports have addresses and no names"
    )]
    pub no_symbolize: bool,
    /// @brief Whether core dumps are suppressed.
    #[arg(
        long,
        help = "Suppress the core dump of the target. By default your own limits apply"
    )]
    pub no_core: bool,
    /// @brief How to write the result.
    #[arg(long, value_enum, default_value_t = Format::Text, help = "Format of the output")]
    pub format: Format,
    /// @brief The target and its arguments.
    #[arg(
        last = true,
        required = true,
        value_name = "TARGET",
        help = "The program and its arguments. The argument @@ is replaced with the path of the \
                input; without it, the input is the standard input"
    )]
    pub target: Vec<OsString>,
}

/// @brief The arguments of `splicefuzz doctor`.
#[derive(Debug, Args)]
pub struct DoctorArguments {
    /// @brief How to write the result.
    #[arg(long, value_enum, default_value_t = Format::Text, help = "Format of the output")]
    pub format: Format,
}

/// @brief Formats of the output.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Format {
    /// @brief Text for people.
    #[value(help = "Text for people")]
    Text,
    /// @brief One JSON object.
    #[value(help = "One JSON object for programs")]
    Json,
}
