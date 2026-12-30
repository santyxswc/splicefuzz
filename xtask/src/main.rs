/*
 * @file main.rs
 * @brief Entry point of the development tasks: dispatches to a subcommand.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

//! @brief Development tasks of the workspace, run as `cargo xtask <subcommand>`.

mod binaries;
mod coverage_plot;
mod doc_style;
mod files;
mod layers;
mod mutants;
mod proto_header;
mod runtime;
mod unsafe_ledger;
mod workspace;

use std::process::ExitCode;

/// @brief Text printed when no known subcommand is given.
const USAGE: &str = "usage: cargo xtask <subcommand> [arguments]

  layers [--list LAYER]
      check the dependency rule between the crates, or print the names of the
      crates of one layer
  doc-style
      check the file headers and the documentation tags
  binaries
      check that no file is a compiled program
  unsafe-ledger [--check]
      write docs/unsafe.md, the list of unsafe code with its justifications,
      or check that it is up to date
  proto-header [--check]
      write the C header of the runtime from the definitions in splicefuzz-proto,
      or check that it is up to date
  runtime
      check the C runtime: compile it with strict warnings, and run the static
      analyzer of clang and clang-tidy on it
  mutants [ARGUMENTS]
      change the lines that .cargo/mutants.toml names, one at a time, and say
      which changes no test notices; cargo-mutants gets the arguments
  coverage-plot EVENTS SVG
      draw the positions that a campaign saw over its executions, from its
      events.jsonl";

/// @brief A subcommand: takes the arguments after its name.
type Subcommand = fn(&[String]) -> Result<(), String>;

/// @brief Looks a subcommand up.
///
/// @param name First argument of the command line.
///
/// @return Its function, or `None` if there is no such subcommand.
fn subcommand(name: &str) -> Option<Subcommand> {
    match name {
        "layers" => Some(layers::run),
        "doc-style" => Some(doc_style::run),
        "binaries" => Some(binaries::run),
        "unsafe-ledger" => Some(unsafe_ledger::run),
        "proto-header" => Some(proto_header::run),
        "runtime" => Some(runtime::run),
        "mutants" => Some(mutants::run),
        "coverage-plot" => Some(coverage_plot::run),
        _ => None,
    }
}

/// @brief Runs the subcommand named by the first argument.
///
/// @return 0 on success, 1 if the subcommand failed and 2 if it is unknown or
/// missing.
fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some((run, rest)) = args
        .split_first()
        .and_then(|(name, rest)| Some((subcommand(name)?, rest)))
    else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };
    match run(rest) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("xtask: {message}");
            ExitCode::FAILURE
        }
    }
}
