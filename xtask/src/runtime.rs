/*
 * @file runtime.rs
 * @brief Checks the C runtime with the compiler, its analyzer and clang-tidy.
 * @author Santiago Caicedo
 * @date 2026-12-26
 * @since 0.3.0
 * @copyright Apache-2.0
 */

//! @brief Checks the C runtime with the compiler, its analyzer and clang-tidy.
//!
//! The runtime is the only C code that ships, and it runs inside the program of
//! somebody else (ADR 0006). `splicefuzz cc` compiles it without these warnings,
//! so that a newer clang does not break a build. They are errors here.

use std::path::Path;
use std::process::Command;

use splicefuzz_proto::runtime::{DRIVER, LOG, LOG_OPTION, SOURCES};

use crate::workspace;

/// @brief Where the code is, from the root of the repository.
const DIRECTORY: &str = "crates/splicefuzz-proto/runtime";

/// @brief The rules of clang-tidy, from the root of the repository.
const RULES: &str = ".clang-tidy";

/// @brief Options of every check.
const STRICT: [&str; 5] = ["-std=c11", "-Wall", "-Wextra", "-Wconversion", "-Werror"];

/// @brief Runs `cargo xtask runtime`.
///
/// @param args Arguments after the subcommand. There are none.
///
/// @return Nothing. What the tools find is printed.
///
/// @retval `Err(_)` A tool is missing or found something.
pub fn run(args: &[String]) -> Result<(), String> {
    if !args.is_empty() {
        return Err("runtime takes no arguments".to_owned());
    }
    let root = workspace::root()?;
    for file in SOURCES.iter().chain([&DRIVER]) {
        check(&root, &format!("{DIRECTORY}/{}", file.name), &[])?;
    }
    // The same files are other code with the comparison log.
    for file in SOURCES.iter().chain([&LOG]) {
        check(&root, &format!("{DIRECTORY}/{}", file.name), &[LOG_OPTION])?;
    }
    println!("runtime: compiled with strict warnings, analyzed, and checked by clang-tidy");
    Ok(())
}

/// @brief Checks one file.
///
/// @param root Root of the repository.
///
/// @param source The file, from the root.
///
/// @param defines More options of every check.
///
/// @return Nothing.
///
/// @retval `Err(_)` A tool is missing or found something.
fn check(root: &Path, source: &str, defines: &[&str]) -> Result<(), String> {
    let options = [&STRICT[..], defines].concat();
    // Both with and without optimizations: some warnings need the analysis
    // that only an optimized build does.
    for level in ["-O0", "-O2"] {
        let arguments = [&options[..], &[level, "-c", "-o", "/dev/null", source]].concat();
        tool(root, "clang", &arguments)?;
    }
    let analyzer = [
        &options[..],
        &["--analyze", "--analyzer-output", "text", source],
        // Without this it only prints what it finds, and ends with 0.
        &["-Xclang", "-analyzer-werror"],
    ]
    .concat();
    tool(root, "clang", &analyzer)?;
    let rules = format!("--config-file={RULES}");
    let tidy = [&["--quiet", &rules, source, "--"], &options[..]].concat();
    tool(root, "clang-tidy", &tidy)
}

/// @brief Runs a tool, whose output goes where the one of this program goes.
///
/// @param root Where it runs.
///
/// @param program The tool.
///
/// @param arguments Its arguments.
///
/// @return Nothing.
///
/// @retval `Err(_)` It could not be started or it failed.
fn tool(root: &Path, program: &str, arguments: &[&str]) -> Result<(), String> {
    let status = Command::new(program)
        .current_dir(root)
        .args(arguments)
        .status()
        .map_err(|error| format!("runtime: cannot run {program}: {error}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!(
            "runtime: {program} {} failed: {status}",
            arguments.join(" ")
        ))
    }
}
