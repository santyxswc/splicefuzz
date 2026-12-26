/*
 * @file proto_header.rs
 * @brief Writes the C header of the runtime, or checks it.
 * @author Santiago Caicedo
 * @date 2026-12-26
 * @since 0.3.0
 * @copyright Apache-2.0
 */

//! @brief Writes the C header of the runtime, or checks it.
//!
//! The layouts have one definition, in Rust (ADR 0006). The header is generated
//! from it and is in the repository, because the crate is published with it.

use std::io::ErrorKind;

use crate::workspace;

/// @brief Path of the header from the root of the repository.
const HEADER: &str = "crates/splicefuzz-proto/runtime/splicefuzz-protocol.h";

/// @brief Runs `cargo xtask proto-header`.
///
/// @param args Arguments after the subcommand: none to write the header, or
/// `--check` to compare it with the definitions.
///
/// @return Nothing.
///
/// @retval `Err(_)` The header is out of date, or cannot be read or written.
pub fn run(args: &[String]) -> Result<(), String> {
    let check = match args {
        [] => false,
        [option] if option == "--check" => true,
        _ => return Err("usage: cargo xtask proto-header [--check]".to_owned()),
    };
    let path = workspace::root()?.join(HEADER);
    let text = splicefuzz_proto::c_header();
    if !check {
        std::fs::write(&path, text).map_err(|error| format!("{HEADER}: {error}"))?;
        println!("proto-header: written to {HEADER}");
        return Ok(());
    }
    let current = match std::fs::read_to_string(&path) {
        Ok(current) => current,
        Err(error) if error.kind() == ErrorKind::NotFound => String::new(),
        Err(error) => return Err(format!("{HEADER}: {error}")),
    };
    if current != text {
        return Err(format!(
            "proto-header: {HEADER} is missing or out of date, run cargo xtask proto-header"
        ));
    }
    println!("proto-header: up to date");
    Ok(())
}
