/*
 * @file binaries.rs
 * @brief Checks that no compiled program is in the repository.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.4.0
 * @copyright Apache-2.0
 */

//! @brief Checks that no compiled program is in the repository.

use std::fs::File;
use std::io::Read;
use std::path::Path;

use crate::{files, workspace};

/// @brief The first bytes of a program, a library or an object file on Linux.
const ELF: [u8; 4] = *b"\x7fELF";

/// @brief Runs `cargo xtask binaries`.
///
/// @param args Arguments after the subcommand. There are none.
///
/// @return Nothing. The files that are refused are printed.
///
/// @retval `Err(_)` A file is a compiled program, or a file cannot be read.
pub fn run(args: &[String]) -> Result<(), String> {
    if !args.is_empty() {
        return Err("binaries takes no arguments".to_owned());
    }
    let root = workspace::root()?;
    let files = files::list(&root)?;
    let mut found = 0;
    for path in &files {
        if starts_with_elf(&root.join(path))? {
            eprintln!("{path}: is a compiled program");
            found += 1;
        }
    }
    if found > 0 {
        return Err(format!("binaries: {found} violations"));
    }
    if files.is_empty() {
        // A listing that went wrong must not look like a clean repository.
        return Err("binaries: found no files".to_owned());
    }
    println!("binaries: {} files checked", files.len());
    Ok(())
}

/// @brief Tells whether a file starts with the magic number of ELF.
///
/// @param path The file.
///
/// @return Whether it does. A shorter file does not.
///
/// @retval `Err(_)` The file cannot be read.
fn starts_with_elf(path: &Path) -> Result<bool, String> {
    let failed = |error: std::io::Error| format!("{}: {error}", path.display());
    let mut start = Vec::new();
    File::open(path)
        .and_then(|file| file.take(ELF.len() as u64).read_to_end(&mut start))
        .map_err(failed)?;
    Ok(start == ELF)
}
