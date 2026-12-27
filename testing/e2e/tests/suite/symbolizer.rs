/*
 * @file symbolizer.rs
 * @brief Another process gives names to addresses, within limits.
 * @author Santiago Caicedo
 * @date 2026-12-26
 * @since 0.3.0
 * @copyright Apache-2.0
 */

//! @brief Another process gives names to addresses, within limits.

use std::os::unix::ffi::OsStrExt as _;
use std::path::PathBuf;
use std::time::Duration;

use splicefuzz_e2e::{SYMBOLIZER, program};
use splicefuzz_engine::Symbolizer as _;
use splicefuzz_exec::{LlvmSymbolizer, SymbolizerError};

use crate::support::{LONG, command, patient, with_coverage};

/// @brief Prepares a program to be asked, with a long time for it.
///
/// @param program Its path.
///
/// @return The symbolizer.
fn symbolizer(program: PathBuf) -> LlvmSymbolizer {
    LlvmSymbolizer::new(program, LONG).unwrap()
}

/// @brief Gives the path of a test program as the table of addresses has it.
///
/// @param name The program.
///
/// @return The bytes of the path.
fn module(name: &str) -> Vec<u8> {
    program(name).as_os_str().as_bytes().to_vec()
}

#[test]
fn the_guards_of_a_program_have_names_and_lines() {
    let mut executor = with_coverage(command("coverage", &[]), patient()).unwrap();
    let table = executor.addresses().unwrap().unwrap();
    let functions: Vec<u64> = (1..=executor.guards().unwrap().guards)
        .filter_map(|guard| table.locate(guard))
        .filter(|location| location.is_function)
        .map(|location| location.offset)
        .collect();
    let symbols = symbolizer(SYMBOLIZER.into())
        .symbolize(&module("coverage"), &functions)
        .unwrap();
    assert_eq!(symbols.len(), functions.len());
    let mut names: Vec<String> = symbols
        .iter()
        .map(|symbol| {
            let source = symbol.source.as_ref().unwrap();
            assert!(source.file.to_string().ends_with("coverage.c"));
            assert!(source.line > 0);
            symbol.function.as_ref().unwrap().to_string()
        })
        .collect();
    names.sort();
    assert_eq!(names, ["main", "visit", "visit_in_child", "visit_often"]);
}

#[test]
fn only_a_regular_file_with_an_absolute_path_is_asked_for() {
    let mut symbolizer = symbolizer(SYMBOLIZER.into());
    for module in ["", "coverage", "/dev/zero", "/", "/no/such/file"] {
        let error = symbolizer.symbolize(module.as_bytes(), &[1]).unwrap_err();
        assert!(matches!(error, SymbolizerError::Module), "{module}");
    }
}

#[test]
fn a_symbolizer_that_hangs_uses_up_the_time_of_all() {
    let hangs = program("symbolizer-hangs");
    let mut symbolizer = LlvmSymbolizer::new(hangs, Duration::from_millis(200)).unwrap();
    for _ in 0..2 {
        let error = symbolizer.symbolize(&module("coverage"), &[1]).unwrap_err();
        assert!(matches!(error, SymbolizerError::TimedOut), "{error:?}");
    }
}

#[test]
fn a_symbolizer_that_fails_gives_a_typed_error() {
    let ask = |path: PathBuf| {
        symbolizer(path)
            .symbolize(&module("coverage"), &[1])
            .unwrap_err()
    };
    let error = ask(program("symbolizer-fails"));
    assert!(matches!(error, SymbolizerError::Failed), "{error:?}");
    let error = ask(program("missing"));
    assert!(matches!(error, SymbolizerError::Start(_)), "{error:?}");
    // It ends well and says nothing.
    let error = ask("/bin/true".into());
    assert!(matches!(error, SymbolizerError::Answer(_)), "{error:?}");
}
