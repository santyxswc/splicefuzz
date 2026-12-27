/*
 * @file cc.rs
 * @brief The `cc` and `c++` commands, and the names that a build system uses.
 * @author Santiago Caicedo
 * @date 2026-12-26
 * @since 0.3.0
 * @copyright Apache-2.0
 */

//! @brief The `cc` and `c++` commands, and the names that a build system uses.
//!
//! A build system wants the name of a program as its compiler, and gives it the
//! arguments of a compiler. Under the names `splicefuzz-cc` and
//! `splicefuzz-c++`, this program is one. What cannot be an argument then comes
//! from variables.

use std::env;
use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::OsStrExt as _;
use std::path::Path;
use std::process::ExitCode;

use splicefuzz::{CcOptions, Escaped, Language, StopOnSignal};

use crate::args::CcArguments;
use crate::exit::Exit;
use crate::output;

/// @brief The variable that adds AddressSanitizer.
const ASAN: &str = "SPLICEFUZZ_ASAN";

/// @brief The variable that adds UndefinedBehaviorSanitizer.
const UBSAN: &str = "SPLICEFUZZ_UBSAN";

/// @brief The variable that links the `main` of a harness.
const DRIVER: &str = "SPLICEFUZZ_DRIVER";

/// @brief The variable that adds the comparison log.
const CMP: &str = "SPLICEFUZZ_CMP";

/// @brief Tells whether this program was started as a compiler.
///
/// @param program The name it was started with, which can be a path.
///
/// @return The language of the compiler, or `None` for any other name.
pub fn language(program: &OsStr) -> Option<Language> {
    match Path::new(program).file_name()?.to_str()? {
        "splicefuzz-cc" => Some(Language::C),
        "splicefuzz-c++" => Some(Language::Cxx),
        _ => None,
    }
}

/// @brief Runs `splicefuzz cc` or `splicefuzz c++`.
///
/// @param language Which of them.
///
/// @param arguments The arguments of the command.
///
/// @return The exit code of the compiler, or one of [`Exit`].
pub fn run(language: Language, arguments: CcArguments) -> ExitCode {
    compile(
        language,
        CcOptions {
            asan: arguments.asan,
            ubsan: arguments.ubsan,
            driver: arguments.driver,
            cmp: arguments.cmp,
            ..CcOptions::new(language, arguments.arguments)
        },
    )
}

/// @brief Runs the compiler for somebody who only knows that this is one.
///
/// @param language The language, from the name of this program.
///
/// @param arguments All the arguments.
///
/// @return The exit code of the compiler, or one of [`Exit`].
pub fn run_as_compiler(language: Language, arguments: Vec<OsString>) -> ExitCode {
    let options = || {
        Ok(CcOptions {
            asan: switch(ASAN)?,
            ubsan: switch(UBSAN)?,
            driver: switch(DRIVER)?,
            cmp: switch(CMP)?,
            ..CcOptions::new(language, arguments)
        })
    };
    match options() {
        Ok(options) => compile(language, options),
        Err(message) => {
            let message: String = message;
            output::complain(&message);
            Exit::Rejected.into()
        }
    }
}

/// @brief Reads a variable that turns something on.
///
/// @param name The variable.
///
/// @return Whether it is on. Without the variable it is not.
///
/// @retval `Err(_)` It has a value that says neither. The text is a message.
fn switch(name: &str) -> Result<bool, String> {
    let value = env::var_os(name).unwrap_or_default();
    match value.as_bytes() {
        b"" | b"0" => Ok(false),
        b"1" => Ok(true),
        other => Err(format!(
            "{name} is {}, and it can be 1 or 0",
            Escaped::truncated(other, 200)
        )),
    }
}

/// @brief Runs the compiler.
///
/// @param language The language.
///
/// @param options What to compile, and how. The compiler is the usual one, and
/// is replaced if a variable names another.
///
/// @return Its exit code, or one of [`Exit`] after reporting the error.
fn compile(language: Language, mut options: CcOptions) -> ExitCode {
    let named = env::var_os(match language {
        Language::C => "SPLICEFUZZ_CLANG",
        Language::Cxx => "SPLICEFUZZ_CLANGXX",
    });
    if let Some(compiler) = named.filter(|name| !name.is_empty()) {
        options.compiler = compiler;
    }
    // From here on a first Ctrl-C ends the compiler and not this program, which
    // still has a directory to remove.
    match StopOnSignal::install().and_then(|stop| splicefuzz::cc(&options, &stop)) {
        Ok(code) => code.into(),
        Err(error) => {
            output::complain(&output::chain(&error));
            Exit::from(error.class()).into()
        }
    }
}
