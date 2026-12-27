/*
 * @file cc.rs
 * @brief Compiles a target with the instrumentation and links the runtime.
 * @author Santiago Caicedo
 * @date 2026-12-26
 * @since 0.3.0
 * @copyright Apache-2.0
 */

//! @brief Compiles a target with the instrumentation and links the runtime.
//!
//! What is done is decided by the module `plan`, which looks only at the arguments. The
//! rest of this module does it.
//!
//! The compiler is a program that the user trusts, unlike the target. It is
//! looked up in `PATH`, and it gets the environment and the terminal of this
//! process.

use std::ffi::{OsStr, OsString};
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;

use splicefuzz_engine::StopSignal;
use splicefuzz_os::tool;
use splicefuzz_proto::runtime;

use crate::Error;
use crate::target;

mod plan;
mod scratch;

pub(crate) use plan::COVERAGE;
use plan::Plan;
use scratch::Scratch;

/// @brief The language that the compiler is started for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Language {
    /// @brief `clang`.
    C,
    /// @brief `clang++`, which also links the C++ library.
    Cxx,
}

impl Language {
    /// @brief Gives the compiler that is used if the user names none.
    ///
    /// @return A name that is looked up in `PATH`.
    #[must_use]
    pub fn compiler(self) -> &'static str {
        match self {
            Self::C => "clang",
            Self::Cxx => "clang++",
        }
    }
}

/// @brief What to compile, and how.
#[derive(Debug, Clone, PartialEq, Eq)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each one is an option of its own, and they combine"
)]
pub struct CcOptions {
    /// @brief The compiler: a path, or a name that is looked up in `PATH`. It
    /// has to be clang.
    pub compiler: OsString,
    /// @brief Whether AddressSanitizer is added.
    pub asan: bool,
    /// @brief Whether UndefinedBehaviorSanitizer is added.
    pub ubsan: bool,
    /// @brief Whether a program that is linked gets the `main` that calls
    /// `LLVMFuzzerTestOneInput`. `-fsanitize=fuzzer` in the arguments asks for
    /// it too.
    pub driver: bool,
    /// @brief Whether the program can also tell what it compares, in the comparison
    /// log. Every file of it has to be compiled with this, and also its link.
    pub cmp: bool,
    /// @brief The arguments for the compiler.
    pub args: Vec<OsString>,
}

impl CcOptions {
    /// @brief The compiler of a language, without sanitizers, without the driver and
    /// without the comparison log.
    ///
    /// @param language The language.
    ///
    /// @param args The arguments for the compiler.
    ///
    /// @return The options.
    #[must_use]
    pub fn new(language: Language, args: Vec<OsString>) -> Self {
        Self {
            compiler: language.compiler().into(),
            asan: false,
            ubsan: false,
            driver: false,
            cmp: false,
            args,
        }
    }
}

/// @brief Runs the compiler with what a target of the fuzzer needs.
///
/// Every compilation is instrumented. If the command links a program, the
/// runtime is compiled first, with the same compiler, in a private directory
/// that is removed at the end.
///
/// @param options What to compile, and how.
///
/// @param stop Tells whether the user wants to stop. The compiler is then asked
/// to end, and its exit code is still the result.
///
/// @return The exit code of the compiler, or 128 and the number of the signal
/// that ended it. What the compiler had to say, it has already written.
///
/// @retval `Err(Error::CompilerNotFound(_))` The compiler is not in `PATH`.
///
/// @retval `Err(Error::Compiler { .. })` It cannot be executed.
///
/// @retval `Err(Error::Scratch { .. })` The private directory cannot be written.
///
/// @retval `Err(Error::Runtime { .. })` The compiler rejects the runtime.
///
/// @warning It starts a process with the standard library. Do not call it from a
/// process that also runs targets: see
/// [`ForkExec`](splicefuzz_exec::ForkExec).
pub fn cc(options: &CcOptions, stop: &dyn StopSignal) -> Result<u8, Error> {
    let compiler = find(&options.compiler)?;
    let plan = Plan::new(options);
    let Some(machine) = plan.runtime() else {
        return run(&compiler, plan.arguments(&[]), stop);
    };
    let scratch = Scratch::new()?;
    for header in runtime::HEADERS {
        scratch.write(header.name, header.text)?;
    }
    // The forkserver is the last of the sources, and has to stay behind these.
    let log = options.cmp.then_some(runtime::LOG);
    let driver = plan.driver().then_some(runtime::DRIVER);
    let mut objects = Vec::new();
    let files = log.into_iter().chain(runtime::SOURCES).chain(driver);
    for file in files {
        let source = scratch.write(file.name, file.text)?;
        let object = source.with_extension("o");
        let arguments = plan::runtime_arguments(machine, options.cmp, &source, &object);
        let code = run(&compiler, arguments, stop)?;
        if code != 0 {
            // A stop is not a defect of the runtime.
            return if stop.is_requested() {
                Ok(code)
            } else {
                Err(Error::Runtime { compiler, code })
            };
        }
        objects.push(object);
    }
    run(&compiler, plan.arguments(&objects), stop)
}

/// @brief Finds the compiler.
///
/// @param name As the user gave it.
///
/// @return Its path. Links are not resolved: the name `clang++` is what makes
/// clang compile C++.
///
/// @retval `Err(Error::CompilerNotFound(_))` The name is empty or not in `PATH`.
fn find(name: &OsStr) -> Result<PathBuf, Error> {
    target::resolve(name).map_err(|_| Error::CompilerNotFound(name.to_owned()))
}

/// @brief Runs the compiler once.
///
/// @param compiler Its path.
///
/// @param arguments Its arguments.
///
/// @param stop Tells whether the user wants to stop.
///
/// @return Its exit code.
///
/// @retval `Err(Error::Compiler { .. })` It cannot be executed or watched.
fn run(compiler: &Path, arguments: Vec<OsString>, stop: &dyn StopSignal) -> Result<u8, Error> {
    let failed = |source: io::Error| Error::Compiler {
        compiler: compiler.to_owned(),
        source,
    };
    let mut child = Command::new(compiler)
        .args(arguments)
        .spawn()
        .map_err(failed)?;
    let status = tool::wait(&mut child, || stop.is_requested()).map_err(failed)?;
    Ok(tool::exit_code(status))
}
