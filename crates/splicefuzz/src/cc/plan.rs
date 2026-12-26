/*
 * @file plan.rs
 * @brief From the arguments of a compiler to the ones it is given.
 * @author Santiago Caicedo
 * @date 2026-12-26
 * @since 0.3.0
 * @copyright Apache-2.0
 */

//! @brief From the arguments of a compiler to the ones it is given.
//!
//! Nothing here looks at a file or starts anything. The arguments of the user
//! are passed on as they are and in their order, and what is added goes before
//! them, so that an option of the user wins over the one that is added.

use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::OsStrExt as _;
use std::path::Path;

use splicefuzz_proto::runtime;

use super::CcOptions;

/// @brief What instruments a compilation.
pub const COVERAGE: &str = "-fsanitize-coverage=trace-pc-guard,pc-table";

/// @brief What makes the program serve the libraries that it loads later: they
/// look for these functions in it. The linker exports them by itself only for
/// the libraries that it sees.
const EXPORT: &str = "-Wl,--export-dynamic-symbol=__sanitizer_cov_*";

/// @brief What keeps the runtime of UndefinedBehaviorSanitizer out of a program
/// without sanitizers. Clang links it because of [`COVERAGE`]. It handles
/// SIGSEGV and the like, so that a crash would end as an exit code.
const NO_SANITIZER: &str = "-fno-sanitize-link-runtime";

/// @brief Options whose value is the next argument. The next argument of any
/// other option is taken for an option or an input.
///
/// They are the ones of clang 23 for Linux. Those that can also have the value
/// in the same argument are here too: this is about the option alone.
const WITH_VALUE: [&str; 76] = [
    "--assert",
    "--config",
    "--define-macro",
    "--dyld-prefix",
    "--for-linker",
    "--force-link",
    "--imacros",
    "--include",
    "--include-directory",
    "--include-directory-after",
    "--language",
    "--library-directory",
    "--output",
    "--param",
    "--prefix",
    "--rtlib",
    "--serialize-diagnostics",
    "--specs",
    "--std",
    "--sysroot",
    "--system-header-prefix",
    "--undefine-macro",
    "-A",
    "-B",
    "-D",
    "-F",
    "-I",
    "-L",
    "-MF",
    "-MJ",
    "-MQ",
    "-MT",
    "-T",
    "-U",
    "-V",
    "-Xanalyzer",
    "-Xarch_device",
    "-Xarch_host",
    "-Xassembler",
    "-Xclang",
    "-Xlinker",
    "-Xopenmp-target",
    "-Xpreprocessor",
    "-cxx-isystem",
    "-dependency-dot",
    "-dependency-file",
    "-dumpdir",
    "-e",
    "-ftrapv-handler",
    "-idirafter",
    "-iframework",
    "-imacros",
    "-include",
    "-include-pch",
    "-init",
    "-iprefix",
    "-iquote",
    "-isysroot",
    "-isystem",
    "-isystem-after",
    "-ivfsoverlay",
    "-iwithprefix",
    "-iwithprefixbefore",
    "-iwithsysroot",
    "-l",
    "-mllvm",
    "-mthread-model",
    "-o",
    "-resource-dir",
    "-rpath",
    "-serialize-diagnostics",
    "-specs",
    "-target",
    "-u",
    "-working-directory",
    "-z",
];

/// @brief The option that says what the next inputs are. Its value can be the
/// next argument too.
const LANGUAGE: &str = "-x";

/// @brief Options after which nothing is linked: the command stops earlier, or
/// only answers a question.
const NO_LINK: [&str; 24] = [
    "--analyze",
    "--assemble",
    "--compile",
    "--dependencies",
    "--help",
    "--help-hidden",
    "--precompile",
    "--preprocess",
    "--user-dependencies",
    "--version",
    "-E",
    "-M",
    "-MM",
    "-S",
    "-c",
    "-dumpmachine",
    "-dumpversion",
    "-emit-ast",
    "-extract-api",
    "-fdriver-only",
    "-fsyntax-only",
    "-help",
    "-module-file-info",
    "-verify-pch",
];

/// @brief Words, for the compiler or for the linker, that make the result
/// something else than a program.
const NOT_A_PROGRAM: [&str; 6] = [
    "--relocatable",
    "--shared",
    "-Bshareable",
    "-r",
    "-relocatable",
    "-shared",
];

/// @brief How the options that choose the machine start, if they are longer
/// than one word. The options that start with `-m` are apart.
const MACHINE_PREFIXES: [&str; 10] = [
    "--config=",
    "--gcc-install-dir=",
    "--gcc-toolchain=",
    "--gcc-triple=",
    "--sysroot=",
    "--target=",
    "-B",
    "-fcf-protection",
    "-isysroot",
    "-resource-dir=",
];

/// @brief Options that choose the machine and have their value in the next
/// argument, or have none.
const MACHINE: [&str; 5] = [
    "--config",
    "--no-default-config",
    "--sysroot",
    "-resource-dir",
    "-target",
];

/// @brief The beginnings of the options that choose how much debug information
/// there is. Others that start with `-g` only say how it is written.
const DEBUG_LEVELS: [&str; 10] = [
    "-g0",
    "-g1",
    "-g2",
    "-g3",
    "-gcodeview",
    "-gdwarf",
    "-gfull",
    "-ggdb",
    "-gline-",
    "-gmlt",
];

/// @brief What the arguments ask for.
#[expect(
    clippy::struct_excessive_bools,
    reason = "each one is a fact about the arguments, and none depends on another"
)]
#[derive(Debug, Default)]
struct Request<'a> {
    /// @brief Whether there is an input, and not only headers, which are
    /// compiled apart and never linked.
    has_input: bool,
    /// @brief Whether an option says that the result is not a program: the
    /// command stops before the link, or links something else.
    is_not_a_program: bool,
    /// @brief Whether the arguments choose how much debug information there is.
    has_debug_level: bool,
    /// @brief Whether the arguments turn a sanitizer on.
    has_sanitizer: bool,
    /// @brief The arguments that choose the machine.
    machine: Vec<&'a OsStr>,
}

impl<'a> Request<'a> {
    /// @brief Reads the arguments.
    ///
    /// @param args The arguments of the user.
    ///
    /// @return What they ask for. An argument `@file` is an input: what is in
    /// the file is not looked at.
    fn read(args: &'a [OsString]) -> Self {
        let mut request = Self::default();
        // Whether the language that `-x` chose for the next inputs is a header.
        let mut language_is_header = None;
        let mut words = args.iter().map(OsString::as_os_str);
        while let Some(word) = words.next() {
            let bytes = word.as_bytes();
            if bytes == b"--" {
                for input in words.by_ref() {
                    request.input(input, language_is_header);
                }
            } else if bytes == b"-" || !bytes.starts_with(b"-") {
                request.input(word, language_is_header);
            } else if word == LANGUAGE {
                language_is_header = words.next().and_then(header_language);
            } else if let Some(language) = bytes.strip_prefix(LANGUAGE.as_bytes()) {
                language_is_header = header_language(OsStr::from_bytes(language));
            } else if WITH_VALUE.iter().any(|option| word == *option) {
                let value = words.next();
                request.option(word);
                if word == "-Xlinker" || word == "--for-linker" {
                    request.linker(value.unwrap_or_default());
                }
                if is_machine(word) {
                    request.machine.push(word);
                    request.machine.extend(value);
                }
            } else {
                request.option(word);
                if is_machine(word) {
                    request.machine.push(word);
                }
            }
        }
        request
    }

    /// @brief Takes note of an input.
    ///
    /// @param input Its name.
    ///
    /// @param language_is_header What `-x` said about it, if it said anything.
    fn input(&mut self, input: &OsStr, language_is_header: Option<bool>) {
        let is_header = language_is_header.unwrap_or_else(|| {
            let extension = Path::new(input).extension().unwrap_or_default();
            ["h", "hh", "hpp", "hxx", "H"]
                .iter()
                .any(|h| extension == *h)
        });
        self.has_input |= !is_header;
    }

    /// @brief Takes note of an option.
    ///
    /// @param word The option, without a value that is in the next argument.
    fn option(&mut self, word: &OsStr) {
        let bytes = word.as_bytes();
        self.is_not_a_program |= NO_LINK
            .iter()
            .chain(&NOT_A_PROGRAM)
            .any(|option| word == *option)
            || bytes.starts_with(b"-print-")
            || bytes.starts_with(b"--print-");
        self.has_sanitizer |= bytes.starts_with(b"-fsanitize=");
        self.has_debug_level |= word == "-g"
            || DEBUG_LEVELS
                .iter()
                .any(|level| bytes.starts_with(level.as_bytes()));
        if let Some(words) = bytes.strip_prefix(b"-Wl,") {
            for word in words.split(|byte| *byte == b',') {
                self.linker(OsStr::from_bytes(word));
            }
        }
    }

    /// @brief Takes note of a word that only the linker reads.
    ///
    /// @param word The word.
    fn linker(&mut self, word: &OsStr) {
        self.is_not_a_program |= NOT_A_PROGRAM.iter().any(|option| word == *option);
    }
}

/// @brief Reads the value of `-x`.
///
/// @param language The value.
///
/// @return Whether the next inputs are headers, or `None` if their names say
/// what they are again.
fn header_language(language: &OsStr) -> Option<bool> {
    (language != "none").then(|| language.as_bytes().ends_with(b"-header"))
}

/// @brief Tells whether an option chooses the machine that the code is for, or
/// where the files of that machine are.
///
/// @param word The option.
///
/// @return Whether the runtime has to be compiled with it too.
fn is_machine(word: &OsStr) -> bool {
    let bytes = word.as_bytes();
    // Every `-m` option is about the machine, but this one is for LLVM.
    (bytes.starts_with(b"-m") && !bytes.starts_with(b"-mllvm"))
        || MACHINE.iter().any(|option| word == *option)
        || MACHINE_PREFIXES
            .iter()
            .any(|prefix| bytes.starts_with(prefix.as_bytes()))
}

/// @brief What the compiler is going to be asked.
#[derive(Debug)]
pub struct Plan<'a> {
    /// @brief What is added, without the runtime.
    added: Vec<&'static str>,
    /// @brief The options of the machine, if the runtime is needed.
    runtime: Option<Vec<&'a OsStr>>,
    /// @brief The arguments of the user.
    args: &'a [OsString],
}

impl<'a> Plan<'a> {
    /// @brief Decides what to add.
    ///
    /// @param options What the user wants.
    ///
    /// @return The plan.
    pub fn new(options: &'a CcOptions) -> Self {
        let args = &options.args;
        // The compiler accepts these only as its first argument, and they are
        // its own business.
        let is_internal = args
            .first()
            .is_some_and(|word| word.as_bytes().starts_with(b"-cc1"));
        if is_internal {
            return Self {
                added: Vec::new(),
                runtime: None,
                args,
            };
        }
        let request = Request::read(args);
        let mut added = vec![COVERAGE, "-fno-omit-frame-pointer"];
        if !request.has_debug_level {
            added.push("-gline-tables-only");
        }
        if options.asan {
            added.push("-fsanitize=address");
        }
        if options.ubsan {
            // A finding is a program that ends, and not a line that it prints.
            added.extend(["-fsanitize=undefined", "-fno-sanitize-recover=all"]);
        }
        let links = request.has_input && !request.is_not_a_program;
        if links {
            added.push(EXPORT);
            if !(options.asan || options.ubsan || request.has_sanitizer) {
                added.push(NO_SANITIZER);
            }
        }
        Self {
            added,
            runtime: links.then_some(request.machine),
            args,
        }
    }

    /// @brief Tells whether the runtime is needed.
    ///
    /// @return The options of the user that choose the machine, or `None` if the
    /// command links no program.
    pub fn runtime(&self) -> Option<&[&'a OsStr]> {
        self.runtime.as_deref()
    }

    /// @brief Gives the arguments for the compiler.
    ///
    /// @param object The compiled runtime, if it is needed. It comes before any
    /// `-x` of the user, which would make the compiler read it as source.
    ///
    /// @return The arguments, without the name of the compiler.
    pub fn arguments(&self, object: Option<&Path>) -> Vec<OsString> {
        let mut arguments: Vec<OsString> = Vec::new();
        if !self.added.is_empty() {
            // Some commands have no use for some of these, such as one that
            // assembles, and `-Werror` would make an error of that.
            arguments.push("--start-no-unused-arguments".into());
            arguments.extend(self.added.iter().map(OsString::from));
            arguments.extend(object.map(OsString::from));
            arguments.push("--end-no-unused-arguments".into());
        }
        arguments.extend_from_slice(self.args);
        arguments
    }
}

/// @brief Gives the arguments that compile the runtime.
///
/// @param machine The options of the user that choose the machine.
///
/// @param source The source.
///
/// @param object Where the result goes.
///
/// @return The arguments, without the name of the compiler.
pub fn runtime_arguments(machine: &[&OsStr], source: &Path, object: &Path) -> Vec<OsString> {
    let mut arguments: Vec<OsString> = machine.iter().map(OsString::from).collect();
    arguments.extend(runtime::OPTIONS.iter().map(OsString::from));
    // A configuration file of the user can turn a sanitizer on.
    arguments.extend(["-fno-sanitize=all", "-c", "-o"].map(OsString::from));
    arguments.push(object.into());
    arguments.push(source.into());
    arguments
}

#[cfg(test)]
mod tests;
