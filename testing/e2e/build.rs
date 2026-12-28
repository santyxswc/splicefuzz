/*
 * @file build.rs
 * @brief Compiles the test programs with clang.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

//! @brief Compiles the test programs with clang.
//!
//! The programs are in `testing/programs`. No binary is stored in the
//! repository. The compiler is the one in the variable `CC`, or `clang`. The
//! programs that report their coverage are compiled as a user would do it,
//! through the function behind `splicefuzz cc`.

use std::ffi::{OsStr, OsString};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::{env, fs};

use splicefuzz::{CcOptions, Language, StopSignal};
use splicefuzz_proto::runtime::{DRIVER, LOG, LOG_OPTION, OPTIONS, SOURCES, WRAPPED};

/// @brief Flags of every program. The code runs as it is written, with symbols.
const COMMON: [&str; 6] = ["-std=gnu17", "-O0", "-g", "-Wall", "-Wextra", "-Werror"];

/// @brief Flags for AddressSanitizer.
const ASAN: &[&str] = &["-fsanitize=address", "-fno-omit-frame-pointer"];

/// @brief Flags for UndefinedBehaviorSanitizer, which stops at an error.
const UBSAN: &[&str] = &["-fsanitize=undefined", "-fno-sanitize-recover=all"];

/// @brief The same, as clang builds it by default: it goes on after an error.
const UBSAN_RECOVER: &[&str] = &["-fsanitize=undefined"];

/// @brief Name of each program, its source without extension, and its flags.
const PROGRAMS: [(&str, &str, &[&str]); 38] = [
    ("resources", "resources", &[]),
    ("resources-asan", "resources", ASAN),
    ("exit-code", "exit-code", &[]),
    ("raise", "raise", &[]),
    ("heap-overflow", "heap-overflow", ASAN),
    ("use-after-free", "use-after-free", ASAN),
    ("null-write", "null-write", ASAN),
    ("recursion", "recursion", ASAN),
    ("signed-overflow", "signed-overflow", UBSAN),
    ("signed-overflow-recover", "signed-overflow", UBSAN_RECOVER),
    ("busy-loop", "busy-loop", &[]),
    ("ignore-signals", "ignore-signals", &[]),
    ("same-group", "same-group", &[]),
    ("new-session", "new-session", &[]),
    ("leave-group", "leave-group", &[]),
    ("flood", "flood", &[]),
    ("echo-input", "echo-input", &[]),
    ("modify-input", "modify-input", &[]),
    ("environment", "environment", &[]),
    ("limits", "limits", &[]),
    ("connect", "connect", &[]),
    ("escape", "escape", &[]),
    ("landlocked", "landlocked", &[]),
    ("hostile-report", "hostile-report", &[]),
    ("forged-report", "forged-report", &[]),
    ("forged-report-asan", "forged-report", ASAN),
    ("child-report", "child-report", &[]),
    ("contract", "contract", &[]),
    ("planted-overflow", "planted-overflow", ASAN),
    ("planted-signal", "planted-signal", &[]),
    ("hang-and-leave", "hang-and-leave", &[]),
    ("hostile-crash", "hostile-crash", &[]),
    ("hostile-map", "hostile-map", &[]),
    ("hostile-channel", "hostile-channel", &[]),
    ("protocol-bytes", "protocol-bytes", &[]),
    ("dispatch", "dispatch", &[]),
    ("hostile-triage", "hostile-triage", &[]),
    // The same code as the instrumented one, to compare with it.
    ("coverage-plain", "coverage", &[]),
];

/// @brief The shared library of the instrumented programs.
const LIBRARY: &str = "libcoverage-library.so";

/// @brief Programs that `splicefuzz cc` builds: name, source without extension,
/// whether they have AddressSanitizer and UndefinedBehaviorSanitizer, and more
/// arguments. The library comes first, because another one is linked with it.
const INSTRUMENTED: [(&str, &str, bool, bool, &[&str]); 26] = [
    (
        LIBRARY,
        "coverage-library",
        false,
        false,
        &["-shared", "-fPIC"],
    ),
    ("coverage", "coverage", false, false, &[]),
    ("alternates", "alternates", false, false, &[]),
    ("coverage-asan", "coverage", true, false, &[]),
    ("coverage-ubsan", "coverage", false, true, &[]),
    ("coverage-static", "coverage", false, false, &["-static"]),
    (
        "coverage-split",
        "coverage-split",
        false,
        false,
        &["-L.", "-lcoverage-library"],
    ),
    ("coverage-late", "coverage-late", false, false, &[]),
    ("contract-coverage", "contract", false, false, &[]),
    ("resources-coverage", "resources", false, false, &[]),
    (
        "contract-harness",
        "contract",
        false,
        false,
        &["-DHARNESS", "-fsanitize=fuzzer"],
    ),
    ("planted-coverage", "planted-signal", false, false, &[]),
    (
        "hostile-names",
        "hostile-names",
        false,
        false,
        &["-fdebug-compilation-dir=/src/\x1b[31m\r\u{202e}"],
    ),
    ("session-main", "session-main", false, false, &[]),
    ("session-main-asan", "session-main", true, false, &[]),
    (
        "session-main-static",
        "session-main",
        false,
        false,
        &["-static"],
    ),
    ("harness", "harness", false, false, &["-fsanitize=fuzzer"]),
    (
        "planted-harness",
        "planted-harness",
        false,
        false,
        &["-fsanitize=fuzzer"],
    ),
    // They do to the fuzzer what they do in other tests, as targets that stay
    // alive.
    (
        "ignore-signals-coverage",
        "ignore-signals",
        false,
        false,
        &[],
    ),
    ("new-session-coverage", "new-session", false, false, &[]),
    (
        "hang-and-leave-coverage",
        "hang-and-leave",
        false,
        false,
        &[],
    ),
    ("hostile-crash-coverage", "hostile-crash", false, false, &[]),
    ("flood-coverage", "flood", false, false, &[]),
    // The names in one list, as many projects write them.
    (
        "harness-asan",
        "harness",
        false,
        false,
        &["-fsanitize=fuzzer,address"],
    ),
    (
        "harness-ubsan",
        "harness",
        false,
        true,
        &["-fsanitize=fuzzer"],
    ),
    (
        "harness-nothing",
        "harness-nothing",
        false,
        false,
        &["-O2", "-fsanitize=fuzzer"],
    ),
];

/// @brief Programs with the comparison log: name, source, whether they have both
/// sanitizers, and more arguments. The library comes first.
const COMPARED: [(&str, &str, bool, &[&str]); 15] = [
    (
        "libcompare-library.so",
        "compare-library",
        false,
        &["-shared", "-fPIC", "-O2"],
    ),
    (
        "compare",
        "compare",
        false,
        &["-O2", "-L.", "-lcompare-library", "-pthread"],
    ),
    (
        "compare-static",
        "compare",
        false,
        &["-O2", "-static", "-DALONE", "-DSTATIC", "-pthread"],
    ),
    (
        "compare-sanitized",
        "compare",
        true,
        &["-O2", "-DALONE", "-pthread"],
    ),
    (
        "compare-harness",
        "compare",
        false,
        &[
            "-O2",
            "-DALONE",
            "-DHARNESS",
            "-fsanitize=fuzzer",
            "-pthread",
        ],
    ),
    (
        "compare-late",
        "compare",
        false,
        &["-O2", "-DALONE", "-pthread"],
    ),
    ("compare-many", "compare-many", false, &[]),
    ("contract-cmp", "contract", false, &[]),
    (
        "contract-harness-cmp",
        "contract",
        false,
        &["-DHARNESS", "-fsanitize=fuzzer"],
    ),
    (
        "hostile-log",
        "hostile-log",
        false,
        &["-O2", "-fsanitize=fuzzer", "-pthread"],
    ),
    ("fields-cmp", "fields", false, &["-O2", "-fsanitize=fuzzer"]),
    ("alternates-cmp", "alternates", false, &[]),
    ("planted-cmp", "planted-signal", false, &[]),
    (
        "planted-harness-cmp",
        "planted-harness",
        false,
        &["-fsanitize=fuzzer"],
    ),
    (
        "hostile-names-cmp",
        "hostile-names",
        false,
        &["-fdebug-compilation-dir=/src/\x1b[31m\r\u{202e}"],
    ),
];

/// @brief The roadblocks of `targets/`. They are built with the optimizer, as a
/// program that somebody fuzzes is, and without a sanitizer. A static program
/// starts sooner, and a gate starts them more than a million times.
///
/// Each one is built twice. The one with `-cmp` at the end of its name can tell what
/// it compares.
const ROADBLOCKS: [&str; 11] = [
    "magic-bytes",
    "two-halves",
    "whole-word",
    "magic-32",
    "magic-64",
    "long-block",
    "string",
    "many-cases",
    "decimal",
    "checksum",
    "checksum-word",
];

/// @brief The harness of `targets/`, and whether it has AddressSanitizer: its
/// bug is only seen with it.
const HARNESSES: [(&str, bool); 2] = [("echo-records", false), ("echo-records-asan", true)];

/// @brief The planted bugs of `targets/bugs`, and whether they are built with
/// UndefinedBehaviorSanitizer and not with AddressSanitizer.
const BUGS: [(&str, bool); 10] = [
    ("stack-write", false),
    ("heap-write", false),
    ("heap-read", false),
    ("use-after-free", false),
    ("double-free", false),
    ("null-dereference", false),
    ("division-by-zero", false),
    ("signed-overflow", true),
    ("recursion", false),
    ("neighbours", false),
];

/// @brief Flags that the runtime has to accept without a warning, with both
/// sanitizers watching it.
const CHECKED_RUNTIME: [&str; 10] = [
    "-std=c11",
    "-Wall",
    "-Wextra",
    "-Wconversion",
    "-Werror",
    "-g",
    "-O1",
    "-fPIC",
    "-fsanitize=address,undefined",
    "-fno-sanitize-recover=all",
];

/// @brief The user of a build never interrupts one compiler alone.
struct Never;

impl StopSignal for Never {
    fn is_requested(&self) -> bool {
        false
    }
}

/// @brief Programs that take the place of the symbolizer: the name of each one,
/// and its text.
const SYMBOLIZERS: [(&str, &str); 3] = [
    // It answers every question with its environment as the name.
    (
        "symbolizer-environment",
        "all=$(export -p | tr '\\n' ' ')\n\
         while read -r address; do printf '%s\\n[%s]\\na.c:1:1\\n\\n' \"$address\" \"$all\"; done",
    ),
    ("symbolizer-hangs", "while :; do :; done"),
    ("symbolizer-fails", "echo wrong >&2; exit 1"),
];

/// @brief Programs called `clang` for the tests of `doctor`: the directory of
/// each one, and its text.
const COMPILERS: [(&str, &str); 2] = [
    (
        "clang-hostile",
        "printf '\\033[31mclang\\r\\342\\200\\256 99\\n'",
    ),
    ("clang-broken", "echo not this line; exit 7"),
];

/// @brief Compiles the programs with the comparison log.
///
/// @param clang The compiler.
///
/// @param runtime The directory of the runtime.
///
/// @param sources The directory of the programs.
///
/// @param output Where the programs go.
fn compared(clang: &OsString, runtime: &Path, sources: &Path, output: &Path) {
    let joined = |start: &str| {
        let mut word = OsString::from(start);
        word.push(output);
        word
    };
    for (name, source, sanitized, flags) in COMPARED {
        let common = ["-std=gnu17", "-Wall", "-Wextra", "-Werror", "-I"];
        let mut args: Vec<OsString> = common.map(OsString::from).to_vec();
        args.push(runtime.into());
        args.push(sources.join(source).with_extension("c").into());
        args.extend(flags.iter().map(|flag| match *flag {
            "-L." => joined("-L"),
            flag => flag.into(),
        }));
        args.extend([joined("-Wl,-rpath,"), "-o".into(), output.join(name).into()]);
        instrumented(&CcOptions {
            compiler: clang.clone(),
            asan: sanitized,
            ubsan: sanitized,
            cmp: true,
            ..CcOptions::new(Language::C, args)
        });
    }
    // C++, where the names of the functions are the same.
    let mut args: Vec<OsString> = ["-x", "c++", "-O2", "-DALONE", "-pthread"]
        .map(OsString::from)
        .to_vec();
    args.push(sources.join("compare.c").into());
    args.extend(["-o".into(), output.join("compare-cxx").into()]);
    instrumented(&CcOptions {
        compiler: clang.clone(),
        cmp: true,
        ..CcOptions::new(Language::Cxx, args)
    });
}

/// @brief Compiles the planted bugs as a user would do it, each in three ways.
///
/// `<name>` is the usual one, `<name>-nodebug` has no debug information, and the third
/// one has the runtime of the sanitizer in another place: `<name>-shared` takes the one
/// of AddressSanitizer from a library, and `<name>-static` is a static program, which
/// AddressSanitizer does not support.
///
/// @param clang The compiler.
///
/// @param output Where the programs go.
fn bugs(clang: &OsString, output: &Path) {
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../targets/bugs");
    println!("cargo::rerun-if-changed={}", directory.display());
    let runtimes = Command::new(clang)
        .arg("-print-runtime-dir")
        .output()
        .expect("the compiler ran a moment ago");
    let runtimes = String::from_utf8_lossy(&runtimes.stdout);
    let rpath = format!("-Wl,-rpath,{}", runtimes.trim());
    for (name, ubsan) in BUGS {
        let elsewhere: (&str, &[&str]) = if ubsan {
            ("-static", &["-static"])
        } else {
            ("-shared", &["-shared-libasan", &rpath])
        };
        for (suffix, more) in [("", &[][..]), ("-nodebug", &["-g0"]), elsewhere] {
            let flags = ["-std=gnu17", "-O2", "-Wall", "-Wextra", "-Werror"];
            let mut args: Vec<OsString> = flags.map(OsString::from).to_vec();
            args.extend(more.iter().map(OsString::from));
            args.push(directory.join(name).with_extension("c").into());
            args.extend([
                "-o".into(),
                output.join(format!("bug-{name}{suffix}")).into(),
            ]);
            instrumented(&CcOptions {
                compiler: clang.clone(),
                asan: !ubsan,
                ubsan,
                ..CcOptions::new(Language::C, args)
            });
        }
    }
}

/// @brief Compiles the harness of `targets/`, without a sanitizer and with one.
///
/// @param clang The compiler.
///
/// @param output Where the programs go.
fn harnesses(clang: &OsString, output: &Path) {
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../targets/harnesses");
    println!("cargo::rerun-if-changed={}", directory.display());
    for (name, asan) in HARNESSES {
        let flags = ["-std=c11", "-O2", "-Wall", "-Wextra", "-Werror"];
        let mut args: Vec<OsString> = flags.map(OsString::from).to_vec();
        args.push(directory.join("echo-records.c").into());
        args.extend(["-o".into(), output.join(name).into()]);
        instrumented(&CcOptions {
            compiler: clang.clone(),
            asan,
            driver: true,
            ..CcOptions::new(Language::C, args)
        });
    }
}

fn main() {
    let sources = Path::new(env!("CARGO_MANIFEST_DIR")).join("../programs");
    println!("cargo::rerun-if-changed={}", sources.display());
    println!("cargo::rerun-if-env-changed=CC");
    let output = PathBuf::from(env::var_os("OUT_DIR").expect("cargo sets OUT_DIR"));
    let clang = compiler();
    let runtime =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../crates/splicefuzz-proto/runtime");
    println!("cargo::rerun-if-changed={}", runtime.display());

    for (name, source, flags) in PROGRAMS {
        let mut command = Command::new(&clang);
        command
            .args(COMMON)
            .args(flags)
            .arg("-I")
            .arg(&runtime)
            .arg(sources.join(source).with_extension("c"))
            .arg("-o")
            .arg(output.join(name));
        let status = command.status().expect("the compiler ran a moment ago");
        assert!(status.success(), "{} failed on {source}.c", clang.display());
    }

    for (name, source, asan, ubsan, flags) in INSTRUMENTED {
        // Without `-g`, so that the line tables are those of the wrapper.
        let common = COMMON.into_iter().filter(|flag| *flag != "-g");
        let mut args: Vec<OsString> = common.map(OsString::from).collect();
        args.push("-I".into());
        args.push(runtime.clone().into());
        args.push(sources.join(source).with_extension("c").into());
        args.extend(flags.iter().map(|flag| match *flag {
            "-L." => {
                let mut search = OsString::from("-L");
                search.push(&output);
                search
            }
            flag => flag.into(),
        }));
        let mut rpath = OsString::from("-Wl,-rpath,");
        rpath.push(&output);
        args.extend([rpath, "-o".into(), output.join(name).into()]);
        instrumented(&CcOptions {
            compiler: clang.clone(),
            asan,
            ubsan,
            ..CcOptions::new(Language::C, args)
        });
    }
    compared(&clang, &runtime, &sources, &output);
    // The same source as C++, which has constructors of another kind.
    let mut args: Vec<OsString> = ["-x", "c++", "-Wall", "-Wextra", "-Werror"]
        .map(OsString::from)
        .to_vec();
    args.push(sources.join("session-main.c").into());
    args.extend(["-o".into(), output.join("session-main-cxx").into()]);
    instrumented(&CcOptions {
        compiler: clang.clone(),
        ..CcOptions::new(Language::Cxx, args)
    });

    let roadblocks = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../targets/roadblocks");
    println!("cargo::rerun-if-changed={}", roadblocks.display());
    for (name, cmp) in ROADBLOCKS
        .into_iter()
        .flat_map(|name| [(name, false), (name, true)])
    {
        let flags = ["-std=c11", "-O2", "-static", "-Wall", "-Wextra", "-Werror"];
        let mut args: Vec<OsString> = flags.map(OsString::from).to_vec();
        args.push(roadblocks.join(name).with_extension("c").into());
        let program = format!("{name}{}", if cmp { "-cmp" } else { "" });
        args.extend(["-o".into(), output.join(program).into()]);
        instrumented(&CcOptions {
            compiler: clang.clone(),
            cmp,
            ..CcOptions::new(Language::C, args)
        });
    }
    harnesses(&clang, &output);
    bugs(&clang, &output);
    checked_runtime(&clang, &runtime, sources.as_path(), &output);
    checked_log(&clang, &runtime, sources.as_path(), &output);

    // Two files that are not programs, and the scripts. They are written here
    // and not by the tests, because a file that a process has open for writing
    // cannot be executed, and the tests of one process start others all the
    // time.
    for (name, mode) in [("not-a-program", 0o755), ("not-executable", 0o644)] {
        let path = output.join(name);
        fs::write(&path, "exit 0\n").expect("OUT_DIR is writable");
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).expect("the file is ours");
    }
    for (directory, text) in COMPILERS {
        let directory = output.join(directory);
        fs::create_dir_all(&directory).expect("OUT_DIR is writable");
        script(&directory.join("clang"), text);
    }
    for (name, text) in SYMBOLIZERS {
        script(&output.join(name), text);
    }

    println!("cargo::rustc-env=SPLICEFUZZ_PROGRAMS={}", output.display());
    let symbolizer = Command::new(&clang)
        .arg("-print-prog-name=llvm-symbolizer")
        .output()
        .expect("the compiler ran a moment ago");
    println!(
        "cargo::rustc-env=SPLICEFUZZ_SYMBOLIZER={}",
        String::from_utf8_lossy(&symbolizer.stdout).trim()
    );
}

/// @brief Writes a program for the shell.
///
/// @param path Where it goes.
///
/// @param text Its lines.
fn script(path: &Path, text: &str) {
    fs::write(path, format!("#!/bin/sh\n{text}\n")).expect("OUT_DIR is writable");
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).expect("the file is ours");
}

/// @brief Builds a program as `splicefuzz cc` does.
///
/// @param options The compiler, its arguments and the sanitizers.
fn instrumented(options: &CcOptions) {
    let code = splicefuzz::cc(options, &Never).expect("the compiler ran a moment ago");
    assert_eq!(code, 0, "splicefuzz cc failed: {:?}", options.args);
}

/// @brief Compiles the runtime with strict warnings: as the wrapper does it, and
/// with sanitizers of its own. The second one is linked with two programs.
///
/// @param clang The compiler.
///
/// @param runtime The directory of the runtime.
///
/// @param sources The directory of the programs.
///
/// @param output Where the programs go.
fn checked_runtime(clang: &OsStr, runtime: &Path, sources: &Path, output: &Path) {
    let run = |command: &mut Command| {
        let status = command.status().expect("the compiler ran a moment ago");
        assert!(status.success(), "{command:?} failed");
    };
    let mut objects = Vec::new();
    for file in SOURCES.into_iter().chain([DRIVER]) {
        let object = Path::new(file.name).with_extension("o");
        let checked = output.join(format!("checked-{}", object.display()));
        run(Command::new(clang)
            .args(CHECKED_RUNTIME)
            .arg("-c")
            .arg(runtime.join(file.name))
            .arg("-o")
            .arg(&checked));
        run(Command::new(clang)
            .args(OPTIONS)
            .args(["-Wall", "-Wextra", "-Wconversion", "-Werror", "-c"])
            .arg(runtime.join(file.name))
            .arg("-o")
            .arg(output.join(object)));
        objects.push(checked);
    }
    let coverage = &["-fsanitize-coverage=trace-pc-guard,pc-table"][..];
    for (name, source, flags, objects) in [
        ("coverage-checked", "coverage", coverage, &objects[..2]),
        ("runtime-callbacks", "runtime-callbacks", &[], &objects[..2]),
        (
            "session-main-checked",
            "session-main",
            coverage,
            &objects[..2],
        ),
        ("harness-checked", "harness", coverage, &objects[..]),
    ] {
        // The program is linked before the runtime: `runtime-callbacks` needs
        // its constructor to be the first.
        run(Command::new(clang)
            .args(COMMON)
            .args(flags)
            .args(ASAN)
            .args(UBSAN)
            .arg("-I")
            .arg(runtime)
            .arg(sources.join(source).with_extension("c"))
            .args(objects)
            .arg("-o")
            .arg(output.join(name)));
    }
}

/// @brief Compiles the runtime with the comparison log, with strict warnings and with
/// sanitizers of its own, and links it with a program. The log is also compiled as
/// the wrapper does it, for the test that looks at what it needs.
///
/// @param clang The compiler.
///
/// @param runtime The directory of the runtime.
///
/// @param sources The directory of the programs.
///
/// @param output Where the programs go.
fn checked_log(clang: &OsStr, runtime: &Path, sources: &Path, output: &Path) {
    let run = |command: &mut Command| {
        let status = command.status().expect("the compiler ran a moment ago");
        assert!(status.success(), "{command:?} failed");
    };
    let object = |options: &[&str], source: &str, name: String| {
        let object = output.join(name);
        run(Command::new(clang)
            .args(options)
            .args(["-Wall", "-Wextra", "-Wconversion", "-Werror", "-c"])
            .arg(LOG_OPTION)
            .arg(runtime.join(source))
            .arg("-o")
            .arg(&object));
        object
    };
    object(OPTIONS, LOG.name, "splicefuzz-log.o".into());
    let checked = [LOG].into_iter().chain(SOURCES).map(|file| {
        let name = format!("checked-log-{}.o", file.name);
        object(&CHECKED_RUNTIME, file.name, name)
    });
    let checked: Vec<PathBuf> = checked.collect();
    let replaced = WRAPPED
        .into_iter()
        .flat_map(|name| [format!("-fno-builtin-{name}"), format!("-Wl,--wrap={name}")]);
    run(Command::new(clang)
        .args(["-std=gnu17", "-O2", "-g", "-DALONE", "-pthread"])
        .arg("-fsanitize-coverage=trace-pc-guard,pc-table,trace-cmp")
        .args(replaced)
        .args(ASAN)
        .args(UBSAN)
        .arg(sources.join("compare.c"))
        .args(checked)
        .arg("-o")
        .arg(output.join("compare-checked")));
}

/// @brief Finds the compiler, and stops with an explanation if it is not clang.
///
/// @return The command.
fn compiler() -> OsString {
    let command = env::var_os("CC").unwrap_or_else(|| "clang".into());
    let version = Command::new(&command).arg("--version").output();
    let clang = version.is_ok_and(|output| output.stdout.windows(5).any(|word| word == b"clang"));
    assert!(
        clang,
        "the test programs need clang, and `{}` is not: run this through ./dev.sh, \
         or set CC to a clang with its sanitizer runtime",
        AsRef::<OsStr>::as_ref(&command).display()
    );
    command
}
