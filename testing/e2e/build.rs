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
//! repository. The compiler is the one in the variable `CC`, or `clang`.

use std::ffi::{OsStr, OsString};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::{env, fs};

/// @brief Flags of every program. The code runs as it is written, with symbols.
const COMMON: [&str; 6] = ["-std=gnu17", "-O0", "-g", "-Wall", "-Wextra", "-Werror"];

/// @brief Flags for AddressSanitizer.
const ASAN: &[&str] = &["-fsanitize=address", "-fno-omit-frame-pointer"];

/// @brief Flags for UndefinedBehaviorSanitizer, which stops at an error.
const UBSAN: &[&str] = &["-fsanitize=undefined", "-fno-sanitize-recover=all"];

/// @brief The same, as clang builds it by default: it goes on after an error.
const UBSAN_RECOVER: &[&str] = &["-fsanitize=undefined"];

/// @brief Name of each program, its source without extension, and its flags.
const PROGRAMS: [(&str, &str, &[&str]); 28] = [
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
    ("hostile-report", "hostile-report", &[]),
    ("forged-report", "forged-report", &[]),
    ("forged-report-asan", "forged-report", ASAN),
    ("child-report", "child-report", &[]),
    ("contract", "contract", &[]),
    ("planted-overflow", "planted-overflow", ASAN),
    ("planted-signal", "planted-signal", &[]),
    ("hang-and-leave", "hang-and-leave", &[]),
    ("hostile-crash", "hostile-crash", &[]),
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

fn main() {
    let sources = Path::new(env!("CARGO_MANIFEST_DIR")).join("../programs");
    println!("cargo::rerun-if-changed={}", sources.display());
    println!("cargo::rerun-if-env-changed=CC");
    let output = PathBuf::from(env::var_os("OUT_DIR").expect("cargo sets OUT_DIR"));
    let clang = compiler();

    for (name, source, flags) in PROGRAMS {
        let mut command = Command::new(&clang);
        command
            .args(COMMON)
            .args(flags)
            .arg(sources.join(source).with_extension("c"))
            .arg("-o")
            .arg(output.join(name));
        let status = command.status().expect("the compiler ran a moment ago");
        assert!(status.success(), "{} failed on {source}.c", clang.display());
    }

    // Two files that are not programs, and two scripts. They are written here and not by the
    // tests, because a file that a process has open for writing cannot be
    // executed, and the tests of one process start others all the time.
    for (name, mode) in [("not-a-program", 0o755), ("not-executable", 0o644)] {
        let path = output.join(name);
        fs::write(&path, "exit 0\n").expect("OUT_DIR is writable");
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).expect("the file is ours");
    }
    for (directory, text) in COMPILERS {
        let directory = output.join(directory);
        fs::create_dir_all(&directory).expect("OUT_DIR is writable");
        let path = directory.join("clang");
        fs::write(&path, format!("#!/bin/sh\n{text}\n")).expect("OUT_DIR is writable");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).expect("the file is ours");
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
