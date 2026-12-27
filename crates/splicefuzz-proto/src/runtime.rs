/*
 * @file runtime.rs
 * @brief The source of the runtime that is linked into the target.
 * @author Santiago Caicedo
 * @date 2026-12-26
 * @since 0.3.0
 * @copyright Apache-2.0
 */

//! @brief The source of the runtime that is linked into the target.
//!
//! `splicefuzz cc` writes the files to one directory and compiles the sources
//! with the compiler of the target (ADR 0006). They travel inside the program,
//! so there is no file to install.

/// @brief A file of the runtime.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct File {
    /// @brief Its name. The files include each other by it.
    pub name: &'static str,
    /// @brief Its contents.
    pub text: &'static str,
}

/// @brief What the sources include. The first one is the output of
/// [`c_header`](crate::c_header()).
pub const HEADERS: [File; 2] = [
    File {
        name: "splicefuzz-protocol.h",
        text: include_str!("../runtime/splicefuzz-protocol.h"),
    },
    File {
        name: "splicefuzz-runtime.h",
        text: include_str!("../runtime/splicefuzz-runtime.h"),
    },
];

/// @brief The sources that every program needs: C11, without heap and without
/// stdio. The one with the forkserver is the last one, and has to be linked
/// after everything else, because its constructor should be the last to run.
pub const SOURCES: [File; 2] = [
    File {
        name: "splicefuzz-runtime.c",
        text: include_str!("../runtime/splicefuzz-runtime.c"),
    },
    File {
        name: "splicefuzz-server.c",
        text: include_str!("../runtime/splicefuzz-server.c"),
    },
];

/// @brief The source with the `main` of a program that only has
/// `LLVMFuzzerTestOneInput`. It is linked only if it is asked for.
pub const DRIVER: File = File {
    name: "splicefuzz-driver.c",
    text: include_str!("../runtime/splicefuzz-driver.c"),
};

/// @brief What the compiler needs to build the code, besides the options that
/// choose the machine.
pub const OPTIONS: &[&str] = &["-x", "c", "-std=c11", "-O2", "-fPIC"];
