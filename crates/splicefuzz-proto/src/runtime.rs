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
//! `splicefuzz cc` writes both files to one directory and compiles the first
//! with the compiler of the target (ADR 0006). They travel inside the program,
//! so there is no file to install.

/// @brief Name of the file with the code.
pub const SOURCE_NAME: &str = "splicefuzz-runtime.c";

/// @brief The code: C11, without heap and without stdio.
pub const SOURCE: &str = include_str!("../runtime/splicefuzz-runtime.c");

/// @brief Name of the header that the code includes.
pub const HEADER_NAME: &str = "splicefuzz-protocol.h";

/// @brief The header. It is the output of [`c_header`](crate::c_header()).
pub const HEADER: &str = include_str!("../runtime/splicefuzz-protocol.h");

/// @brief What the compiler needs to build the code, besides the options that
/// choose the machine.
pub const OPTIONS: &[&str] = &["-x", "c", "-std=c11", "-O2", "-fPIC"];
