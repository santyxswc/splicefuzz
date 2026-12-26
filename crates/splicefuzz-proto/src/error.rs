/*
 * @file error.rs
 * @brief Why what a target wrote was refused.
 * @author Santiago Caicedo
 * @date 2026-12-26
 * @since 0.3.0
 * @copyright Apache-2.0
 */

//! @brief Why what a target wrote was refused.

use core::error::Error;
use core::fmt;

use crate::layout::{MAX_MODULES, MODULE_PATH_LEN, VERSION};

/// @brief Why the shared memory does not say what it should.
///
/// None of these is a verdict about an input. The messages have only numbers
/// from the target, so they are safe to print.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProtoError {
    /// @brief The bytes end before what they should have.
    Short {
        /// @brief How many there are.
        len: usize,
        /// @brief How many are needed.
        needed: usize,
    },
    /// @brief There is no magic number. The program is not instrumented, or its
    /// runtime did not run, or something wrote over it.
    NoMagic,
    /// @brief The runtime has another version of the layout: the program was
    /// built with another version of `splicefuzz cc`.
    Version {
        /// @brief The version of the program.
        found: u32,
    },
    /// @brief A flag is set that this version does not define.
    UnknownFlags {
        /// @brief All the flags.
        flags: u32,
    },
    /// @brief The program ended before its runtime had seen all the modules
    /// loaded at the start.
    NotFixed,
    /// @brief The runtime is there and the program has no guards: none of its
    /// code was compiled with the instrumentation.
    NoGuards,
    /// @brief The program has more guards than the caller accepts.
    TooManyGuards {
        /// @brief How many it says it has.
        guards: u32,
        /// @brief The limit.
        maximum: u32,
    },
    /// @brief The table is for another number of guards than the greeting.
    OtherGuards {
        /// @brief The number in the table.
        found: u32,
        /// @brief The number that was expected.
        expected: u32,
    },
    /// @brief The runtime says that the table is too small for the guards.
    TableTooSmall,
    /// @brief The table announces more modules than it can have.
    TooManyModules {
        /// @brief How many.
        modules: u32,
    },
    /// @brief The addresses of a module are impossible.
    ModuleRange {
        /// @brief Position of the module, from 0.
        module: usize,
    },
    /// @brief The path of a module is longer than its field, or has a zero.
    ModulePath {
        /// @brief Position of the module, from 0.
        module: usize,
    },
    /// @brief A guard has an address that is in no module.
    NoModule {
        /// @brief Number of the guard.
        guard: u32,
    },
}

impl fmt::Display for ProtoError {
    /// @brief Writes the reason.
    ///
    /// @param f Destination.
    ///
    /// @return The result of writing.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Short { len, needed } => {
                write!(f, "there are {len} bytes, and {needed} are needed")
            }
            Self::NoMagic => f.write_str(
                "the program did not announce itself: it was not linked with `splicefuzz cc`, or \
                 it ended before its runtime started",
            ),
            Self::Version { found } => write!(
                f,
                "the program was built for version {found} of the protocol, and this is version \
                 {VERSION}: build it again with the `splicefuzz cc` of this version"
            ),
            Self::UnknownFlags { flags } => write!(f, "the flags {flags:#x} are not known"),
            Self::NotFixed => {
                f.write_str("the program ended before its runtime had seen all of its modules")
            }
            Self::NoGuards => f.write_str(
                "the program has no instrumented code: only its link used `splicefuzz cc`",
            ),
            Self::TooManyGuards { guards, maximum } => write!(
                f,
                "the program announces {guards} guards, and the maximum is {maximum}"
            ),
            Self::OtherGuards { found, expected } => write!(
                f,
                "the table is for {found} guards, and the program announced {expected}"
            ),
            Self::TableTooSmall => f.write_str("the table is too small for the guards"),
            Self::TooManyModules { modules } => write!(
                f,
                "the table announces {modules} modules, and the maximum is {MAX_MODULES}"
            ),
            Self::ModuleRange { module } => {
                write!(f, "the addresses of module {module} are impossible")
            }
            Self::ModulePath { module } => write!(
                f,
                "the path of module {module} has a zero byte or more than {MODULE_PATH_LEN} bytes"
            ),
            Self::NoModule { guard } => {
                write!(f, "the address of guard {guard} is in no module")
            }
        }
    }
}

impl Error for ProtoError {}
