/*
 * @file lib.rs
 * @brief Crate root: lints, module list and re-exports.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

//! @brief What can be said about a crash without executing anything.
//!
//! The crate reads text that the program under test wrote, and treats it as
//! hostile. It opens no file and starts no process, does not use the standard
//! library, and can be used on its own.
//!
//! * [`parse_asan`]: reads the last AddressSanitizer report of a text. The
//!   last, because what a program prints before it crashes can look like one.
//! * [`parse_ubsan`]: the same for UndefinedBehaviorSanitizer.
//! * [`diagnose`]: joins how a process ended and what it wrote, and [`Cause`] says
//!   what ended it.
//! * [`SignaturePolicy`]: says which crashes are probably the same bug.
//! * [`assess`]: says how bad a kind of error usually is, and its CWE.
//! * [`TriageReport`]: the findings of a target in groups, which [`markdown`] writes
//!   as a page.
//! * [`parse_symbols`]: reads the names that `llvm-symbolizer` gives to
//!   addresses.
//! * [`Limits`]: how much of it is read and kept.
//! * [`Text`]: a name or a path from a report, which can only be displayed
//!   escaped.
//!
//! @example
//!
//! ```
//! use splicefuzz_triage::{ErrorKind, Limits, parse_asan};
//!
//! let text = b"\
//! ==7==ERROR: AddressSanitizer: SEGV on unknown address 0x000000000000 \
//! (pc 0x55d0 bp 0x7ff0 sp 0x7fe0 T0)
//! ==7==The signal is caused by a WRITE memory access.
//! ==7==HINT: address points to the zero page.
//!     #0 0x55d0 in main /src/a.c:4:8
//!
//! SUMMARY: AddressSanitizer: SEGV /src/a.c:4:8 in main
//! ";
//! let report = parse_asan(text, &Limits::default())?;
//! assert_eq!(report.kind, ErrorKind::Segv);
//! // The caller knows which process it ran, and that it wrote one report.
//! assert_eq!((report.pid, report.reports_seen), (7, 1));
//! assert!(report.hints.address_in_zero_page);
//!
//! let frame = &report.error_stack().unwrap().frames[0];
//! assert_eq!(frame.function.as_ref().unwrap().to_string(), "main");
//! assert_eq!(frame.source.as_ref().unwrap().line, 4);
//! # Ok::<(), splicefuzz_triage::ParseError>(())
//! ```

#![no_std]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::unreachable,
    clippy::todo,
    clippy::unimplemented,
    clippy::as_conversions
)]

extern crate alloc;

mod asan;
mod body;
mod class;
mod diagnosis;
mod error;
mod limits;
mod markdown;
mod report;
mod scan;
mod signature;
mod symbols;
mod text;
mod ubsan;

pub use asan::{
    Access, AccessKind, AsanReport, ErrorKind, Frame, Hints, SourceLocation, Stack, StackRole,
    parse_asan,
};
pub use class::{Assessment, CLASS_NOTE, Class, Cwe, assess};
pub use diagnosis::{Cause, Diagnosis, ReportOutcome, SANITIZER_SIGNAL, diagnose};
pub use error::{HeaderPart, LimitKind, ParseError};
pub use limits::Limits;
pub use markdown::{Package, markdown, package_page};
pub use report::{
    Added, Finding, Full, Group, NotReproduced, NotRun, Origin, TriageLimits, TriageReport,
};
pub use signature::{Precision, Signature, SignaturePolicy};
pub use symbols::{Symbol, SymbolsError, parse_symbols};
pub use text::Text;
pub use ubsan::{UbsanKind, UbsanReport, parse_ubsan};

/// @brief Compiles the example of the README with the other examples.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct Readme;
