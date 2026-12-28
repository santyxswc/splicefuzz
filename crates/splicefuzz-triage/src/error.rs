/*
 * @file error.rs
 * @brief Why a text could not be read as a report.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

//! @brief Why a text could not be read as a report.

use core::fmt;

/// @brief Why a text could not be read as a report.
///
/// The error holds no text of the target, so it is safe to print.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseError {
    /// @brief The text has no report of the sanitizer that was asked for.
    ///
    /// Reports of other sanitizers do not count, nor do the messages that a
    /// sanitizer writes when it cannot start.
    NoReport,
    /// @brief The header announces a value and does not give a valid one.
    MalformedHeader {
        /// @brief Which value.
        part: HeaderPart,
    },
    /// @brief The report cannot be read inside a limit.
    ///
    /// Only the limits of [`LimitKind`] are reported this way.
    LimitExceeded {
        /// @brief Which limit.
        limit: LimitKind,
        /// @brief Its value.
        maximum: usize,
    },
    /// @brief A frame of the error stack is not valid.
    ///
    /// That stack identifies the bug, so a hole in it is not hidden. In the
    /// other stacks such a frame is skipped and counted.
    MalformedFrame {
        /// @brief Line of the text, counted from 1.
        line: usize,
    },
}

/// @brief A part of the header of a report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeaderPart {
    /// @brief The number of the process.
    ProcessId,
    /// @brief The kind of error.
    Kind,
    /// @brief The address that was accessed or freed.
    Address,
    /// @brief The program counter.
    ProgramCounter,
    /// @brief The base pointer.
    BasePointer,
    /// @brief The stack pointer.
    StackPointer,
    /// @brief The number of the thread.
    Thread,
    /// @brief The size of the access.
    AccessSize,
    /// @brief The line or the column of the error in the source code.
    Place,
}

/// @brief A limit that stops the parser.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LimitKind {
    /// @brief [`Limits::max_report_len`](crate::Limits::max_report_len), when
    /// the header does not fit.
    ReportLength,
    /// @brief [`Limits::max_line_len`](crate::Limits::max_line_len), for the
    /// header or for a frame of the error stack.
    LineLength,
}

impl fmt::Display for HeaderPart {
    /// @brief Writes the name of the part.
    ///
    /// @param f Destination.
    ///
    /// @return The result of writing.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::ProcessId => "process number",
            Self::Kind => "kind of error",
            Self::Address => "address",
            Self::ProgramCounter => "program counter",
            Self::BasePointer => "base pointer",
            Self::StackPointer => "stack pointer",
            Self::Thread => "thread number",
            Self::AccessSize => "access size",
            Self::Place => "place in the source code",
        })
    }
}

impl fmt::Display for LimitKind {
    /// @brief Writes what is too long.
    ///
    /// @param f Destination.
    ///
    /// @return The result of writing.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::ReportLength => "report",
            Self::LineLength => "line",
        })
    }
}

impl fmt::Display for ParseError {
    /// @brief Writes the reason as one line.
    ///
    /// @param f Destination.
    ///
    /// @return The result of writing.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoReport => f.write_str("no report of the sanitizer found"),
            Self::MalformedHeader { part } => {
                write!(f, "the header of the report has no valid {part}")
            }
            Self::LimitExceeded { limit, maximum } => {
                write!(f, "a {limit} is longer than the limit of {maximum} bytes")
            }
            Self::MalformedFrame { line } => {
                write!(f, "line {line}: malformed frame in the error stack")
            }
        }
    }
}

impl core::error::Error for ParseError {}
