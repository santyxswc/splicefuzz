/*
 * @file error.rs
 * @brief Why a text is not the record of a lineage.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

//! @brief Why a text is not the record of a lineage.

use core::fmt;

/// @brief Why a text is not the record of a lineage.
///
/// The error holds no text of the record, so it is safe to print.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodeError {
    /// @brief The record is longer than
    /// [`Limits::max_record_len`](super::Limits::max_record_len). Nothing of it
    /// was read.
    RecordTooLong {
        /// @brief Its length.
        len: usize,
        /// @brief The limit.
        maximum: usize,
    },
    /// @brief A line is not what the grammar has in its place.
    Line {
        /// @brief The line, counted from 1.
        line: usize,
        /// @brief What is wrong with it.
        error: LineError,
    },
}

/// @brief What is wrong with a line of a record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LineError {
    /// @brief It is longer than
    /// [`Limits::max_line_len`](super::Limits::max_line_len).
    TooLong {
        /// @brief The limit.
        maximum: usize,
    },
    /// @brief It has one operation more than
    /// [`Limits::max_operations`](super::Limits::max_operations).
    TooManyOperations {
        /// @brief The limit.
        maximum: usize,
    },
    /// @brief The record ends before this line, which it needs.
    Missing,
    /// @brief The record ends in the middle of the line, without a line feed.
    Unterminated,
    /// @brief It has a byte that is not printable ASCII, such as a carriage
    /// return or a tab.
    InvalidByte {
        /// @brief The byte.
        byte: u8,
    },
    /// @brief It is empty, or a space is at its start, at its end or next to
    /// another one.
    Spacing,
    /// @brief It is the first one and does not say that this is a record.
    NotARecord,
    /// @brief It is the first one and has a version that this code does not
    /// read.
    UnknownVersion,
    /// @brief It is the second one and is neither `seed` nor `parent`.
    UnknownOrigin,
    /// @brief It starts with a word that is not an operation.
    UnknownOperation,
    /// @brief It ends before one of its fields.
    MissingField {
        /// @brief The first field that is missing.
        field: Field,
    },
    /// @brief It has more fields than it should.
    ExtraField,
    /// @brief A field does not have its form. For a number that is decimal
    /// without leading zeros, for a byte two lower-case hexadecimal digits, for
    /// carried bytes the digits of each one without a space, for a delta a sign and a number, and for a layout one of its words.
    Malformed {
        /// @brief The field.
        field: Field,
    },
    /// @brief A field has its form and a value that it does not admit.
    OutOfRange {
        /// @brief The field.
        field: Field,
    },
    /// @brief It follows the record of a seed, which has no operations.
    AfterSeed,
}

/// @brief A field of a line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Field {
    /// @brief The number of the parent.
    Parent,
    /// @brief Where the operation acts.
    Offset,
    /// @brief Where the bytes are copied from.
    Source,
    /// @brief The length of a range.
    Length,
    /// @brief The position of a bit.
    Bit,
    /// @brief The mask of an exclusive or.
    Mask,
    /// @brief The byte or the integer that is written.
    Value,
    /// @brief The width of an integer and the order of its bytes.
    Layout,
    /// @brief What is added to an integer.
    Delta,
    /// @brief The bytes that an operation carries.
    Bytes,
}

impl fmt::Display for Field {
    /// @brief Writes the name of the field.
    ///
    /// @param f Destination.
    ///
    /// @return The result of writing.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Parent => "parent",
            Self::Offset => "offset",
            Self::Source => "source",
            Self::Length => "length",
            Self::Bit => "bit",
            Self::Mask => "mask",
            Self::Value => "value",
            Self::Layout => "layout",
            Self::Delta => "delta",
            Self::Bytes => "bytes",
        })
    }
}

impl fmt::Display for LineError {
    /// @brief Writes what is wrong, without the number of the line.
    ///
    /// @param f Destination.
    ///
    /// @return The result of writing.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLong { maximum } => write!(f, "longer than the limit of {maximum} bytes"),
            Self::TooManyOperations { maximum } => {
                write!(f, "more operations than the limit of {maximum}")
            }
            Self::Missing => f.write_str("the record ends before it"),
            Self::Unterminated => f.write_str("no line feed at its end"),
            Self::InvalidByte { byte } => write!(f, "byte 0x{byte:02x} is not allowed"),
            Self::Spacing => f.write_str("empty, or with a space too many"),
            Self::NotARecord => f.write_str("not the start of a lineage record"),
            Self::UnknownVersion => f.write_str("unknown version of the record"),
            Self::UnknownOrigin => f.write_str("neither `seed` nor `parent`"),
            Self::UnknownOperation => f.write_str("unknown operation"),
            Self::MissingField { field } => write!(f, "no {field}"),
            Self::ExtraField => f.write_str("more fields than it should have"),
            Self::Malformed { field } => write!(f, "malformed {field}"),
            Self::OutOfRange { field } => write!(f, "{field} out of range"),
            Self::AfterSeed => f.write_str("a seed has nothing after it"),
        }
    }
}

impl core::error::Error for LineError {}

impl fmt::Display for DecodeError {
    /// @brief Writes the reason as one line.
    ///
    /// @param f Destination.
    ///
    /// @return The result of writing.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RecordTooLong { len, maximum } => write!(
                f,
                "a record of {len} bytes is longer than the limit of {maximum}"
            ),
            Self::Line { line, error } => write!(f, "line {line}: {error}"),
        }
    }
}

impl core::error::Error for DecodeError {}
