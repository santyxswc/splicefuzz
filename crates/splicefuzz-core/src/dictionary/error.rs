/*
 * @file error.rs
 * @brief Why a text is not a dictionary.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.5.0
 * @copyright Apache-2.0
 */

//! @brief Why a text is not a dictionary.

use core::fmt;

/// @brief Why a text is not a dictionary.
///
/// The error holds no text of the file, so it is safe to print.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DictionaryError {
    /// @brief The text is longer than
    /// [`DictionaryLimits::max_text_len`](super::DictionaryLimits::max_text_len).
    /// Nothing of it was read.
    TextTooLong {
        /// @brief Its length.
        len: usize,
        /// @brief The limit.
        maximum: usize,
    },
    /// @brief A line is neither blank, nor a comment, nor an entry.
    Line {
        /// @brief The line, counted from 1.
        line: usize,
        /// @brief What is wrong with it.
        error: EntryError,
    },
}

/// @brief What is wrong with a line of a dictionary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryError {
    /// @brief It has one entry more than
    /// [`DictionaryLimits::max_tokens`](super::DictionaryLimits::max_tokens).
    TooManyTokens {
        /// @brief The limit.
        maximum: usize,
    },
    /// @brief Its token has more bytes than
    /// [`DictionaryLimits::max_token_len`](super::DictionaryLimits::max_token_len).
    TokenTooLong {
        /// @brief The limit.
        maximum: usize,
    },
    /// @brief There is nothing between its quotes.
    EmptyToken,
    /// @brief What is before the value is not a name and an `=`.
    Name,
    /// @brief What follows the `@` of the name is not a number of 32 bits.
    Level,
    /// @brief It has no value in quotes where there should be one.
    NoValue,
    /// @brief The value has no quote at its end.
    Unterminated,
    /// @brief Something other than blanks follows the value.
    AfterValue,
    /// @brief A backslash in the value is not the start of `\\`, `\"` or `\xNN`.
    Escape,
    /// @brief The value has a byte that is not printable ASCII and is not
    /// escaped.
    InvalidByte {
        /// @brief The byte.
        byte: u8,
    },
}

impl fmt::Display for EntryError {
    /// @brief Writes what is wrong, without the number of the line.
    ///
    /// @param f Destination.
    ///
    /// @return The result of writing.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooManyTokens { maximum } => write!(f, "more tokens than the limit of {maximum}"),
            Self::TokenTooLong { maximum } => {
                write!(f, "a token longer than the limit of {maximum} bytes")
            }
            Self::EmptyToken => f.write_str("an empty token"),
            Self::Name => f.write_str("malformed name, or no `=` after it"),
            Self::Level => f.write_str("the level after the `@` is not a number of 32 bits"),
            Self::NoValue => f.write_str("no value in quotes"),
            Self::Unterminated => f.write_str("no quote at the end of the value"),
            Self::AfterValue => f.write_str("something follows the value"),
            Self::Escape => {
                f.write_str("a backslash that is not the start of `\\\\`, `\\\"` or `\\xNN`")
            }
            Self::InvalidByte { byte } => {
                write!(f, "byte 0x{byte:02x} has to be written as \\x{byte:02x}")
            }
        }
    }
}

impl core::error::Error for EntryError {}

impl fmt::Display for DictionaryError {
    /// @brief Writes the reason as one line.
    ///
    /// @param f Destination.
    ///
    /// @return The result of writing.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TextTooLong { len, maximum } => write!(
                f,
                "a dictionary of {len} bytes is longer than the limit of {maximum}"
            ),
            Self::Line { line, error } => write!(f, "line {line}: {error}"),
        }
    }
}

impl core::error::Error for DictionaryError {}
