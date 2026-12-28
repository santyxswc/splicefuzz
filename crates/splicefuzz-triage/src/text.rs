/*
 * @file text.rs
 * @brief Bytes of a report that can only be displayed escaped.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

//! @brief Bytes of a report that can only be displayed escaped.

use alloc::vec::Vec;
use core::fmt;

use splicefuzz_core::Escaped;

/// @brief A name, a path or a line that the target wrote.
///
/// The bytes are kept as they came and need not be UTF-8. `Display` and
/// `Debug` escape them with [`Escaped`], so what they write is always printable
/// ASCII. The original bytes are reached only by asking for them.
///
/// Two texts are equal if the bytes and the number of missing bytes are.
///
/// @see [`Text::as_bytes`]
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Text {
    /// @brief The bytes that were kept.
    bytes: Vec<u8>,
    /// @brief How many bytes were cut from the end.
    omitted: usize,
}

impl Text {
    /// @brief Copies the first bytes of a piece of a report.
    ///
    /// @param bytes The piece.
    ///
    /// @param max How many bytes are kept at most.
    ///
    /// @return The text, which knows how many bytes are missing.
    pub(crate) fn new(bytes: &[u8], max: usize) -> Self {
        let (kept, rest) = bytes.split_at_checked(max).unwrap_or((bytes, &[]));
        Self {
            bytes: kept.to_vec(),
            omitted: rest.len(),
        }
    }

    /// @brief Copies the text with a lower limit.
    ///
    /// @param max How many bytes are kept at most.
    ///
    /// @return The text, which knows how many bytes are missing in all.
    pub(crate) fn shorter(&self, max: usize) -> Self {
        let mut text = Self::new(&self.bytes, max);
        text.omitted = text.omitted.saturating_add(self.omitted);
        text
    }

    /// @brief Gives the bytes as the target wrote them.
    ///
    /// @return The bytes that were kept.
    ///
    /// @warning They can hold anything, escape sequences included. Never write
    /// them to a terminal.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// @brief Tells how many bytes are missing because of
    /// [`Limits::max_name_len`](crate::Limits::max_name_len).
    ///
    /// @return Zero if the text is complete.
    #[must_use]
    pub fn omitted(&self) -> usize {
        self.omitted
    }
}

impl fmt::Display for Text {
    /// @brief Writes the escaped bytes, and a marker if some are missing.
    ///
    /// The marker starts with `\[`, as the one of [`Escaped::truncated`]:
    /// escaping never produces it, so the target cannot write one.
    ///
    /// @param f Destination.
    ///
    /// @return The result of writing.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", Escaped::new(&self.bytes))?;
        match self.omitted {
            0 => Ok(()),
            1 => f.write_str("\\[1 byte omitted]"),
            omitted => write!(f, "\\[{omitted} bytes omitted]"),
        }
    }
}

impl fmt::Debug for Text {
    /// @brief Writes the same as `Display` inside `Text(...)`.
    ///
    /// @param f Destination.
    ///
    /// @return The result of writing.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Text({self})")
    }
}
