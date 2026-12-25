/*
 * @file untrusted.rs
 * @brief Escapes bytes that the target controls before they are printed.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

//! @brief Escapes bytes that the target controls before they are printed.

use core::fmt::{self, Write as _};

/// @brief Bytes that the target controls, displayed without their effects.
///
/// Printable ASCII is written as it is, except the backslash, which becomes
/// `\\`. Every other byte becomes `\xNN` in lower-case hexadecimal. No control
/// character and no escape sequence reaches the terminal, and neither does any
/// character outside ASCII, among them the ones that reverse the direction of
/// the text.
///
/// Two different inputs never look the same, so the original bytes can be read
/// back from what is displayed.
///
/// @note Width and alignment of the format string are ignored.
///
/// @example
///
/// ```
/// use splicefuzz_core::Escaped;
///
/// let name = Escaped::new(b"a\\b\x1b[31m\n\xff");
/// assert_eq!(name.to_string(), r"a\\b\x1b[31m\x0a\xff");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Escaped<'a> {
    /// @brief The bytes that are displayed.
    bytes: &'a [u8],
    /// @brief Whether a line feed stays as it is.
    multiline: bool,
    /// @brief How many bytes were cut from the end.
    omitted: usize,
}

impl<'a> Escaped<'a> {
    /// @brief Displays bytes inside a line.
    ///
    /// @param bytes Any bytes.
    ///
    /// @return The wrapper. A line feed is displayed as `\x0a`.
    #[must_use]
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self {
            bytes,
            multiline: false,
            omitted: 0,
        }
    }

    /// @brief Displays bytes that form several lines, such as a report.
    ///
    /// @param bytes Any bytes.
    ///
    /// @return The wrapper. A line feed is the only control character that it
    /// keeps.
    ///
    /// @warning The target decides where lines begin, so it can write a line
    /// that looks like one of the program that prints it.
    ///
    /// @example
    ///
    /// ```
    /// use splicefuzz_core::Escaped;
    ///
    /// assert_eq!(Escaped::multiline(b"a\r\nb").to_string(), "a\\x0d\nb");
    /// ```
    #[must_use]
    pub const fn multiline(bytes: &'a [u8]) -> Self {
        Self {
            bytes,
            multiline: true,
            omitted: 0,
        }
    }

    /// @brief Displays the first bytes inside a line and says how many are
    /// missing.
    ///
    /// The marker starts with `\[`, which escaping never produces: the target
    /// cannot write one of its own.
    ///
    /// @param bytes Any bytes.
    ///
    /// @param max How many of them are displayed at most. Each one takes up to
    /// four characters.
    ///
    /// @return The wrapper. There is no marker if nothing was cut.
    ///
    /// @example
    ///
    /// ```
    /// use splicefuzz_core::Escaped;
    ///
    /// assert_eq!(Escaped::truncated(b"abcdef", 2).to_string(), r"ab\[4 bytes omitted]");
    /// assert_eq!(Escaped::truncated(b"ab", 2).to_string(), "ab");
    /// ```
    #[must_use]
    pub fn truncated(bytes: &'a [u8], max: usize) -> Self {
        let (shown, rest) = bytes.split_at_checked(max).unwrap_or((bytes, &[]));
        Self {
            bytes: shown,
            multiline: false,
            omitted: rest.len(),
        }
    }
}

impl fmt::Display for Escaped<'_> {
    /// @brief Writes the escaped bytes, and the marker if some were cut.
    ///
    /// @param f Destination.
    ///
    /// @return The result of writing.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for &byte in self.bytes {
            match byte {
                b'\\' => f.write_str("\\\\")?,
                b' '..=b'~' => f.write_char(char::from(byte))?,
                b'\n' if self.multiline => f.write_char('\n')?,
                _ => write!(f, "\\x{byte:02x}")?,
            }
        }
        match self.omitted {
            0 => Ok(()),
            1 => f.write_str("\\[1 byte omitted]"),
            omitted => write!(f, "\\[{omitted} bytes omitted]"),
        }
    }
}
