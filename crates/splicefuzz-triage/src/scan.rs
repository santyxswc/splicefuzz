/*
 * @file scan.rs
 * @brief Searches and numbers in byte strings.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

//! @brief Searches and numbers in byte strings.
//!
//! Every function takes time proportional to its input.

/// @brief Splits at the first occurrence of a separator.
///
/// @param bytes Where to search.
///
/// @param separator What to search for.
///
/// @return What is before and after it, or `None` if it does not occur.
///
/// @pre The separator is not empty.
pub fn split_once<'a>(bytes: &'a [u8], separator: &[u8]) -> Option<(&'a [u8], &'a [u8])> {
    let at = bytes
        .windows(separator.len())
        .position(|window| window == separator)?;
    split_around(bytes, at, separator)
}

/// @brief Splits at the last occurrence of a separator.
///
/// @param bytes Where to search.
///
/// @param separator What to search for.
///
/// @return What is before and after it, or `None` if it does not occur.
///
/// @pre The separator is not empty.
pub fn rsplit_once<'a>(bytes: &'a [u8], separator: &[u8]) -> Option<(&'a [u8], &'a [u8])> {
    let at = bytes
        .windows(separator.len())
        .rposition(|window| window == separator)?;
    split_around(bytes, at, separator)
}

/// @brief Splits around a separator whose place is known.
///
/// @param bytes What to split.
///
/// @param at Where the separator starts.
///
/// @param separator The separator.
///
/// @return What is before and after it, or `None` if it is not there.
fn split_around<'a>(bytes: &'a [u8], at: usize, separator: &[u8]) -> Option<(&'a [u8], &'a [u8])> {
    let (before, rest) = bytes.split_at_checked(at)?;
    Some((before, rest.strip_prefix(separator)?))
}

/// @brief Tells whether a byte string occurs in another.
///
/// @param bytes Where to search.
///
/// @param needle What to search for.
///
/// @return `true` if it does.
///
/// @pre The needle is not empty.
pub fn contains(bytes: &[u8], needle: &[u8]) -> bool {
    split_once(bytes, needle).is_some()
}

/// @brief Splits after the leading bytes that a condition accepts.
///
/// @param bytes What to split.
///
/// @param accept The condition.
///
/// @return The accepted bytes and the rest.
pub fn split_while(bytes: &[u8], accept: impl Fn(&u8) -> bool) -> (&[u8], &[u8]) {
    let length = bytes.iter().take_while(|byte| accept(byte)).count();
    bytes.split_at_checked(length).unwrap_or((bytes, &[]))
}

/// @brief Reads a number in a base from digits only.
///
/// @param digits The digits.
///
/// @param base The base, at most 36.
///
/// @return The value, or `None` if there are no digits, one is not valid or the
/// value needs more than 64 bits.
fn number(digits: &[u8], base: u32) -> Option<u64> {
    if digits.is_empty() {
        return None;
    }
    digits.iter().try_fold(0_u64, |value, digit| {
        let digit = char::from(*digit).to_digit(base)?;
        value
            .checked_mul(u64::from(base))?
            .checked_add(u64::from(digit))
    })
}

/// @brief Reads an unprefixed hexadecimal number.
///
/// @param digits The digits, and nothing else.
///
/// @return The value, or `None` if it is not one to 16 hexadecimal digits.
pub fn hex_digits(digits: &[u8]) -> Option<u64> {
    if digits.len() > 16 {
        return None;
    }
    number(digits, 16)
}

/// @brief Reads a hexadecimal number with its `0x` from the beginning.
///
/// @param bytes Where to read.
///
/// @return The value and what follows the last digit, or `None` if there is no
/// number or it has more than 16 digits.
pub fn take_hex(bytes: &[u8]) -> Option<(u64, &[u8])> {
    let (digits, rest) = split_while(bytes.strip_prefix(b"0x")?, u8::is_ascii_hexdigit);
    Some((hex_digits(digits)?, rest))
}

/// @brief Reads a decimal number from the beginning.
///
/// @param bytes Where to read.
///
/// @return The value and what follows the last digit, or `None` if there is no
/// number or it needs more than 64 bits.
pub fn take_decimal(bytes: &[u8]) -> Option<(u64, &[u8])> {
    let (digits, rest) = split_while(bytes, u8::is_ascii_digit);
    Some((number(digits, 10)?, rest))
}

/// @brief The lines of a text, without their ends.
#[derive(Debug, Clone)]
pub struct Lines<'a> {
    /// @brief What has not been read, or `None` at the end.
    rest: Option<&'a [u8]>,
}

impl<'a> Lines<'a> {
    /// @brief Starts at the beginning of a text.
    ///
    /// @param text The text.
    ///
    /// @return The iterator.
    pub fn new(text: &'a [u8]) -> Self {
        Self { rest: Some(text) }
    }

    /// @brief Gives what has not been read.
    ///
    /// @return The text from the beginning of the next line on.
    pub fn rest(&self) -> &'a [u8] {
        self.rest.unwrap_or_default()
    }
}

impl<'a> Iterator for Lines<'a> {
    type Item = &'a [u8];

    /// @brief Reads a line.
    ///
    /// @return The line without its line feed, nor the carriage return before
    /// it, or `None` at the end.
    fn next(&mut self) -> Option<Self::Item> {
        let rest = self.rest?;
        let line = if let Some((line, rest)) = split_once(rest, b"\n") {
            self.rest = Some(rest);
            line
        } else {
            self.rest = None;
            rest
        };
        Some(line.strip_suffix(b"\r").unwrap_or(line))
    }
}
