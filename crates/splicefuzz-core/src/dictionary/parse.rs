/*
 * @file parse.rs
 * @brief Reads the text of a dictionary, which can be hostile.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.5.0
 * @copyright Apache-2.0
 */

//! @brief Reads the text of a dictionary, which can be hostile.

use alloc::vec::Vec;

use super::{Dictionary, DictionaryError, DictionaryLimits, EntryError};
use crate::mutation::CarriedBytes;

/// @brief Reads the text of a dictionary.
///
/// @param text The text. It is not trusted.
///
/// @param level The highest level of the entries that are kept.
///
/// @param limits How much of it is read and kept.
///
/// @return The tokens. A text without any is a dictionary too.
///
/// @retval `Err(DictionaryError::TextTooLong { .. })` The text exceeds its
/// limit.
///
/// @retval `Err(DictionaryError::Line { .. })` A line is not what the grammar
/// has, or exceeds a limit. It is the first such line.
pub fn parse(
    text: &[u8],
    level: u32,
    limits: &DictionaryLimits,
) -> Result<Dictionary, DictionaryError> {
    if text.len() > limits.max_text_len {
        return Err(DictionaryError::TextTooLong {
            len: text.len(),
            maximum: limits.max_text_len,
        });
    }
    let mut tokens = Vec::new();
    let mut above_level: usize = 0;
    for (index, line) in text.split(|byte| *byte == b'\n').enumerate() {
        let failed = |error| DictionaryError::Line {
            line: index.saturating_add(1),
            error,
        };
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let line = skip_blanks(line);
        if matches!(line, [] | [b'#', ..]) {
            continue;
        }
        if tokens.len().saturating_add(above_level) >= limits.max_tokens {
            let maximum = limits.max_tokens;
            return Err(failed(EntryError::TooManyTokens { maximum }));
        }
        let (needed, token) = entry(line, limits.max_token_len).map_err(failed)?;
        if needed <= level {
            tokens.push(token);
        } else {
            above_level = above_level.saturating_add(1);
        }
    }
    Ok(Dictionary {
        above_level,
        ..Dictionary::new(tokens)
    })
}

/// @brief Reads an entry.
///
/// @param line Its line, from the first byte that is not blank.
///
/// @param max_len Longest token that is accepted.
///
/// @return Its level and its token.
///
/// @retval `Err(_)` What is wrong with the line.
fn entry(line: &[u8], max_len: usize) -> Result<(u32, CarriedBytes), EntryError> {
    let (level, value) = if line.starts_with(b"\"") {
        (0, line)
    } else {
        let end = line.iter().position(|byte| matches!(byte, b'=' | b'"'));
        let (before, rest) = end
            .and_then(|at| line.split_at_checked(at))
            .ok_or(EntryError::NoValue)?;
        let value = rest.strip_prefix(b"=").ok_or(EntryError::Name)?;
        (named(before)?, skip_blanks(value))
    };
    let value = value.strip_prefix(b"\"").ok_or(EntryError::NoValue)?;
    Ok((level, quoted(value, max_len)?))
}

/// @brief Checks what is before the `=` of an entry.
///
/// @param text It, without blanks at its start. It can be empty.
///
/// @return The level, 0 if there is none.
///
/// @retval `Err(EntryError::Name)` It is not a name.
///
/// @retval `Err(EntryError::Level)` It has an `@` without a number.
fn named(text: &[u8]) -> Result<u32, EntryError> {
    let last = text.iter().rposition(|byte| !is_blank(*byte));
    let text = last.and_then(|at| text.get(..=at)).unwrap_or_default();
    let mut parts = text.splitn(2, |byte| *byte == b'@');
    let name = parts.next().unwrap_or_default();
    let level = parts.next();
    if !name.iter().all(u8::is_ascii_graphic) || (name.is_empty() && level.is_some()) {
        return Err(EntryError::Name);
    }
    match level {
        None => Ok(0),
        Some([]) => Err(EntryError::Level),
        Some(digits) => digits
            .iter()
            .try_fold(0_u32, |number, digit| {
                let digit = char::from(*digit).to_digit(10)?;
                number.checked_mul(10)?.checked_add(digit)
            })
            .ok_or(EntryError::Level),
    }
}

/// @brief Reads a value.
///
/// @param text What follows its first quote, to the end of the line.
///
/// @param max_len Longest token that is accepted.
///
/// @return The token.
///
/// @retval `Err(_)` What is wrong with it. Nothing longer than the limit is kept.
fn quoted(mut text: &[u8], max_len: usize) -> Result<CarriedBytes, EntryError> {
    let mut token = Vec::new();
    loop {
        let (byte, rest) = match text {
            [] => return Err(EntryError::Unterminated),
            [b'"', rest @ ..] => {
                if !skip_blanks(rest).is_empty() {
                    return Err(EntryError::AfterValue);
                }
                return CarriedBytes::new(token).ok_or(EntryError::EmptyToken);
            }
            [b'\\', byte @ (b'\\' | b'"'), rest @ ..] => (*byte, rest),
            [b'\\', b'x', high, low, rest @ ..] => {
                (hexadecimal(*high, *low).ok_or(EntryError::Escape)?, rest)
            }
            [b'\\', ..] => return Err(EntryError::Escape),
            [byte @ b' '..=b'~', rest @ ..] => (*byte, rest),
            [byte, ..] => return Err(EntryError::InvalidByte { byte: *byte }),
        };
        if token.len() >= max_len {
            return Err(EntryError::TokenTooLong { maximum: max_len });
        }
        token.push(byte);
        text = rest;
    }
}

/// @brief Reads a byte in hexadecimal, in either case.
///
/// @param high The first digit.
///
/// @param low The second one.
///
/// @return The byte, or `None` if one of them is not a digit.
fn hexadecimal(high: u8, low: u8) -> Option<u8> {
    let digit = |digit| char::from(digit).to_digit(16);
    let value = (digit(high)? << 4) | digit(low)?;
    u8::try_from(value).ok()
}

/// @brief Passes over spaces and tabs.
///
/// @param text The text.
///
/// @return What follows them.
fn skip_blanks(text: &[u8]) -> &[u8] {
    let first = text.iter().position(|byte| !is_blank(*byte));
    first.and_then(|at| text.get(at..)).unwrap_or_default()
}

/// @brief Tells whether a byte is a space or a tab.
///
/// @param byte The byte.
///
/// @return Whether it is.
const fn is_blank(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t')
}
