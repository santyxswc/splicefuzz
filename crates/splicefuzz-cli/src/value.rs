/*
 * @file value.rs
 * @brief Reads the values of the options, and accepts nothing it has to guess.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

//! @brief Reads the values of the options, and accepts nothing it has to guess.

use std::ffi::{OsStr, OsString};
use std::fmt;
use std::os::unix::ffi::OsStrExt as _;
use std::time::Duration;

/// @brief Why a value is not valid. The argument parser adds the name of the
/// option and the value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValueError {
    /// @brief It is not a time.
    Duration,
    /// @brief It is not a size.
    Size,
    /// @brief It is zero.
    Zero,
    /// @brief It is too large to be counted.
    TooLarge,
    /// @brief It is not a variable.
    Variable,
}

impl fmt::Display for ValueError {
    /// @brief Writes what is expected.
    ///
    /// @param f Destination.
    ///
    /// @return The result of writing.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Duration => "a time is a whole number of seconds, or one followed by s or ms",
            Self::Size => "a size is a whole number of bytes, or one followed by KiB, MiB or GiB",
            Self::Zero => "it must be more than zero",
            Self::TooLarge => "it is too large",
            Self::Variable => "a variable is NAME=VALUE, with a name that is not empty",
        })
    }
}

impl std::error::Error for ValueError {}

/// @brief Reads a whole number that is not zero.
///
/// @param digits The number. A sign or a space is not accepted.
///
/// @param malformed The error if it is not a number.
///
/// @return The number.
///
/// @retval `Err(_)` It is not a number, is zero, or has more than 64 bits.
fn positive(digits: &str, malformed: ValueError) -> Result<u64, ValueError> {
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(malformed);
    }
    match digits.parse() {
        Ok(0) => Err(ValueError::Zero),
        Ok(number) => Ok(number),
        Err(_) => Err(ValueError::TooLarge),
    }
}

/// @brief Reads a time: `5s`, `250ms`, or a number of seconds.
///
/// @param text The value of the option.
///
/// @return The time.
///
/// @retval `Err(_)` It has another form, or is zero or too large.
pub fn duration(text: &str) -> Result<Duration, ValueError> {
    if let Some(digits) = text.strip_suffix("ms") {
        return positive(digits, ValueError::Duration).map(Duration::from_millis);
    }
    let digits = text.strip_suffix('s').unwrap_or(text);
    positive(digits, ValueError::Duration).map(Duration::from_secs)
}

/// @brief Reads a size: `64KiB`, `1MiB`, `2GiB`, or a number of bytes.
///
/// @param text The value of the option.
///
/// @return The number of bytes.
///
/// @retval `Err(_)` It has another form, or is zero or too large.
pub fn size(text: &str) -> Result<u64, ValueError> {
    let (digits, unit) = [("KiB", 1 << 10), ("MiB", 1 << 20), ("GiB", 1 << 30)]
        .into_iter()
        .find_map(|(suffix, unit)| Some((text.strip_suffix(suffix)?, unit)))
        .unwrap_or((text, 1));
    positive(digits, ValueError::Size)?
        .checked_mul(unit)
        .ok_or(ValueError::TooLarge)
}

/// @brief Reads a variable: `NAME=VALUE`.
///
/// @param text The value of the option. It need not be UTF-8.
///
/// @return The name and the value, which can be empty and can have more equals
/// signs.
///
/// @retval `Err(ValueError::Variable)` There is no equals sign or no name.
#[expect(
    clippy::needless_pass_by_value,
    reason = "the argument parser passes the value it owns"
)]
pub fn variable(text: OsString) -> Result<(OsString, OsString), ValueError> {
    let bytes = text.as_bytes();
    let end = bytes.iter().position(|byte| *byte == b'=');
    let (name, rest) = end
        .and_then(|end| bytes.split_at_checked(end))
        .ok_or(ValueError::Variable)?;
    let value = rest.strip_prefix(b"=").ok_or(ValueError::Variable)?;
    if name.is_empty() {
        return Err(ValueError::Variable);
    }
    let owned = |bytes| OsStr::from_bytes(bytes).to_owned();
    Ok((owned(name), owned(value)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_time_has_one_of_three_forms() {
        assert_eq!(duration("5s"), Ok(Duration::from_secs(5)));
        assert_eq!(duration("250ms"), Ok(Duration::from_millis(250)));
        assert_eq!(duration("7"), Ok(Duration::from_secs(7)));
        for text in [
            "", "s", "ms", "5 s", " 5s", "+5s", "-5s", "0.5s", "5S", "5m", "5sec", "1s5ms",
            "\u{665}s",
        ] {
            assert_eq!(duration(text), Err(ValueError::Duration), "{text:?}");
        }
        for text in ["0", "0s", "000ms"] {
            assert_eq!(duration(text), Err(ValueError::Zero), "{text:?}");
        }
        assert_eq!(duration("18446744073709551616s"), Err(ValueError::TooLarge));
    }

    #[test]
    fn a_size_has_binary_units_only() {
        assert_eq!(size("1"), Ok(1));
        assert_eq!(size("64KiB"), Ok(65536));
        assert_eq!(size("1MiB"), Ok(1 << 20));
        assert_eq!(size("2GiB"), Ok(2 << 30));
        for text in [
            "", "KiB", "1KB", "1kib", "1K", "1 MiB", "1.5MiB", "-1", "1B",
        ] {
            assert_eq!(size(text), Err(ValueError::Size), "{text:?}");
        }
        assert_eq!(size("0MiB"), Err(ValueError::Zero));
        assert_eq!(size("18446744073709551615GiB"), Err(ValueError::TooLarge));
    }

    #[test]
    fn a_variable_ends_its_name_at_the_first_equals_sign() {
        let read = |text: &str| variable(text.into());
        let pair = |name: &str, value: &str| Ok((name.into(), value.into()));
        assert_eq!(read("A=b"), pair("A", "b"));
        assert_eq!(read("A="), pair("A", ""));
        assert_eq!(read("A=b=c"), pair("A", "b=c"));
        for text in ["", "A", "=", "=b"] {
            assert_eq!(read(text), Err(ValueError::Variable), "{text:?}");
        }
    }
}
