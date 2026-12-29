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
use std::num::{NonZeroU32, NonZeroU64, NonZeroUsize};
use std::os::unix::ffi::OsStrExt as _;
use std::time::Duration;

use splicefuzz::Budget;
use splicefuzz::fuzz::MAX_LEN;

/// @brief Why a value is not valid. The argument parser adds the name of the
/// option and the value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValueError {
    /// @brief It is not a time.
    Duration,
    /// @brief It is not a size.
    Size,
    /// @brief It is not a limit.
    Bound,
    /// @brief It is zero.
    Zero,
    /// @brief It is too large to be counted.
    TooLarge,
    /// @brief It is not a variable.
    Variable,
    /// @brief It is not the seed of a campaign.
    Seed,
    /// @brief It is not a budget.
    Budget,
    /// @brief It is not a count.
    Count,
    /// @brief It is not a number that can be left out.
    Number,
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
            Self::Bound => {
                "a limit is none, or a whole number of bytes, or one followed by KiB, MiB or GiB"
            }
            Self::Zero => "it must be more than zero",
            Self::TooLarge => "it is too large",
            Self::Variable => "a variable is NAME=VALUE, with a name that is not empty",
            Self::Seed => "a seed is a whole number, or 0x followed by hexadecimal digits",
            Self::Budget => {
                "a budget is a whole number followed by x, for executions, or by s, m or h"
            }
            Self::Count => "it is not a whole number",
            Self::Number => "it is none, or a whole number",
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

/// @brief A limit, or `None` for no limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bound(pub Option<u64>);

/// @brief Reads a limit: a [`size`], or `none`.
///
/// @param text The value of the option.
///
/// @return The limit.
///
/// @retval `Err(_)` It has another form, or is zero or more than a file can have.
pub fn bound(text: &str) -> Result<Bound, ValueError> {
    if text == "none" {
        return Ok(Bound(None));
    }
    let bytes = size(text).map_err(|error| match error {
        ValueError::Size => ValueError::Bound,
        error => error,
    })?;
    // The kernel counts the bytes of a file with a sign.
    if i64::try_from(bytes).is_err() {
        return Err(ValueError::TooLarge);
    }
    Ok(Bound(Some(bytes)))
}

/// @brief Reads a number of processes, or `none`.
///
/// @param text The value of the option.
///
/// @return The number. Zero is none.
///
/// @retval `Err(_)` It has another form, or is too large.
pub fn number(text: &str) -> Result<Bound, ValueError> {
    if text == "none" {
        return Ok(Bound(None));
    }
    match positive(text, ValueError::Number) {
        Ok(number) => Ok(Bound(Some(number))),
        Err(ValueError::Zero) => Ok(Bound(None)),
        Err(error) => Err(error),
    }
}

/// @brief A number of inputs, or `None` for never.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Restart(pub Option<NonZeroU32>);

/// @brief Reads after how many inputs a sandbox is replaced.
///
/// @param text The value of the option.
///
/// @return The number. Zero and `none` are never.
///
/// @retval `Err(_)` It has another form, or is too large.
pub fn restart(text: &str) -> Result<Restart, ValueError> {
    let inputs = number(text)?.0.map(u32::try_from).transpose();
    let inputs = inputs.map_err(|_| ValueError::TooLarge)?;
    Ok(Restart(inputs.and_then(NonZeroU32::new)))
}

/// @brief A number of executions, or `None` for never.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Checkpoint(pub Option<NonZeroU64>);

impl fmt::Display for Checkpoint {
    /// @brief Writes it as the option takes it.
    ///
    /// @param f Destination.
    ///
    /// @return The result of writing.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            Some(executions) => executions.fmt(f),
            None => f.write_str("none"),
        }
    }
}

/// @brief Reads after how many executions a campaign writes a checkpoint.
///
/// @param text The value of the option.
///
/// @return The number. Zero and `none` are never.
///
/// @retval `Err(_)` It has another form, or is too large.
pub fn checkpoint(text: &str) -> Result<Checkpoint, ValueError> {
    Ok(Checkpoint(number(text)?.0.and_then(NonZeroU64::new)))
}

/// @brief Reads the maximum length of an input, in the form of a [`size`].
///
/// @param text The value of the option.
///
/// @return The number of bytes.
///
/// @retval `Err(_)` It has another form, or is zero or more than a campaign can
/// have.
pub fn length(text: &str) -> Result<u32, ValueError> {
    u32::try_from(size(text)?)
        .ok()
        .filter(|length| *length <= MAX_LEN)
        .ok_or(ValueError::TooLarge)
}

/// @brief Reads the seed of a campaign: `7` or `0x1f`.
///
/// @param text The value of the option.
///
/// @return The seed. Zero is one.
///
/// @retval `Err(_)` It has another form, or more than 64 bits.
pub fn seed(text: &str) -> Result<u64, ValueError> {
    let (digits, radix) = text
        .strip_prefix("0x")
        .map_or((text, 10), |rest| (rest, 16));
    // The standard library accepts a sign.
    if digits.is_empty() || !digits.chars().all(|digit| digit.is_digit(radix)) {
        return Err(ValueError::Seed);
    }
    u64::from_str_radix(digits, radix).map_err(|_| ValueError::TooLarge)
}

/// @brief Reads a budget: `1000000x`, `90s`, `30m` or `2h`.
///
/// @param text The value of the option. A number alone is refused: nothing says
/// whether it is executions or a time.
///
/// @return The budget.
///
/// @retval `Err(_)` It has another form, or is zero or too large.
pub fn budget(text: &str) -> Result<Budget, ValueError> {
    if let Some(digits) = text.strip_suffix('x') {
        return positive(digits, ValueError::Budget).map(Budget::Executions);
    }
    let (digits, unit) = [("s", 1), ("m", 60), ("h", 3600)]
        .into_iter()
        .find_map(|(suffix, unit)| Some((text.strip_suffix(suffix)?, unit)))
        .ok_or(ValueError::Budget)?;
    positive(digits, ValueError::Budget)?
        .checked_mul(unit)
        .map(|seconds| Budget::Duration(Duration::from_secs(seconds)))
        .ok_or(ValueError::TooLarge)
}

/// @brief Reads a count that is not zero.
///
/// @param text The value of the option.
///
/// @return The count.
///
/// @retval `Err(_)` It is not a number, or is zero or too large.
pub fn count(text: &str) -> Result<NonZeroUsize, ValueError> {
    let number = positive(text, ValueError::Count)?;
    let number = usize::try_from(number).map_err(|_| ValueError::TooLarge)?;
    NonZeroUsize::new(number).ok_or(ValueError::Zero)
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
    fn a_number_can_be_left_out() {
        for text in ["none", "0"] {
            assert_eq!(number(text), Ok(Bound(None)));
            assert_eq!(restart(text), Ok(Restart(None)));
            assert_eq!(checkpoint(text), Ok(Checkpoint(None)));
        }
        assert_eq!(number("5000000000"), Ok(Bound(Some(5_000_000_000))));
        assert_eq!(restart("7"), Ok(Restart(NonZeroU32::new(7))));
        let every = checkpoint("5000000000").unwrap();
        assert_eq!(every, Checkpoint(NonZeroU64::new(5_000_000_000)));
        assert_eq!(every.to_string(), "5000000000");
        assert_eq!(Checkpoint(None).to_string(), "none");
        assert_eq!(checkpoint("7x"), Err(ValueError::Number));
        assert_eq!(restart("5000000000"), Err(ValueError::TooLarge));
        for text in ["", "-1", "1k", "None"] {
            assert_eq!(number(text), Err(ValueError::Number));
        }
    }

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
    fn a_limit_is_a_size_or_none() {
        assert_eq!(bound("none"), Ok(Bound(None)));
        assert_eq!(bound("2GiB"), Ok(Bound(Some(2 << 30))));
        assert_eq!(bound("9223372036854775807"), Ok(Bound(Some(u64::MAX >> 1))));
        for text in ["", "None", "no", "unlimited", "-1", "1GB", " none"] {
            assert_eq!(bound(text), Err(ValueError::Bound), "{text:?}");
        }
        assert_eq!(bound("0"), Err(ValueError::Zero));
        for text in ["9223372036854775808", "18446744073709551615GiB"] {
            assert_eq!(bound(text), Err(ValueError::TooLarge), "{text:?}");
        }
    }

    #[test]
    fn a_length_is_a_size_that_a_campaign_can_have() {
        assert_eq!(length("64"), Ok(64));
        assert_eq!(length("256MiB"), Ok(MAX_LEN));
        assert_eq!(length("268435457"), Err(ValueError::TooLarge));
        assert_eq!(length("4GiB"), Err(ValueError::TooLarge));
        assert_eq!(length("0"), Err(ValueError::Zero));
        assert_eq!(length("1MB"), Err(ValueError::Size));
    }

    #[test]
    fn a_seed_has_64_bits_in_one_of_two_bases() {
        assert_eq!(seed("0"), Ok(0));
        assert_eq!(seed("007"), Ok(7));
        assert_eq!(seed("0x1F"), Ok(31));
        assert_eq!(seed("18446744073709551615"), Ok(u64::MAX));
        assert_eq!(seed("0xffffffffffffffff"), Ok(u64::MAX));
        for text in [
            "", "0x", "-1", "+1", "0x+1", " 1", "1 ", "1f", "0X1", "0xg", "1.5", "1_0", "\u{665}",
        ] {
            assert_eq!(seed(text), Err(ValueError::Seed), "{text:?}");
        }
        for text in ["18446744073709551616", "0x10000000000000000"] {
            assert_eq!(seed(text), Err(ValueError::TooLarge), "{text:?}");
        }
    }

    #[test]
    fn a_budget_always_has_a_unit() {
        let seconds = |seconds| Ok(Budget::Duration(Duration::from_secs(seconds)));
        assert_eq!(budget("1000000x"), Ok(Budget::Executions(1_000_000)));
        assert_eq!(budget("90s"), seconds(90));
        assert_eq!(budget("30m"), seconds(1800));
        assert_eq!(budget("2h"), seconds(7200));
        for text in [
            "", "x", "s", "90", "-1x", "+1x", "1 x", "1X", "1.5h", "1d", "5ms", "1h30m", "x1",
        ] {
            assert_eq!(budget(text), Err(ValueError::Budget), "{text:?}");
        }
        for text in ["0x", "0s", "00h"] {
            assert_eq!(budget(text), Err(ValueError::Zero), "{text:?}");
        }
        for text in ["18446744073709551616x", "18446744073709551615h"] {
            assert_eq!(budget(text), Err(ValueError::TooLarge), "{text:?}");
        }
    }

    #[test]
    fn a_count_is_a_number_from_one() {
        assert_eq!(count("8").map(NonZeroUsize::get), Ok(8));
        assert_eq!(count("0"), Err(ValueError::Zero));
        for text in ["", "-1", "8x", "1.0"] {
            assert_eq!(count(text), Err(ValueError::Count), "{text:?}");
        }
        assert_eq!(count("18446744073709551616"), Err(ValueError::TooLarge));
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
