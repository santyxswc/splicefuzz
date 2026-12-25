/*
 * @file sanitizer_options.rs
 * @brief Builds the options of AddressSanitizer and UndefinedBehaviorSanitizer.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

//! @brief Builds the options of AddressSanitizer and UndefinedBehaviorSanitizer.
//!
//! By default a program that AddressSanitizer stops exits with the code 1, like
//! any program that rejects its input, and one with undefined behavior prints a
//! report, goes on, and exits with 0. The required options make both end with
//! SIGABRT.
//!
//! The options of the user are kept, and the required ones follow them. If
//! both name the same option with different values there is an error: neither
//! silently wins.

use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};
use std::path::PathBuf;

use splicefuzz_core::Escaped;
use thiserror::Error;

/// @brief The variable that AddressSanitizer reads.
pub const ASAN_OPTIONS: &str = "ASAN_OPTIONS";

/// @brief The variable that UndefinedBehaviorSanitizer reads.
pub const UBSAN_OPTIONS: &str = "UBSAN_OPTIONS";

/// @brief Options that AddressSanitizer needs, besides those about symbols.
const ASAN: [(&str, &str); 4] = [
    // SIGABRT instead of the exit code 1.
    ("abort_on_error", "1"),
    // The parser reads the last report of a capture. It is the one that matters
    // only if the first error ends the process.
    ("halt_on_error", "1"),
    // A leak is not a memory error, and the search for them needs ptrace.
    ("detect_leaks", "0"),
    // An enormous allocation fails as it would without the sanitizer.
    ("allocator_may_return_null", "1"),
];

/// @brief Options that UndefinedBehaviorSanitizer needs, besides those about
/// symbols.
const UBSAN: [(&str, &str); 3] = [
    ("abort_on_error", "1"),
    // Stop at the first error instead of going on.
    ("halt_on_error", "1"),
    // Without it there is one line and no stack.
    ("print_stacktrace", "1"),
];

/// @brief The options of a text: the name and the value of each one.
type Options<'a> = Vec<(&'a [u8], &'a [u8])>;

/// @brief Prepares a value for an error message.
///
/// @param value The value.
///
/// @return Its first 200 bytes, escaped.
fn shown(value: &[u8]) -> Escaped<'_> {
    Escaped::truncated(value, 200)
}

/// @brief Who turns addresses into names of functions, files and lines.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum Symbolize {
    /// @brief Nobody: the reports have addresses. Starting a symbolizer takes
    /// far longer than an execution.
    #[default]
    Off,
    /// @brief This program, which the target starts when it writes a report.
    External(PathBuf),
}

/// @brief Why the options cannot be built.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum OptionsError {
    /// @brief An option has a value that the fuzzer cannot work with.
    #[error(
        "{variable} sets {key}={}, and the fuzzer needs {key}={}",
        shown(given),
        shown(required)
    )]
    Conflict {
        /// @brief The variable.
        variable: &'static str,
        /// @brief Name of the option.
        key: &'static str,
        /// @brief The value of the user.
        given: Vec<u8>,
        /// @brief The value that is needed.
        required: Vec<u8>,
    },
    /// @brief The text is not a list of options. The sanitizer would stop the
    /// target before it starts, and every input would look the same.
    #[error("{variable} is not a list of key=value at `{}`", shown(rest))]
    Malformed {
        /// @brief The variable.
        variable: &'static str,
        /// @brief The text from the option that is wrong.
        rest: Vec<u8>,
    },
    /// @brief The path of the symbolizer has both kinds of quotes, and the
    /// syntax has no way to write it.
    #[error("the path of the symbolizer has both kinds of quotes")]
    SymbolizerPath,
}

/// @brief Builds the value of `ASAN_OPTIONS`.
///
/// @param user The options of the user, which can be empty.
///
/// @param symbolize Who turns addresses into names.
///
/// @return The options of the user and then the required ones.
///
/// @retval `Err(OptionsError::Conflict { .. })` The user contradicts a required
/// option.
///
/// @retval `Err(OptionsError::Malformed { .. })` The sanitizer would not accept
/// the text.
///
/// @retval `Err(OptionsError::SymbolizerPath)` The path cannot be written.
///
/// @example
///
/// ```
/// use splicefuzz_exec::sanitizer_options::{Symbolize, asan};
///
/// let options = asan("quarantine_size_mb=16".as_ref(), &Symbolize::Off)?;
/// assert_eq!(
///     options,
///     "quarantine_size_mb=16:abort_on_error=1:halt_on_error=1:detect_leaks=0:\
///      allocator_may_return_null=1:symbolize=0"
/// );
/// assert!(asan("detect_leaks=1".as_ref(), &Symbolize::Off).is_err());
/// # Ok::<(), splicefuzz_exec::sanitizer_options::OptionsError>(())
/// ```
pub fn asan(user: &OsStr, symbolize: &Symbolize) -> Result<OsString, OptionsError> {
    build(ASAN_OPTIONS, user, &ASAN, symbolize)
}

/// @brief Builds the value of `UBSAN_OPTIONS`.
///
/// @param user The options of the user, which can be empty.
///
/// @param symbolize Who turns addresses into names.
///
/// @return The options of the user and then the required ones.
///
/// @retval `Err(OptionsError::Conflict { .. })` The user contradicts a required
/// option.
///
/// @retval `Err(OptionsError::Malformed { .. })` The sanitizer would not accept
/// the text.
///
/// @retval `Err(OptionsError::SymbolizerPath)` The path cannot be written.
pub fn ubsan(user: &OsStr, symbolize: &Symbolize) -> Result<OsString, OptionsError> {
    build(UBSAN_OPTIONS, user, &UBSAN, symbolize)
}

/// @brief Joins the options of the user with the required ones.
///
/// @param variable The variable, for the errors.
///
/// @param user The options of the user.
///
/// @param required The required options.
///
/// @param symbolize Who turns addresses into names.
///
/// @return The joined options.
///
/// @retval `Err(_)` They cannot be joined.
fn build(
    variable: &'static str,
    user: &OsStr,
    required: &[(&'static str, &str)],
    symbolize: &Symbolize,
) -> Result<OsString, OptionsError> {
    let mut wanted: Vec<(&'static str, &[u8])> = required
        .iter()
        .map(|(key, value)| (*key, value.as_bytes()))
        .collect();
    match symbolize {
        Symbolize::Off => wanted.push(("symbolize", b"0")),
        Symbolize::External(path) => {
            wanted.push(("symbolize", b"1"));
            wanted.push(("external_symbolizer_path", path.as_os_str().as_bytes()));
        }
    }

    for (key, given) in parse(variable, user.as_bytes())? {
        let found = wanted.iter().find(|(name, _)| name.as_bytes() == key);
        if let Some((key, required)) = found
            && !same(given, required)
        {
            return Err(OptionsError::Conflict {
                variable,
                key,
                given: given.to_vec(),
                required: required.to_vec(),
            });
        }
    }

    // The required options go last, because the last one wins. The option
    // `include` of the user reads more options from a file, which this
    // function does not see.
    let mut text = user.as_bytes().to_vec();
    for (key, value) in wanted {
        if !text.is_empty() {
            text.push(b':');
        }
        text.extend_from_slice(key.as_bytes());
        text.push(b'=');
        text.extend_from_slice(&quote(value)?);
    }
    Ok(OsString::from_vec(text))
}

/// @brief Splits a text into options, as the sanitizers do.
///
/// @param variable The variable, for the error.
///
/// @param text The text.
///
/// @return Name and value of each option, the value without its quotes.
///
/// @retval `Err(OptionsError::Malformed { .. })` An option has no name or no
/// value, or a quote is not closed.
fn parse<'a>(variable: &'static str, text: &'a [u8]) -> Result<Options<'a>, OptionsError> {
    let mut options = Vec::new();
    let mut rest = text;
    loop {
        while let [first, tail @ ..] = rest
            && is_separator(*first)
        {
            rest = tail;
        }
        if rest.is_empty() {
            return Ok(options);
        }
        let (key, value, after) = option(rest).ok_or_else(|| OptionsError::Malformed {
            variable,
            rest: rest.to_vec(),
        })?;
        options.push((key, value));
        rest = after;
    }
}

/// @brief Takes one option from the start of a text.
///
/// @param text The text, which starts with the name.
///
/// @return Name, value without quotes, and the rest of the text. `None` if it
/// is not an option.
fn option(text: &[u8]) -> Option<(&[u8], &[u8], &[u8])> {
    let end = text
        .iter()
        .position(|byte| *byte == b'=' || is_separator(*byte))?;
    let (key, rest) = text.split_at_checked(end)?;
    let rest = rest.strip_prefix(b"=").filter(|_| !key.is_empty())?;
    if let [quote @ (b'"' | b'\''), quoted @ ..] = rest {
        let end = quoted.iter().position(|byte| byte == quote)?;
        let (value, rest) = quoted.split_at_checked(end)?;
        Some((key, value, rest.get(1..)?))
    } else {
        let end = rest
            .iter()
            .position(|byte| is_separator(*byte))
            .unwrap_or(rest.len());
        let (value, rest) = rest.split_at_checked(end)?;
        Some((key, value, rest))
    }
}

/// @brief Tells whether a byte separates two options.
///
/// @param byte The byte.
///
/// @return Whether it does.
fn is_separator(byte: u8) -> bool {
    matches!(byte, b':' | b',' | b' ' | b'\t' | b'\n' | b'\r')
}

/// @brief Tells whether two values mean the same.
///
/// @param left One value.
///
/// @param right The other one.
///
/// @return Whether they are equal, or two ways to write the same boolean.
fn same(left: &[u8], right: &[u8]) -> bool {
    /// @brief Reads a boolean as the sanitizers do.
    ///
    /// @param value The value.
    ///
    /// @return `None` if it is not a boolean.
    fn boolean(value: &[u8]) -> Option<bool> {
        match value {
            b"0" | b"no" | b"false" => Some(false),
            b"1" | b"yes" | b"true" => Some(true),
            _ => None,
        }
    }
    left == right || boolean(left).is_some_and(|value| boolean(right) == Some(value))
}

/// @brief Writes a value so that it is read back as one.
///
/// @param value The value.
///
/// @return The value, between quotes if it needs them.
///
/// @retval `Err(OptionsError::SymbolizerPath)` It has both kinds of quotes. Only
/// the path of the symbolizer can have any.
fn quote(value: &[u8]) -> Result<Vec<u8>, OptionsError> {
    let plain = |byte: &u8| !is_separator(*byte) && !matches!(byte, b'"' | b'\'');
    if value.iter().all(plain) {
        return Ok(value.to_vec());
    }
    let quote = *b"\"'"
        .iter()
        .find(|quote| !value.contains(quote))
        .ok_or(OptionsError::SymbolizerPath)?;
    Ok([&[quote], value, &[quote]].concat())
}

#[cfg(test)]
mod tests;
