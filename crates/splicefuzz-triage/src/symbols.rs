/*
 * @file symbols.rs
 * @brief Reads the answer of `llvm-symbolizer`.
 * @author Santiago Caicedo
 * @date 2026-12-26
 * @since 0.3.0
 * @copyright Apache-2.0
 */

//! @brief Reads the answer of `llvm-symbolizer`.
//!
//! The symbolizer is not hostile, and what it repeats is: the names come from
//! the debug information of the program under test.

use alloc::vec::Vec;
use core::error::Error;
use core::fmt;

use crate::scan::{Lines, rsplit_once, take_decimal, take_hex};
use crate::{Limits, SourceLocation, Text};

/// @brief What the symbolizer writes for a name that it does not know.
const UNKNOWN: &[u8] = b"??";

/// @brief The name and the place of an address in the source code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Symbol {
    /// @brief The function. If it was inlined in another one, it is the inner
    /// one.
    pub function: Option<Text>,
    /// @brief The line. Its number is 0 if only the file is known.
    pub source: Option<SourceLocation>,
}

/// @brief Why an answer of the symbolizer cannot be used.
///
/// It holds no text of the answer, so it is safe to print.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SymbolsError {
    /// @brief An address is not where it should be: the answer ends too early, or
    /// a name has a line feed.
    Address {
        /// @brief Which one of the addresses, from 0.
        index: usize,
    },
    /// @brief What follows an address is not a name and a place.
    Frame {
        /// @brief Which one of the addresses, from 0.
        index: usize,
    },
    /// @brief The answer goes on after the last address.
    Trailing,
}

impl fmt::Display for SymbolsError {
    /// @brief Writes the reason as one line.
    ///
    /// @param f Destination.
    ///
    /// @return The result of writing.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Address { index } => write!(f, "it does not say where the answer {index} starts"),
            Self::Frame { index } => write!(f, "the answer {index} is not a name and a line"),
            Self::Trailing => f.write_str("it has more answers than questions"),
        }
    }
}

impl Error for SymbolsError {}

/// @brief Reads what `llvm-symbolizer --print-address` answers.
///
/// For each address it writes the address, a line with a function and a line
/// with a place for each function that was inlined there, from the inner one to
/// the outer one, and an empty line.
///
/// @param answer What it wrote.
///
/// @param addresses The addresses that it was asked for, in their order.
///
/// @param limits How much of each name is kept: only
/// [`Limits::max_name_len`] counts here.
///
/// @return One symbol for each address, with the inner function.
///
/// @retval `Err(_)` The answer does not match the addresses. A name with a line
/// feed can do that, so that it cannot pass for the answer to another address
/// without being noticed.
///
/// @example
///
/// ```
/// use splicefuzz_triage::{Limits, parse_symbols};
///
/// let answer = b"0x1140\nmain\n/src/a.c:3:24\n\n0x1\n??\n??:0:0\n\n";
/// let symbols = parse_symbols(answer, &[0x1140, 1], &Limits::default())?;
/// assert_eq!(symbols[0].function.as_ref().unwrap().to_string(), "main");
/// assert_eq!(symbols[0].source.as_ref().unwrap().line, 3);
/// assert_eq!((&symbols[1].function, &symbols[1].source), (&None, &None));
/// # Ok::<(), splicefuzz_triage::SymbolsError>(())
/// ```
pub fn parse_symbols(
    answer: &[u8],
    addresses: &[u64],
    limits: &Limits,
) -> Result<Vec<Symbol>, SymbolsError> {
    let mut lines = Lines::new(answer);
    let mut symbols = Vec::new();
    for (index, address) in addresses.iter().enumerate() {
        let start = lines.next().and_then(take_hex);
        if start != Some((*address, &[])) {
            return Err(SymbolsError::Address { index });
        }
        let malformed = SymbolsError::Frame { index };
        let function = lines.next().filter(|line| !line.is_empty());
        let function = function.ok_or(malformed)?;
        let source = lines.next().ok_or(malformed)?;
        symbols.push(Symbol {
            function: (function != UNKNOWN).then(|| Text::new(function, limits.max_name_len)),
            source: place(source, limits).ok_or(malformed)?,
        });
        // The functions around the inner one.
        loop {
            if lines.next().ok_or(malformed)?.is_empty() {
                break;
            }
            let outer = lines.next().ok_or(malformed)?;
            place(outer, limits).ok_or(malformed)?;
        }
    }
    if lines.rest().is_empty() {
        Ok(symbols)
    } else {
        Err(SymbolsError::Trailing)
    }
}

/// @brief Reads a file, a line and a column.
///
/// @param line What was written.
///
/// @param limits How much of the name is kept.
///
/// @return The place, or `Some(None)` if the symbolizer does not know it. `None`
/// if it is not a place.
#[expect(
    clippy::option_option,
    reason = "not known and not valid are different answers of a private function"
)]
fn place(line: &[u8], limits: &Limits) -> Option<Option<SourceLocation>> {
    let (rest, column) = rsplit_once(line, b":")?;
    let (file, line) = rsplit_once(rest, b":")?;
    let (line, column) = (whole(line)?, whole(column)?);
    Some((file != UNKNOWN).then(|| SourceLocation {
        file: Text::new(file, limits.max_name_len),
        line,
        column: (column > 0).then_some(column),
    }))
}

/// @brief Reads a text that is only a number.
///
/// @param digits The text.
///
/// @return The number, or `None` if it is something else or needs more than 32
/// bits.
fn whole(digits: &[u8]) -> Option<u32> {
    let (number, rest) = take_decimal(digits)?;
    if rest.is_empty() {
        u32::try_from(number).ok()
    } else {
        None
    }
}
