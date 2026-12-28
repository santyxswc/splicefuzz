/*
 * @file header.rs
 * @brief The header of a report and the lines that complete it.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

//! @brief The header of a report and the lines that complete it.

use super::{Access, AccessKind, ErrorKind};
use crate::scan::{split_once, split_while, take_decimal, take_hex};
use crate::{HeaderPart, Limits, ParseError};

/// @brief Values of the header.
#[derive(Debug)]
pub struct Header {
    /// @brief Number of the process.
    pub pid: u32,
    /// @brief Kind of error.
    pub kind: ErrorKind,
    /// @brief The address of the error.
    pub address: Option<u64>,
    /// @brief Program counter.
    pub pc: Option<u64>,
    /// @brief Base pointer.
    pub bp: Option<u64>,
    /// @brief Stack pointer.
    pub sp: Option<u64>,
    /// @brief Number of the thread.
    pub thread: Option<u32>,
}

/// @brief The line that describes the access, `READ of size 1 at 0x10 thread T0`.
#[derive(Debug)]
pub struct AccessLine {
    /// @brief The access. It is missing if the runtime did not know its
    /// direction and wrote `ACCESS`.
    pub access: Option<Access>,
    /// @brief The accessed address.
    pub address: Option<u64>,
    /// @brief Number of the thread.
    pub thread: Option<u32>,
}

/// @brief A line that is the header of a report, before its values are read.
#[derive(Debug, Clone, Copy)]
pub struct HeaderLine<'a> {
    /// @brief Digits of the process number, as many as there are.
    pid: &'a [u8],
    /// @brief What follows the name of the tool.
    text: &'a [u8],
}

/// @brief Recognizes the header of a report.
///
/// It has to be at the beginning of the line. The runtime writes a line of
/// equals signs first, so its header is there even if the target wrote half a
/// line before. In the middle of a line it is text that the target repeats.
///
/// A process number of any length is recognized, so that one that does not fit
/// is an error and not a line without a header.
///
/// @param line The line.
///
/// @param tool The name of the sanitizer. All of them report a signal in the same
/// form.
///
/// @return The header, or `None` if the line is another one.
pub fn find<'a>(line: &'a [u8], tool: &[u8]) -> Option<HeaderLine<'a>> {
    let (pid, message) = split_pid(line)?;
    let text = message
        .strip_prefix(b"ERROR: ")?
        .strip_prefix(tool)?
        .strip_prefix(b":")?;
    Some(HeaderLine { pid, text })
}

/// @brief Splits a line that starts with `==<pid>==`.
///
/// @param line The line.
///
/// @return The digits and what follows, or `None` if the line does not start
/// that way.
fn split_pid(line: &[u8]) -> Option<(&[u8], &[u8])> {
    let (digits, rest) = split_while(line.strip_prefix(b"==")?, u8::is_ascii_digit);
    let message = rest.strip_prefix(b"==")?;
    (!digits.is_empty()).then_some((digits, message))
}

/// @brief Takes the message of a line that starts with `==<pid>==`.
///
/// @param line The line.
///
/// @return What follows, or `None` if the line does not start that way.
pub fn after_pid(line: &[u8]) -> Option<&[u8]> {
    split_pid(line).map(|(_, message)| message)
}

/// @brief Tells whether a line starts with `==<pid>==`.
///
/// @param line The line.
///
/// @return Whether a runtime signed it with the number of the process.
pub fn has_pid(line: &[u8]) -> bool {
    split_pid(line).is_some()
}

/// @brief Reads the header.
///
/// These are the forms, after the name of the tool:
///
/// ```text
/// KIND on address A at pc P bp B sp S
/// KIND on address A (pc P bp B sp S T0)
/// KIND on unknown address A (pc P bp B sp S T0)
/// KIND on unknown address (pc P bp B sp S T0)
/// KIND on A in thread T0:
/// KIND (malloc vs operator delete) on A
/// KIND (A):
/// KIND: A in thread T0
/// KIND: anything else (thread T0)
/// ```
///
/// The parts are read in order and not searched for, because the name of the
/// thread can follow its number, and the target chooses it.
///
/// @param line The header.
///
/// @param limits The limits.
///
/// @return Its values.
///
/// @retval `Err(ParseError::MalformedHeader)` There is no kind, the process
/// number does not fit in 32 bits, or a value is announced and is not valid.
pub fn parse(line: HeaderLine<'_>, limits: &Limits) -> Result<Header, ParseError> {
    let pid = take_decimal(line.pid)
        .and_then(|(pid, _)| u32::try_from(pid).ok())
        .ok_or(malformed(HeaderPart::ProcessId))?;
    let text = line.text.trim_ascii();
    let phrase = [&b" on "[..], b": ", b" (", b" 0x"]
        .into_iter()
        .filter_map(|marker| split_once(text, marker))
        .map(|(before, _)| before)
        .min_by_key(|before| before.len())
        .unwrap_or_else(|| text.strip_suffix(b":").unwrap_or(text));
    if phrase.is_empty() {
        return Err(malformed(HeaderPart::Kind));
    }
    let kind = ErrorKind::from_phrase(phrase, limits.max_name_len);
    let mut rest = text.strip_prefix(phrase).unwrap_or_default();

    if kind == ErrorKind::AllocDeallocMismatch {
        rest = split_once(rest, b")").map_or(rest, |(_, after)| after);
    } else if kind == ErrorKind::BadFree {
        rest = rest
            .strip_prefix(b" on address which was not malloc()-ed")
            .unwrap_or(rest);
    }

    let (address, rest) = address(rest)?;
    let (registers, rest) = registers(rest)?;
    let thread = [&b" T"[..], b" in thread T"]
        .into_iter()
        .find_map(|marker| rest.strip_prefix(marker))
        .or_else(|| split_once(rest, b"(thread T").map(|(_, after)| after));
    Ok(Header {
        pid,
        kind,
        address,
        pc: registers.map(|[pc, _, _]| pc),
        bp: registers.map(|[_, bp, _]| bp),
        sp: registers.map(|[_, _, sp]| sp),
        thread: thread.map_or(Ok(None), thread_number)?,
    })
}

/// @brief Reads the address of a header.
///
/// @param text The header after the kind.
///
/// @return The address, if there is one, and what follows it.
///
/// @retval `Err(ParseError::MalformedHeader)` It is announced and not valid.
fn address(text: &[u8]) -> Result<(Option<u64>, &[u8]), ParseError> {
    let error = malformed(HeaderPart::Address);
    if let Some(rest) = text.strip_prefix(b" on unknown address")
        && (rest.is_empty() || rest.starts_with(b" (pc "))
    {
        return Ok((None, rest));
    }
    for marker in [&b" on unknown address "[..], b" on address "] {
        if let Some(rest) = text.strip_prefix(marker) {
            let (address, rest) = take_hex(rest).ok_or(error)?;
            return Ok((Some(address), rest));
        }
    }
    for marker in [&b" on "[..], b": ", b" ("] {
        // These also precede other things, so only a number is an address.
        if let Some(rest) = text.strip_prefix(marker)
            && rest.starts_with(b"0x")
        {
            let (address, rest) = take_hex(rest).ok_or(error)?;
            return Ok((Some(address), rest));
        }
    }
    Ok((None, text))
}

/// @brief Reads the registers of a header.
///
/// @param text The header after the address.
///
/// @return Program counter, base pointer and stack pointer, if they are there,
/// and what follows them.
///
/// @retval `Err(ParseError::MalformedHeader)` One is missing or not valid, and
/// the program counter is announced.
fn registers(text: &[u8]) -> Result<(Option<[u64; 3]>, &[u8]), ParseError> {
    let Some(rest) = text
        .strip_prefix(b" at pc ")
        .or_else(|| text.strip_prefix(b" (pc "))
    else {
        return Ok((None, text));
    };
    let (pc, rest) = take_hex(rest).ok_or(malformed(HeaderPart::ProgramCounter))?;
    let (bp, rest) = rest
        .strip_prefix(b" bp ")
        .and_then(take_hex)
        .ok_or(malformed(HeaderPart::BasePointer))?;
    let (sp, rest) = rest
        .strip_prefix(b" sp ")
        .and_then(take_hex)
        .ok_or(malformed(HeaderPart::StackPointer))?;
    Ok((Some([pc, bp, sp]), rest))
}

/// @brief Reads the number of a thread.
///
/// @param text What follows the `T`.
///
/// @return The number. It is `None` for -1, which the runtime writes for a
/// thread that it does not know, with a sign or as the largest number.
///
/// @retval `Err(ParseError::MalformedHeader)` It is not a number of 32 bits.
fn thread_number(text: &[u8]) -> Result<Option<u32>, ParseError> {
    if text.starts_with(b"-1") {
        return Ok(None);
    }
    take_decimal(text)
        .and_then(|(number, _)| u32::try_from(number).ok())
        .map(|number| Some(number).filter(|number| *number != u32::MAX))
        .ok_or(malformed(HeaderPart::Thread))
}

/// @brief Reads the line that describes the access.
///
/// @param line Any line before the first stack.
///
/// @return Its values, or `None` if it is another line.
///
/// @retval `Err(ParseError::MalformedHeader)` A value is announced and is not
/// valid.
pub fn access(line: &[u8]) -> Result<Option<AccessLine>, ParseError> {
    let directions = [
        (&b"READ of size "[..], Some(AccessKind::Read)),
        (b"WRITE of size ", Some(AccessKind::Write)),
        (b"ACCESS of size ", None),
    ];
    let Some((kind, rest)) = directions
        .into_iter()
        .find_map(|(marker, kind)| Some((kind, line.strip_prefix(marker)?)))
    else {
        return Ok(None);
    };
    let (size, rest) = take_decimal(rest).ok_or(malformed(HeaderPart::AccessSize))?;
    let (address, rest) = match rest.strip_prefix(b" at ") {
        Some(rest) => take_hex(rest)
            .map(|(address, rest)| (Some(address), rest))
            .ok_or(malformed(HeaderPart::Address))?,
        None => (None, rest),
    };
    let thread = rest.strip_prefix(b" thread T");
    Ok(Some(AccessLine {
        access: kind.map(|kind| Access {
            kind,
            size: Some(size),
        }),
        address,
        thread: thread.map_or(Ok(None), thread_number)?,
    }))
}

/// @brief Reads the direction of the access that raised a signal.
///
/// @param message A line after its `==<pid>==`.
///
/// @return The direction, or `None` if the message is another one or says
/// `UNKNOWN`.
pub fn signal_access(message: &[u8]) -> Option<AccessKind> {
    match message.strip_prefix(b"The signal is caused by a ")? {
        rest if rest.starts_with(b"READ ") => Some(AccessKind::Read),
        rest if rest.starts_with(b"WRITE ") => Some(AccessKind::Write),
        _ => None,
    }
}

/// @brief Builds the error for a part of the header.
///
/// @param part The part.
///
/// @return The error.
const fn malformed(part: HeaderPart) -> ParseError {
    ParseError::MalformedHeader { part }
}
