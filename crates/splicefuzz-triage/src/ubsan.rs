/*
 * @file ubsan.rs
 * @brief The model of a report of UndefinedBehaviorSanitizer and its parser.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.7.0
 * @copyright Apache-2.0
 */

//! @brief The model of a report of UndefinedBehaviorSanitizer and its parser.
//!
//! There are two forms. A check that fails writes a sentence behind the place of the
//! error, and a stack if `print_stacktrace=1`:
//!
//! ```text
//! /src/a.c:2:34: runtime error: signed integer overflow: 2147483647 + 1 cannot be ...
//!     #0 0x55b8c87fc7d9 in add /src/a.c:2:34
//!
//! SUMMARY: UndefinedBehaviorSanitizer: undefined-behavior /src/a.c:2:34
//! ```
//!
//! A signal that the runtime catches has the form of AddressSanitizer:
//!
//! ```text
//! ==168==ERROR: UndefinedBehaviorSanitizer: SEGV on unknown address 0x000000000000 (pc ...
//! ```

use alloc::vec::Vec;

use crate::asan::frame;
use crate::asan::header::{self, HeaderLine};
use crate::body::{self, Body, check_line};
use crate::scan::{self, rsplit_once, split_once, take_decimal, take_hex};
use crate::{
    Access, AccessKind, HeaderPart, Hints, Limits, ParseError, SourceLocation, Stack, StackRole,
    Text,
};

mod kind;

pub use kind::UbsanKind;

/// @brief The name with which the runtime signs its lines.
const TOOL: &[u8] = b"UndefinedBehaviorSanitizer";

/// @brief What is between the place of an error and its sentence.
const MARK: &[u8] = b": runtime error: ";

/// @brief What a report of UndefinedBehaviorSanitizer says.
///
/// @warning As with [`AsanReport`](crate::AsanReport), this is what the text claims and
/// not what happened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UbsanReport {
    /// @brief Kind of error.
    pub kind: UbsanKind,
    /// @brief The sentence of the report. A signal has none.
    pub message: Option<Text>,
    /// @brief Place of the error in the source code, which the compiler stores in the
    /// program: it is there without debug information too. A signal has none.
    pub place: Option<SourceLocation>,
    /// @brief Number of the process. Only a signal has it.
    pub pid: Option<u32>,
    /// @brief How many reports of this sanitizer the text has, this one included. The
    /// count stops at the largest number.
    pub reports_seen: u32,
    /// @brief The access that failed, if the report says its direction. It never says
    /// the size.
    pub access: Option<Access>,
    /// @brief The address of the pointer, if the report gives it.
    pub address: Option<u64>,
    /// @brief Program counter. Only a signal has it.
    pub pc: Option<u64>,
    /// @brief Number of the thread. Only a signal has it, and it is the one of the
    /// kernel.
    pub thread: Option<u32>,
    /// @brief The stacks in the order of the text. The first is the one of the error.
    /// There is none without `print_stacktrace=1`.
    pub stacks: Vec<Stack>,
    /// @brief How many stacks were left out by [`Limits::max_stacks`].
    pub omitted_stacks: usize,
    /// @brief How many lines were skipped by [`Limits::max_line_len`].
    pub omitted_lines: usize,
    /// @brief Remarks of the runtime about the pointer of a signal.
    pub hints: Hints,
    /// @brief What follows `SUMMARY: UndefinedBehaviorSanitizer:`.
    pub summary: Option<Text>,
    /// @brief Whether [`Limits::max_report_len`] ended the report.
    pub truncated: bool,
}

impl UbsanReport {
    /// @brief Finds the stack of the error itself.
    ///
    /// @return The stack, or `None` if the report has none.
    #[must_use]
    pub fn error_stack(&self) -> Option<&Stack> {
        self.stacks
            .first()
            .filter(|stack| stack.role == StackRole::Error)
    }
}

/// @brief A line that starts a report.
#[derive(Debug, Clone, Copy)]
enum Start<'a> {
    /// @brief A check that failed.
    Check(Check<'a>),
    /// @brief A signal.
    Signal(HeaderLine<'a>),
}

/// @brief The two parts of the line of a check.
#[derive(Debug, Clone, Copy)]
struct Check<'a> {
    /// @brief What is before the mark.
    place: &'a [u8],
    /// @brief What is after it.
    message: &'a [u8],
}

/// @brief Parses the last report of UndefinedBehaviorSanitizer found in a text.
///
/// The last one, and never an earlier one if it is not valid, for the reasons that
/// [`parse_asan`](crate::parse_asan) gives. The report ends at its summary, at the
/// beginning of another report, or with the text.
///
/// **What counts as a report.** For a signal, a line that begins with
/// `==<pid>==ERROR: UndefinedBehaviorSanitizer:`. For a check, a line with
/// `: runtime error: ` behind a place: a file with a line, `<unknown>`, a module with an
/// offset, or an address. Unlike AddressSanitizer, the runtime does not start a new
/// line before it, so what the target had written in that line is in front of the
/// path. The summary has the path alone, and is used to cut it.
///
/// Interpreters of other languages also write `runtime error`. A sentence that this
/// version does not know only counts if the summary of the sanitizer follows it.
///
/// **What is not read.** The messages of `-fsanitize-minimal-runtime`, which have no
/// place, and a program that was built to trap, which writes nothing.
///
/// These malformations are errors: a line or a column of more than 32 bits, an address
/// that the sentence announces and that is not a number, and in the report of a signal
/// or in the stack what is one for [`parse_asan`](crate::parse_asan).
///
/// @param text What the target wrote. It is not trusted and need not be UTF-8.
///
/// @param limits How much is read and kept.
///
/// @return What the report says.
///
/// @retval `Err(ParseError::NoReport)` There is no report.
///
/// @retval `Err(ParseError::MalformedHeader)` A value of the first line is not valid.
///
/// @retval `Err(ParseError::LimitExceeded)` The first line or a frame of the stack does
/// not fit in the limits.
///
/// @retval `Err(ParseError::MalformedFrame)` A frame of the stack is not valid.
///
/// @example
///
/// ```
/// use splicefuzz_triage::{Limits, UbsanKind, parse_ubsan};
///
/// let text = b"\
/// /src/a.c:2:34: runtime error: division by zero
///     #0 0x55b8c87fc7d9 in ratio /src/a.c:2:34
///
/// SUMMARY: UndefinedBehaviorSanitizer: undefined-behavior /src/a.c:2:34
/// ";
/// let report = parse_ubsan(text, &Limits::default())?;
/// assert_eq!(report.kind, UbsanKind::DivisionByZero);
/// assert_eq!(report.place.as_ref().unwrap().line, 2);
/// assert_eq!(report.error_stack().unwrap().frames.len(), 1);
/// # Ok::<(), splicefuzz_triage::ParseError>(())
/// ```
pub fn parse_ubsan(text: &[u8], limits: &Limits) -> Result<UbsanReport, ParseError> {
    parse_last(text, limits).1
}

/// @brief Parses the last report and says where it is.
///
/// @param text What the target wrote.
///
/// @param limits How much is read and kept.
///
/// @return The line of its start, counted from 1, or 0 without a report; and what
/// [`parse_ubsan`] gives.
pub(crate) fn parse_last(text: &[u8], limits: &Limits) -> (usize, Result<UbsanReport, ParseError>) {
    let mut lines = scan::Lines::new(text);
    let mut number = 0_usize;
    let mut reports_seen = 0_u32;
    let mut last = None;
    // A sentence that is not known, until a summary confirms it.
    let mut doubtful = None;
    loop {
        let rest = lines.rest();
        let Some(line) = lines.next() else { break };
        number = number.saturating_add(1);
        let found = if body::summary(line, TOOL).is_some() {
            doubtful.take()
        } else if let Some(start) = find(line) {
            let known = match start {
                Start::Check(check) => {
                    UbsanKind::from_message(check.message).0 != UbsanKind::Unknown
                }
                Start::Signal(_) => true,
            };
            doubtful = (!known).then_some((rest, number, line, start));
            known.then_some((rest, number, line, start))
        } else {
            None
        };
        if found.is_some() {
            reports_seen = reports_seen.saturating_add(1);
            last = found;
        }
    }
    let Some((rest, number, line, start)) = last else {
        return (0, Err(ParseError::NoReport));
    };
    let report = check_line(line, limits).and_then(|()| match start {
        Start::Check(check) => read_check(check, rest, number, reports_seen, limits),
        Start::Signal(line) => read_signal(line, rest, number, reports_seen, limits),
    });
    (number, report)
}

/// @brief Recognizes a line that starts a report.
///
/// @param line The line.
///
/// @return Its parts, or `None` if it is another line.
fn find(line: &[u8]) -> Option<Start<'_>> {
    if let Some(signal) = header::find(line, TOOL) {
        return Some(Start::Signal(signal));
    }
    // The name of a function or of a file can have the mark.
    if frame::body(line).is_some() || line.starts_with(b"SUMMARY: ") || header::has_pid(line) {
        return None;
    }
    // The target can have written the mark in the same line, so the last one with a
    // place before it counts.
    let mut rest = line;
    while let Some((place, _)) = rsplit_once(rest, MARK) {
        if is_place(place) {
            let message = line
                .split_at_checked(place.len())?
                .1
                .strip_prefix(MARK)?
                .trim_ascii_end();
            return Some(Start::Check(Check { place, message }));
        }
        rest = place;
    }
    None
}

/// @brief Tells whether a text ends as a place of the runtime does.
///
/// @param text What is before the mark.
///
/// @return Whether it ends in a file with a line, in `<unknown>`, in a module with an
/// offset or in an address.
fn is_place(text: &[u8]) -> bool {
    if text.ends_with(b"<unknown>") {
        return true;
    }
    if let Some(module) = text.strip_suffix(b")") {
        return rsplit_once(module, b"(")
            .is_some_and(|(_, inside)| inside.starts_with(b"BuildId: ") || is_offset(inside));
    }
    let word = rsplit_once(text, b" ").map_or(text, |(_, word)| word);
    if take_hex(word).is_some_and(|(_, rest)| rest.is_empty()) {
        return true;
    }
    rsplit_once(text, b":").is_some_and(|(file, digits)| !file.is_empty() && are_digits(digits))
}

/// @brief Tells whether a text ends in the offset of a module.
///
/// @param text The text between the parentheses.
///
/// @return Whether it ends in `+0x` and digits.
fn is_offset(text: &[u8]) -> bool {
    rsplit_once(text, b"+0x")
        .is_some_and(|(_, digits)| !digits.is_empty() && digits.iter().all(u8::is_ascii_hexdigit))
}

/// @brief Tells whether a text is a decimal number of any length.
///
/// @param text The text.
///
/// @return Whether it has digits and nothing else.
fn are_digits(text: &[u8]) -> bool {
    !text.is_empty() && text.iter().all(u8::is_ascii_digit)
}

/// @brief Reads the report of a check.
///
/// @param check The parts of its first line.
///
/// @param text The text from that line on.
///
/// @param number Number of that line.
///
/// @param reports_seen How many reports the text has.
///
/// @param limits The limits.
///
/// @return The report.
///
/// @retval `Err(_)` A part that has to be valid is not.
fn read_check(
    check: Check<'_>,
    text: &[u8],
    number: usize,
    reports_seen: u32,
    limits: &Limits,
) -> Result<UbsanReport, ParseError> {
    let (kind, access) = UbsanKind::from_message(check.message);
    let body = Body::read_stack(text, number, TOOL, limits)?;
    let place = body
        .summary
        .as_ref()
        .and_then(|summary| alone(check.place, summary))
        .unwrap_or(check.place);
    Ok(UbsanReport {
        address: address(&kind, check.message)?,
        kind,
        message: Some(Text::new(check.message, limits.max_name_len)),
        place: source(place, limits)?,
        pid: None,
        reports_seen,
        access: access.map(|kind: AccessKind| Access { kind, size: None }),
        pc: None,
        thread: None,
        stacks: body.stacks,
        omitted_stacks: body.omitted_stacks,
        omitted_lines: body.omitted_lines,
        hints: body.hints,
        summary: body.summary,
        truncated: body.truncated,
    })
}

/// @brief Reads the report of a signal.
///
/// @param line Its first line.
///
/// @param text The text from that line on.
///
/// @param number Number of that line.
///
/// @param reports_seen How many reports the text has.
///
/// @param limits The limits.
///
/// @return The report.
///
/// @retval `Err(_)` A part that has to be valid is not.
fn read_signal(
    line: HeaderLine<'_>,
    text: &[u8],
    number: usize,
    reports_seen: u32,
    limits: &Limits,
) -> Result<UbsanReport, ParseError> {
    let header = header::parse(line, limits)?;
    let body = Body::read(text, number, &header, TOOL, limits)?;
    Ok(UbsanReport {
        kind: UbsanKind::Signal(header.kind),
        message: None,
        place: None,
        pid: Some(header.pid),
        reports_seen,
        access: body.access,
        address: body.address,
        pc: header.pc,
        thread: body.thread,
        stacks: body.stacks,
        omitted_stacks: body.omitted_stacks,
        omitted_lines: body.omitted_lines,
        hints: body.hints,
        summary: body.summary,
        truncated: body.truncated,
    })
}

/// @brief Takes the place from the end of the text before the mark, without what the
/// target had written in that line.
///
/// @param text The text before the mark.
///
/// @param summary The summary: the name of the kind, a space and the place.
///
/// @return The place, or `None` if the text does not end in it or the summary was cut.
fn alone<'a>(text: &'a [u8], summary: &Text) -> Option<&'a [u8]> {
    if summary.omitted() > 0 {
        return None;
    }
    let (_, place) = split_once(summary.as_bytes(), b" ")?;
    let before = text.strip_suffix(place)?;
    text.strip_prefix(before).filter(|place| !place.is_empty())
}

/// @brief Reads the file, the line and the column of a place.
///
/// @param text The place.
///
/// @param limits How much of the path is kept.
///
/// @return The place, or `None` if it is not one of the source code.
///
/// @retval `Err(ParseError::MalformedHeader)` A number does not fit in 32 bits.
fn source(text: &[u8], limits: &Limits) -> Result<Option<SourceLocation>, ParseError> {
    let Some((rest, last)) = take_number(text)? else {
        return Ok(None);
    };
    let (file, line, column) = match take_number(rest)? {
        Some((file, line)) => (file, line, Some(last)),
        None => (rest, last, None),
    };
    Ok(Some(SourceLocation {
        file: Text::new(file, limits.max_name_len),
        line,
        column,
    }))
}

/// @brief Takes a number after a colon from the end.
///
/// @param text The text.
///
/// @return What is before the colon and the number, or `None` if the text does not end
/// that way.
///
/// @retval `Err(ParseError::MalformedHeader)` The number does not fit in 32 bits.
fn take_number(text: &[u8]) -> Result<Option<(&[u8], u32)>, ParseError> {
    let Some((before, digits)) = rsplit_once(text, b":").filter(|(_, digits)| are_digits(digits))
    else {
        return Ok(None);
    };
    take_decimal(digits)
        .and_then(|(number, _)| u32::try_from(number).ok())
        .map(|number| Some((before, number)))
        .ok_or(ParseError::MalformedHeader {
            part: HeaderPart::Place,
        })
}

/// @brief Reads the address of a sentence about a pointer.
///
/// @param kind The kind of error.
///
/// @param message The sentence.
///
/// @return The address, or `None` if this kind has none.
///
/// @retval `Err(ParseError::MalformedHeader)` It is announced and not valid.
fn address(kind: &UbsanKind, message: &[u8]) -> Result<Option<u64>, ParseError> {
    if !matches!(
        kind,
        UbsanKind::MisalignedPointerUse
            | UbsanKind::InsufficientObjectSize
            | UbsanKind::DynamicTypeMismatch
    ) {
        return Ok(None);
    }
    split_once(message, b"address ")
        .and_then(|(_, rest)| take_hex(rest))
        .map(|(address, _)| Some(address))
        .ok_or(ParseError::MalformedHeader {
            part: HeaderPart::Address,
        })
}
