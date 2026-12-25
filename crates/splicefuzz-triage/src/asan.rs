/*
 * @file asan.rs
 * @brief The model of an AddressSanitizer report and its parser.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

//! @brief The model of an AddressSanitizer report and its parser.
//!
//! The formats are the ones that the runtime of clang 23 writes. The lines of a
//! report are read one by one, and each is a frame, one of the few lines with a
//! known meaning, or ignored.

use alloc::vec::Vec;

use crate::{LimitKind, Limits, ParseError, Text, scan};

mod frame;
mod header;
mod kind;

pub use kind::ErrorKind;

/// @brief What an AddressSanitizer report says.
///
/// @warning The program under test can write a report of its own, or write
/// between the lines of a real one. This is what the text claims and not what
/// happened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AsanReport {
    /// @brief Number of the process, from the header.
    ///
    /// This is what the report claims. The caller compares it with the process
    /// that it ran: a report with another number is of a child process, or
    /// forged. The right number proves nothing, because the target knows its
    /// own.
    pub pid: u32,
    /// @brief How many headers of AddressSanitizer the text has, this one
    /// included. The count stops at the largest number.
    ///
    /// A process that stops at its first error writes one. With more, the
    /// capture deserves a look: see [`parse_asan`] for what they can mean.
    pub reports_seen: u32,
    /// @brief Kind of error.
    pub kind: ErrorKind,
    /// @brief The access that failed, if the report describes one.
    pub access: Option<Access>,
    /// @brief The address that was accessed or freed.
    ///
    /// It is missing for errors that are not about one address, and for signals
    /// where the processor does not give it.
    pub address: Option<u64>,
    /// @brief Program counter.
    pub pc: Option<u64>,
    /// @brief Base pointer.
    pub bp: Option<u64>,
    /// @brief Stack pointer.
    pub sp: Option<u64>,
    /// @brief Number of the thread, 1 for `T1`. It is missing if the runtime
    /// did not know the thread.
    pub thread: Option<u32>,
    /// @brief The stacks in the order of the text.
    ///
    /// @invariant At most one has the role [`StackRole::Error`], and it is the
    /// first.
    pub stacks: Vec<Stack>,
    /// @brief How many stacks were left out by [`Limits::max_stacks`].
    pub omitted_stacks: usize,
    /// @brief How many lines were skipped by [`Limits::max_line_len`]. Frames
    /// are counted in their stack instead.
    pub omitted_lines: usize,
    /// @brief Remarks of the runtime about the pointer.
    pub hints: Hints,
    /// @brief What follows `SUMMARY: AddressSanitizer:`.
    pub summary: Option<Text>,
    /// @brief Whether [`Limits::max_report_len`] ended the report.
    pub truncated: bool,
}

impl AsanReport {
    /// @brief Finds the stack of the error itself.
    ///
    /// @return The stack, or `None` if the report has none, as for an
    /// [`ErrorKind::OdrViolation`].
    #[must_use]
    pub fn error_stack(&self) -> Option<&Stack> {
        self.stacks
            .first()
            .filter(|stack| stack.role == StackRole::Error)
    }
}

/// @brief A memory access.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Access {
    /// @brief Whether it read or wrote.
    pub kind: AccessKind,
    /// @brief Size in bytes. A signal does not have it.
    pub size: Option<u64>,
}

/// @brief Direction of a memory access.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccessKind {
    /// @brief The program read.
    Read,
    /// @brief The program wrote.
    Write,
}

/// @brief Remarks of the runtime about the pointer that raised a signal.
///
/// They separate a null pointer from a wild one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Hints {
    /// @brief The accessed address is in the first page, as with a null
    /// pointer.
    pub address_in_zero_page: bool,
    /// @brief The program counter is in the first page, as in a call through a
    /// null pointer.
    pub pc_in_zero_page: bool,
    /// @brief The runtime believes that the address was not canonical. The
    /// processor does not tell it, so [`AsanReport::address`] is missing.
    pub high_address: bool,
}

/// @brief What a stack describes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StackRole {
    /// @brief Where the error happened.
    Error,
    /// @brief Where the block had been freed.
    FreedBy,
    /// @brief Where the block had been allocated.
    AllocatedBy,
    /// @brief Anything else: where a thread was created, the function that
    /// owns a variable, where a global was registered.
    Other,
}

/// @brief A stack of a report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stack {
    /// @brief What it describes.
    pub role: StackRole,
    /// @brief The frames in the order of the text, the innermost first.
    pub frames: Vec<Frame>,
    /// @brief How many frames are missing: those beyond
    /// [`Limits::max_frames`], and in a stack that is not the one of the error,
    /// also the malformed ones.
    pub omitted: usize,
}

/// @brief A frame of a stack.
///
/// A frame has a module and an offset, or a source location, or neither. The
/// function is known only if the report was symbolized.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    /// @brief The number that the report gives it.
    pub index: u32,
    /// @brief Program counter.
    pub pc: u64,
    /// @brief Name of the function, without the offset that may follow it.
    pub function: Option<Text>,
    /// @brief Path of the program or library. `<unknown module>` is kept as the
    /// runtime writes it.
    pub module: Option<Text>,
    /// @brief Offset of the program counter in the module.
    pub module_offset: Option<u64>,
    /// @brief Build identifier of the module, as it is written.
    pub build_id: Option<Text>,
    /// @brief Place in the source code.
    pub source: Option<SourceLocation>,
}

/// @brief A place in the source code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceLocation {
    /// @brief Path of the file.
    pub file: Text,
    /// @brief Line, counted from 1. It is 0 if the report does not give it.
    pub line: u32,
    /// @brief Column, counted from 1.
    pub column: Option<u32>,
}

/// @brief Parses the last AddressSanitizer report found in a text.
///
/// The report starts at the last line that begins with
/// `==<pid>==ERROR: AddressSanitizer:` and ends at its summary. Without a
/// summary, it ends where the process says that it aborts, where the report of
/// another sanitizer begins, or with the text. Anything before and after is
/// ignored, reports of LeakSanitizer and of UndefinedBehaviorSanitizer
/// included.
///
/// **Why the last one.** A program can print text that somebody else chose
/// before it crashes, as a parser does that repeats the token it rejects. That
/// text can look like a report. The runtime writes its own when the process is
/// about to die, after what the program printed. For the same reason, if the
/// last report is not valid the result is an error, and no earlier one is
/// tried.
///
/// **When it is not the right one.** The text does not tell these cases apart,
/// and [`AsanReport::reports_seen`] is larger than 1 in all of them:
///
/// * A target that controls its output can write a report after the real one.
/// * A program compiled with `-fsanitize-recover=address` and run with
///   `halt_on_error=0` goes on after an error and reports each one. The first
///   is then the one that matters, and the result is the last. Run the target
///   with `halt_on_error=1`, the default.
/// * Processes that share the output write one each. The result is the one of
///   the process that wrote last, and [`AsanReport::pid`] says which it is.
///
/// An error inside the report of another does not add a header: the runtime
/// writes `AddressSanitizer: nested bug in the same thread, aborting.` and
/// exits.
///
/// **What counts as a header.** Only the beginning of a line does. A header in
/// the middle of one is ignored. The runtime starts a new line before its own.
/// With `log_exe_name=1` it writes the name of the program before the number of
/// the process, and that form is not recognized.
///
/// These malformations are errors: a header without a kind or with a process
/// number of more than 32 bits, a value that the
/// header or the line of the access announces and that is not a valid number,
/// and a frame that is not valid in the error stack. A hexadecimal number of
/// more than 16 digits is not valid. Everything else is tolerated: a line that
/// is not understood is skipped, and a missing part is `None`. An unknown kind
/// is [`ErrorKind::Other`], because new compilers add kinds.
///
/// @param text What the target wrote. It is not trusted and need not be UTF-8.
///
/// @param limits How much is read and kept.
///
/// @return What the report says.
///
/// @retval `Err(ParseError::NoReport)` There is no report.
///
/// @retval `Err(ParseError::MalformedHeader)` A value of the header is not
/// valid.
///
/// @retval `Err(ParseError::LimitExceeded)` The header or a frame of the error
/// stack does not fit in the limits.
///
/// @retval `Err(ParseError::MalformedFrame)` A frame of the error stack is not
/// valid.
pub fn parse_asan(text: &[u8], limits: &Limits) -> Result<AsanReport, ParseError> {
    let mut lines = scan::Lines::new(text);
    let mut number = 0_usize;
    let mut reports_seen = 0_u32;
    let mut last = None;
    loop {
        let start = lines.rest();
        let Some(line) = lines.next() else { break };
        number = number.saturating_add(1);
        if let Some(header) = header::find(line) {
            reports_seen = reports_seen.saturating_add(1);
            last = Some((start, number, line, header));
        }
    }
    let (start, mut number, line, header) = last.ok_or(ParseError::NoReport)?;
    check_line(line, limits)?;

    let (report, cut) = clip(start, limits)?;
    let mut parser = Parser::new(header::parse(header, limits)?, reports_seen, limits);
    let mut lines = scan::Lines::new(report);
    // The header, which has been read.
    lines.next();
    for line in lines {
        number = number.saturating_add(1);
        if parser.line(line, number)? == Progress::Finished {
            return Ok(parser.report);
        }
    }
    parser.report.truncated = cut;
    Ok(parser.report)
}

/// @brief Refuses a line that is too long.
///
/// @param line The line.
///
/// @param limits The limits.
///
/// @return Nothing.
///
/// @retval `Err(ParseError::LimitExceeded)` It is longer than
/// [`Limits::max_line_len`].
fn check_line(line: &[u8], limits: &Limits) -> Result<(), ParseError> {
    if line.len() > limits.max_line_len {
        return Err(ParseError::LimitExceeded {
            limit: LimitKind::LineLength,
            maximum: limits.max_line_len,
        });
    }
    Ok(())
}

/// @brief Takes the complete lines that fit in the length of a report.
///
/// @param text The text from the header on.
///
/// @param limits The limits.
///
/// @return The lines, and whether something was cut.
///
/// @retval `Err(ParseError::LimitExceeded)` Not even the first line fits.
fn clip<'a>(text: &'a [u8], limits: &Limits) -> Result<(&'a [u8], bool), ParseError> {
    match text.split_at_checked(limits.max_report_len) {
        None | Some((_, [])) => Ok((text, false)),
        // Half a line could be read as a shorter name or number.
        Some((kept, _)) => match scan::rsplit_once(kept, b"\n") {
            Some((complete, _)) => Ok((complete, true)),
            None => Err(ParseError::LimitExceeded {
                limit: LimitKind::ReportLength,
                maximum: limits.max_report_len,
            }),
        },
    }
}

/// @brief Whether a report goes on after a line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Progress {
    /// @brief More lines can follow.
    Continue,
    /// @brief The line was the last one, or belongs to something else.
    Finished,
}

/// @brief Where the next frame goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Current {
    /// @brief Into a new stack.
    Closed,
    /// @brief Into the last stack of the report.
    Open,
    /// @brief Nowhere: the stack is beyond the limit.
    Dropped,
}

/// @brief A report that is being read.
#[derive(Debug)]
struct Parser<'l> {
    /// @brief The limits.
    limits: &'l Limits,
    /// @brief What has been read.
    report: AsanReport,
    /// @brief Where the next frame goes.
    current: Current,
    /// @brief Role of the next stack.
    next_role: StackRole,
    /// @brief Whether no stack has started. Only then can the lines that
    /// describe the access come.
    preamble: bool,
}

impl<'l> Parser<'l> {
    /// @brief Starts a report with the values of its header.
    ///
    /// @param header The header.
    ///
    /// @param reports_seen How many headers the text has.
    ///
    /// @param limits The limits.
    ///
    /// @return The parser.
    fn new(header: header::Header, reports_seen: u32, limits: &'l Limits) -> Self {
        Self {
            limits,
            report: AsanReport {
                pid: header.pid,
                reports_seen,
                kind: header.kind,
                access: None,
                address: header.address,
                pc: header.pc,
                bp: header.bp,
                sp: header.sp,
                thread: header.thread,
                stacks: Vec::new(),
                omitted_stacks: 0,
                omitted_lines: 0,
                hints: Hints::default(),
                summary: None,
                truncated: false,
            },
            current: Current::Closed,
            next_role: StackRole::Error,
            preamble: true,
        }
    }

    /// @brief Reads a line after the header.
    ///
    /// @param line The line.
    ///
    /// @param number Its number in the text.
    ///
    /// @return Whether the report goes on.
    ///
    /// @retval `Err(_)` The line has a malformation that is not tolerated.
    fn line(&mut self, line: &[u8], number: usize) -> Result<Progress, ParseError> {
        if let Some(frame) = frame::body(line) {
            self.frame(line, frame, number)?;
        } else if line.len() > self.limits.max_line_len {
            self.report.omitted_lines = self.report.omitted_lines.saturating_add(1);
        } else if let Some(summary) = line.strip_prefix(b"SUMMARY: AddressSanitizer:") {
            self.report.summary = Some(Text::new(summary.trim_ascii(), self.limits.max_name_len));
            return Ok(Progress::Finished);
        } else if ends_report(line) {
            return Ok(Progress::Finished);
        } else if line.trim_ascii().is_empty() {
            self.current = Current::Closed;
        } else if let Some(role) = label(line) {
            self.current = Current::Closed;
            self.next_role = role;
        } else if self.preamble {
            self.describe(line)?;
        }
        Ok(Progress::Continue)
    }

    /// @brief Reads a line between the header and the first stack.
    ///
    /// @param line The line.
    ///
    /// @return Nothing.
    ///
    /// @retval `Err(ParseError::MalformedHeader)` It describes the access with a
    /// value that is not valid.
    fn describe(&mut self, line: &[u8]) -> Result<(), ParseError> {
        if let Some(message) = header::after_pid(line) {
            let hints = &mut self.report.hints;
            hints.address_in_zero_page |=
                scan::contains(message, b"address points to the zero page");
            hints.pc_in_zero_page |= scan::contains(message, b"pc points to the zero page");
            hints.high_address |= scan::contains(message, b"dereference of a high value address");
            if let Some(kind) = header::signal_access(message) {
                self.report.access = Some(Access { kind, size: None });
            }
        } else if let Some(line) = header::access(line)? {
            self.report.access = line.access;
            self.report.address = self.report.address.or(line.address);
            self.report.thread = self.report.thread.or(line.thread);
        }
        Ok(())
    }

    /// @brief Reads a frame into the stack it belongs to.
    ///
    /// @param line The whole line.
    ///
    /// @param body The line from the number of the frame on.
    ///
    /// @param number Number of the line in the text.
    ///
    /// @return Nothing.
    ///
    /// @retval `Err(_)` The frame is in the error stack, and it is malformed or
    /// too long.
    fn frame(&mut self, line: &[u8], body: &[u8], number: usize) -> Result<(), ParseError> {
        // Frame 0 starts a stack even if the blank line before it is missing.
        if self.current == Current::Closed || body.starts_with(b"0 ") {
            self.open();
        }
        if self.current == Current::Dropped {
            return Ok(());
        }
        let Some(stack) = self.report.stacks.last_mut() else {
            return Ok(());
        };
        if stack.frames.len() < self.limits.max_frames {
            let too_long = check_line(line, self.limits);
            let parsed = match too_long {
                Ok(()) => frame::parse(body, self.limits.max_name_len)
                    .ok_or(ParseError::MalformedFrame { line: number }),
                Err(error) => Err(error),
            };
            match parsed {
                Ok(frame) => {
                    stack.frames.push(frame);
                    return Ok(());
                }
                Err(error) if stack.role == StackRole::Error => return Err(error),
                Err(_) => {}
            }
        }
        stack.omitted = stack.omitted.saturating_add(1);
        Ok(())
    }

    /// @brief Starts a stack with the role that was announced.
    ///
    /// @post The role of the next one is [`StackRole::Other`] unless a line
    /// announces it.
    fn open(&mut self) {
        self.preamble = false;
        let role = core::mem::replace(&mut self.next_role, StackRole::Other);
        if self.report.stacks.len() < self.limits.max_stacks {
            self.report.stacks.push(Stack {
                role,
                frames: Vec::new(),
                omitted: 0,
            });
            self.current = Current::Open;
        } else {
            self.report.omitted_stacks = self.report.omitted_stacks.saturating_add(1);
            self.current = Current::Dropped;
        }
    }
}

/// @brief Tells whether a line that is not a summary ends the report.
///
/// @param line The line.
///
/// @return `true` for the end of the process and for the beginning of another
/// report.
fn ends_report(line: &[u8]) -> bool {
    line.starts_with(b"SUMMARY: ")
        || header::after_pid(line).is_some_and(|message| message.starts_with(b"ABORTING"))
        || header::after_pid(line).is_some_and(|message| message.starts_with(b"ERROR: "))
        || scan::contains(line, b": runtime error: ")
}

/// @brief Reads the role of the next stack from the line that announces it.
///
/// @param line The line.
///
/// @return The role, or `None` if the line announces nothing.
fn label(line: &[u8]) -> Option<StackRole> {
    if line.starts_with(b"freed by thread ") {
        Some(StackRole::FreedBy)
    } else if line.starts_with(b"allocated by thread ")
        || line.starts_with(b"previously allocated by thread ")
    {
        Some(StackRole::AllocatedBy)
    } else if (line.starts_with(b"Thread T") && scan::contains(line, b" created by "))
        || line.starts_with(b"These globals were registered at these points:")
        || line.starts_with(b"Memory was manually poisoned by thread ")
        || scan::contains(line, b" is located in stack of thread ")
        // The error has no stack, so the next one is of something else.
        || line.trim_ascii() == b"<empty stack>"
    {
        Some(StackRole::Other)
    } else {
        None
    }
}
