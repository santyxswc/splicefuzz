/*
 * @file body.rs
 * @brief What comes after the header of a report, for every sanitizer.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.7.0
 * @copyright Apache-2.0
 */

//! @brief What comes after the header of a report, for every sanitizer.
//!
//! The runtimes of the sanitizers share the code that writes stacks, signals and
//! summaries, so one reader serves all of them.

use alloc::vec::Vec;

use crate::asan::header::Header;
use crate::asan::{frame, header};
use crate::{Access, Hints, LimitKind, Limits, ParseError, Stack, StackRole, Text, scan};

/// @brief What the lines after a header say.
#[derive(Debug, Default)]
pub struct Body {
    /// @brief The access that failed.
    pub access: Option<Access>,
    /// @brief The address, from the header or from the line of the access.
    pub address: Option<u64>,
    /// @brief The thread, from the header or from the line of the access.
    pub thread: Option<u32>,
    /// @brief The stacks.
    pub stacks: Vec<Stack>,
    /// @brief How many were left out.
    pub omitted_stacks: usize,
    /// @brief How many lines were skipped.
    pub omitted_lines: usize,
    /// @brief Remarks about the pointer.
    pub hints: Hints,
    /// @brief What follows the name of the tool in the summary.
    pub summary: Option<Text>,
    /// @brief Whether the limit of the length ended the report.
    pub truncated: bool,
}

impl Body {
    /// @brief Reads the lines after the header of an error that has the form of
    /// AddressSanitizer.
    ///
    /// @param text The text from the header on.
    ///
    /// @param number Number of the line of the header.
    ///
    /// @param header The values of the header, which are completed.
    ///
    /// @param tool The name with which the runtime signs its summary.
    ///
    /// @param limits The limits.
    ///
    /// @return What they say.
    ///
    /// @retval `Err(_)` A line has a malformation that is not tolerated, or not even
    /// the header fits in the limits.
    pub fn read(
        text: &[u8],
        number: usize,
        header: &Header,
        tool: &[u8],
        limits: &Limits,
    ) -> Result<Self, ParseError> {
        let body = Self {
            address: header.address,
            thread: header.thread,
            ..Self::default()
        };
        Parser::new(body, true, tool, limits).run(text, number)
    }

    /// @brief Reads the lines after a header that says everything about the error, so
    /// that only the stack and the summary are looked for.
    ///
    /// @param text The text from the header on.
    ///
    /// @param number Number of the line of the header.
    ///
    /// @param tool The name with which the runtime signs its summary.
    ///
    /// @param limits The limits.
    ///
    /// @return What they say.
    ///
    /// @retval `Err(_)` As for [`Body::read`].
    pub fn read_stack(
        text: &[u8],
        number: usize,
        tool: &[u8],
        limits: &Limits,
    ) -> Result<Self, ParseError> {
        Parser::new(Self::default(), false, tool, limits).run(text, number)
    }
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
pub fn check_line(line: &[u8], limits: &Limits) -> Result<(), ParseError> {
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
    /// @brief The name with which the runtime signs its summary.
    tool: &'l [u8],
    /// @brief What has been read.
    report: Body,
    /// @brief Where the next frame goes.
    current: Current,
    /// @brief Role of the next stack.
    next_role: StackRole,
    /// @brief Whether the lines that describe the access can come. They cannot once
    /// a stack has started.
    preamble: bool,
}

impl<'l> Parser<'l> {
    /// @brief Starts a report.
    ///
    /// @param report What the header says.
    ///
    /// @param preamble Whether lines can follow that describe the access.
    ///
    /// @param tool The name with which the runtime signs its summary.
    ///
    /// @param limits The limits.
    ///
    /// @return The parser.
    fn new(report: Body, preamble: bool, tool: &'l [u8], limits: &'l Limits) -> Self {
        Self {
            limits,
            tool,
            report,
            current: Current::Closed,
            next_role: StackRole::Error,
            preamble,
        }
    }

    /// @brief Reads all the lines.
    ///
    /// @param text The text from the header on.
    ///
    /// @param number Number of the line of the header.
    ///
    /// @return What they say.
    ///
    /// @retval `Err(_)` As for [`Body::read`].
    fn run(mut self, text: &[u8], mut number: usize) -> Result<Body, ParseError> {
        let (report, cut) = clip(text, self.limits)?;
        // The first one is the header, which has been read.
        for line in scan::Lines::new(report).skip(1) {
            number = number.saturating_add(1);
            if self.line(line, number)? == Progress::Finished {
                return Ok(self.report);
            }
        }
        self.report.truncated = cut;
        Ok(self.report)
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
        } else if let Some(summary) = summary(line, self.tool) {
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

/// @brief Takes the text of the summary of a tool.
///
/// @param line The line.
///
/// @param tool The name of the tool.
///
/// @return What follows the name, or `None` if the line is another one.
pub fn summary<'a>(line: &'a [u8], tool: &[u8]) -> Option<&'a [u8]> {
    line.strip_prefix(b"SUMMARY: ")?
        .strip_prefix(tool)?
        .strip_prefix(b":")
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
