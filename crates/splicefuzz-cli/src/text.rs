/*
 * @file text.rs
 * @brief Lays out the results as text for people.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

//! @brief Lays out the results as text for people.
//!
//! Every byte that comes from the target goes through [`Escaped`], or through a
//! type that uses it. A line that the target wrote starts with a bar, so that
//! it cannot pass for one of this program.

use std::fmt::{Display, Write as _};
use std::os::unix::ffi::OsStrExt as _;
use std::path::Path;

use splicefuzz::doctor::Status;
use splicefuzz::limits::size;
use splicefuzz::triage::{Access, AccessKind, Frame, Hints, SourceLocation, Stack, Text};
use splicefuzz::{
    DoctorReport, Escaped, MemoryLimit, ReportOutcome, ReproReport, Resource, ResourceLimits,
    SandboxReport, Verdict, signal_name,
};

use crate::output::{Style, Tone};

mod campaign;
mod corpus;
mod map;
mod triage;

pub use campaign::{fuzz, lineage, progress, resumed, started};
pub use corpus::cmin;
pub use map::{comparisons, showmap};
pub use triage::{tmin, triage};

/// @brief The line of a run without a report.
const NO_REPORT: &str = "report     no AddressSanitizer or UndefinedBehaviorSanitizer report";

/// @brief Most bytes of the standard error that are shown.
const SHOWN_DIAGNOSTICS: usize = 16 << 10;

/// @brief Most frames of the stack of the error that are shown.
const SHOWN_FRAMES: usize = 32;

/// @brief Most bytes of a name of the report that are shown.
const SHOWN_NAME: usize = 200;

/// @brief Lays out what is known about a run.
///
/// @param report The run.
///
/// @param style Whether there is colour.
///
/// @return The text, with a line feed at the end.
pub fn repro(report: &ReproReport, style: Style) -> String {
    let result = &report.result;
    let mut lines = vec![
        format!(
            "verdict    {}",
            verdict(result.verdict, result.is_contradictory(), style)
        ),
        format!("elapsed    {} ms", tenths(result.elapsed.as_micros())),
        format!(
            "input      {} ({})",
            path(&report.input),
            bytes(report.input_len)
        ),
        format!("target     {}", path(&report.target)),
        limits(&report.limits),
        sandbox(&report.sandbox),
    ];
    match &result.report {
        ReportOutcome::None => lines.push(NO_REPORT.to_owned()),
        ReportOutcome::Malformed(error) => {
            lines.push(format!("report     cannot be read: {error}"));
        }
        ReportOutcome::Asan(asan) => {
            lines.push(format!("report     AddressSanitizer: {}", asan.kind));
            access(asan.access, asan.address, asan.hints, &mut lines);
        }
        ReportOutcome::Ubsan(ubsan) => {
            lines.push(format!(
                "report     UndefinedBehaviorSanitizer: {}",
                ubsan.kind
            ));
            if let Some(message) = &ubsan.message {
                lines.push(format!("message    {}", name(message)));
            }
            if let Some(place) = &ubsan.place {
                lines.push(format!("place      {}", line(place)));
            }
            access(ubsan.access, ubsan.address, ubsan.hints, &mut lines);
        }
    }
    if let Some(stack) = result.report.error_stack() {
        let why = report.why_not_symbolized();
        let why = why.map(|why| format!(" (no names: {why})"));
        lines.push(format!("stack{}", why.unwrap_or_default()));
        frames(stack, &mut lines);
    }
    for warning in report.warnings() {
        lines.push(format!(
            "{}    {warning}",
            style.paint(Tone::Attention, "warning")
        ));
    }
    diagnostics(&result.diagnostics, report.capture_near_limit, &mut lines);
    lines.push(String::new());
    lines.join("\n")
}

/// @brief Writes how the target ended.
///
/// @param verdict How it ended.
///
/// @param doubtful Whether something contradicts it.
///
/// @param style Whether there is colour.
///
/// @return The words.
fn verdict(verdict: Verdict, doubtful: bool, style: Style) -> String {
    match verdict {
        Verdict::Completed { exit_code } => {
            let tone = if doubtful {
                Tone::Attention
            } else {
                Tone::Good
            };
            style.paint(tone, format!("completed with exit code {exit_code}"))
        }
        Verdict::Crashed { signal } => {
            let number = signal.number();
            let words = match signal_name(signal) {
                Some(name) => format!("crashed with {name} (signal {number})"),
                None => format!("crashed with signal {number}"),
            };
            style.paint(Tone::Bad, words)
        }
        Verdict::TimedOut => style.paint(Tone::Bad, "timed out, and was killed"),
        Verdict::LimitReached {
            resource: Resource::FileSize,
        } => style.paint(Tone::Attention, "ended at the limit on the size of a file"),
    }
}

/// @brief Writes how much a target could use.
///
/// @param limits The limits.
///
/// @return One line, which tells a limit on the address space from the weaker one
/// that a sanitizer has.
fn limits(limits: &ResourceLimits) -> String {
    let file = match limits.file_size {
        Some(bytes) => format!("{} for a file", size(bytes)),
        None => "none for a file".to_owned(),
    };
    let memory = match limits.memory {
        MemoryLimit::None => "none for memory".to_owned(),
        MemoryLimit::AddressSpace(bytes) => format!("{} of address space", size(bytes)),
        MemoryLimit::Allocation(mebibytes) => format!(
            "{} for one allocation and none for all together, because of a sanitizer",
            size(u64::from(mebibytes) << 20)
        ),
    };
    format!("limits     {file}, {memory}")
}

/// @brief Writes where a target ran.
///
/// @param report The sandbox.
///
/// @return One line, which says what is not in place too.
fn sandbox(report: &SandboxReport) -> String {
    format!("sandbox    {}", report.summary())
}

/// @brief Writes where the target of a campaign runs, for the standard error.
///
/// @param report The sandbox.
///
/// @return One line.
pub fn confined(report: &SandboxReport) -> String {
    format!("{}\n", sandbox(report))
}

/// @brief Adds what a report says about the access that failed, if it says
/// something.
///
/// @param access The access.
///
/// @param address Its address.
///
/// @param hints The remarks about the pointer.
///
/// @param lines Receives the line.
fn access(access: Option<Access>, address: Option<u64>, hints: Hints, lines: &mut Vec<String>) {
    let mut words = match access {
        None => String::new(),
        Some(access) => {
            let kind = match access.kind {
                AccessKind::Read => "read",
                AccessKind::Write => "write",
            };
            match access.size {
                None => kind.to_owned(),
                Some(size) => format!("{kind} of {}", bytes(size)),
            }
        }
    };
    if let Some(address) = address {
        let separator = if words.is_empty() { "" } else { " " };
        let _ = write!(words, "{separator}at {address:#x}");
    }
    if hints.address_in_zero_page {
        words.push_str(", in the first page");
    }
    if !words.is_empty() {
        lines.push(format!("access     {words}"));
    }
}

/// @brief Adds the frames of a stack.
///
/// @param stack The stack.
///
/// @param lines Receives the lines.
fn frames(stack: &Stack, lines: &mut Vec<String>) {
    for shown in stack.frames.iter().take(SHOWN_FRAMES) {
        lines.push(format!("  #{:<3} {}", shown.index, frame(shown)));
    }
    let hidden = stack.frames.len().saturating_sub(SHOWN_FRAMES);
    let hidden = hidden.saturating_add(stack.omitted);
    if hidden > 0 {
        lines.push(format!("  {hidden} more"));
    }
}

/// @brief Writes a frame in one line.
///
/// @param frame The frame.
///
/// @return The function and its place in the source code, or in the module, or
/// only the program counter.
fn frame(frame: &Frame) -> String {
    let mut words = Vec::new();
    if let Some(function) = &frame.function {
        words.push(name(function));
    }
    if let Some(source) = &frame.source {
        words.push(line(source));
    } else if let Some(module) = &frame.module {
        let mut place = name(module);
        if let Some(offset) = frame.module_offset {
            let _ = write!(place, "+{offset:#x}");
        }
        words.push(place);
    }
    if words.is_empty() {
        words.push(format!("{:#x}", frame.pc));
    }
    words.join(" ")
}

/// @brief Writes a place in the source code.
///
/// @param source The place.
///
/// @return The file, and the line and the column if they are known.
fn line(source: &SourceLocation) -> String {
    let mut place = name(&source.file);
    // The parser gives 0 for a line that it does not have.
    for number in [Some(source.line), source.column].into_iter().flatten() {
        if number > 0 {
            let _ = write!(place, ":{number}");
        }
    }
    place
}

/// @brief Escapes and cuts a name of the report.
///
/// @param text The name.
///
/// @return At most 200 bytes of it, and how many are missing.
fn name(text: &Text) -> String {
    match text.as_bytes().split_at_checked(SHOWN_NAME) {
        Some((shown, rest)) if !rest.is_empty() => {
            let missing = rest.len().saturating_add(text.omitted());
            format!("{}\\[{missing} bytes omitted]", Escaped::new(shown))
        }
        _ => text.to_string(),
    }
}

/// @brief Adds the standard error of the target.
///
/// @param captured The bytes.
///
/// @param near_limit Whether some may be missing.
///
/// @param lines Receives the lines.
fn diagnostics(captured: &[u8], near_limit: bool, lines: &mut Vec<String>) {
    if captured.is_empty() && !near_limit {
        lines.push("standard error: empty".to_owned());
        return;
    }
    let (shown, rest) = captured
        .split_at_checked(SHOWN_DIAGNOSTICS)
        .unwrap_or((captured, &[]));
    let mut title = format!("standard error: {}", bytes(captured.len()));
    if near_limit {
        title.push_str(", close to the limit of the capture: the end may be missing");
    }
    lines.push(title);
    for line in shown
        .strip_suffix(b"\n")
        .unwrap_or(shown)
        .split(|byte| *byte == b'\n')
    {
        if line.is_empty() {
            lines.push("  |".to_owned());
        } else {
            lines.push(format!("  | {}", Escaped::new(line)));
        }
    }
    if !rest.is_empty() {
        lines.push(format!("  {} more", bytes(rest.len())));
    }
}

/// @brief Lays out what the host offers.
///
/// @param report The facts.
///
/// @param style Whether there is colour.
///
/// @return The text, with a line feed at the end. Each fact takes two lines.
pub fn doctor(report: &DoctorReport, style: Style) -> String {
    let mut lines = Vec::new();
    for check in &report.checks {
        let (tone, word) = match check.status {
            Status::Ok => (Tone::Good, "ok"),
            Status::Warning => (Tone::Attention, "warning"),
            Status::Missing => (Tone::Bad, "missing"),
            Status::Unknown => (Tone::Attention, "unknown"),
        };
        // Padded before it is painted: a control sequence has no width.
        let word = style.paint(tone, format_args!("{word:<8}"));
        lines.push(format!("{word} {}: {}", check.name, check.value));
        lines.push(format!("         {}", check.note));
    }
    lines.push(String::new());
    lines.join("\n")
}

/// @brief Escapes a path.
///
/// @param path The path.
///
/// @return Printable ASCII.
fn path(path: &Path) -> Escaped<'_> {
    Escaped::new(path.as_os_str().as_bytes())
}

/// @brief Writes a number of bytes.
///
/// @param count The number.
///
/// @return The number and its unit.
fn bytes(count: impl Display + Copy) -> String {
    match &*count.to_string() {
        "1" => "1 byte".to_owned(),
        count => format!("{count} bytes"),
    }
}

/// @brief Writes a number divided by 1000, with one decimal: a time in the unit
/// above its own.
///
/// @param thousandths The number.
///
/// @return The result, cut and not rounded.
fn tenths(thousandths: u128) -> String {
    format!(
        "{}.{}",
        thousandths.div_euclid(1000),
        thousandths.rem_euclid(1000).div_euclid(100)
    )
}

#[cfg(test)]
mod tests;
