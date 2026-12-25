/*
 * @file json.rs
 * @brief The serialized form of a run.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

//! @brief The serialized form of a run.
//!
//! The names of the fields are part of the interface. Text that the target or
//! the user chose is always a value, escaped, and never a name.

use std::os::unix::ffi::OsStrExt as _;
use std::path::Path;

use serde::{Serialize, Serializer};
use splicefuzz_core::{Escaped, Verdict};
use splicefuzz_engine::ReportOutcome;
use splicefuzz_sys::probe::signal_name;
use splicefuzz_triage::{AccessKind, AsanReport, Frame, Stack, StackRole, Text};

use super::{ReproReport, Symbolizer};

/// @brief Name and version of the format.
const SCHEMA: &str = "splicefuzz.repro/1";

/// @brief The whole object.
#[derive(Serialize)]
struct Document<'a> {
    /// @brief Name and version of the format.
    schema: &'static str,
    /// @brief How the target ended.
    verdict: Ending,
    /// @brief Whether it is a crash or a timeout.
    finding: bool,
    /// @brief Whether the verdict and the report contradict each other.
    contradictory: bool,
    /// @brief Time in microseconds.
    elapsed_us: u64,
    /// @brief The input.
    input: Input,
    /// @brief The program.
    target: String,
    /// @brief The process.
    pid: Option<u32>,
    /// @brief Whether nothing of the target was left.
    cleanup_complete: bool,
    /// @brief What was found in the standard error.
    sanitizer: Sanitizer<'a>,
    /// @brief Whether the report is of the process that was started.
    report_pid_matches: Option<bool>,
    /// @brief Names in the stack of the error.
    symbolization: Symbolization,
    /// @brief Sentences for a person.
    warnings: Vec<String>,
    /// @brief The standard error.
    diagnostics: Diagnostics,
}

/// @brief How the target ended.
#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum Ending {
    /// @brief It exited.
    Completed {
        /// @brief The exit code.
        exit_code: u8,
    },
    /// @brief A signal ended it.
    Crashed {
        /// @brief Number of the signal.
        signal: u8,
        /// @brief Its name, if it has one.
        signal_name: Option<&'static str>,
    },
    /// @brief It was killed at the deadline.
    TimedOut,
}

/// @brief The input.
#[derive(Serialize)]
struct Input {
    /// @brief The file.
    path: String,
    /// @brief Its size in bytes.
    size: usize,
}

/// @brief What was found of a report.
#[derive(Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
enum Sanitizer<'a> {
    /// @brief Nothing.
    None,
    /// @brief A report.
    Asan {
        /// @brief What it says.
        report: Report<'a>,
    },
    /// @brief One that cannot be read.
    Malformed {
        /// @brief The reason.
        error: String,
    },
}

/// @brief What an AddressSanitizer report says.
#[derive(Serialize)]
struct Report<'a> {
    /// @brief The process that it names.
    pid: u32,
    /// @brief How many reports there are.
    reports_seen: u32,
    /// @brief Kind of error.
    kind: String,
    /// @brief `read` or `write`.
    access: Option<&'static str>,
    /// @brief Size of the access in bytes.
    access_size: Option<u64>,
    /// @brief The address.
    #[serde(serialize_with = "hexadecimal")]
    address: Option<u64>,
    /// @brief Program counter.
    #[serde(serialize_with = "hexadecimal")]
    pc: Option<u64>,
    /// @brief Number of the thread.
    thread: Option<u32>,
    /// @brief Remarks about the pointer.
    hints: Remarks,
    /// @brief The line of the summary.
    summary: Option<String>,
    /// @brief The stacks.
    stacks: Vec<Trace<'a>>,
    /// @brief How many stacks are missing.
    omitted_stacks: usize,
    /// @brief How many lines were skipped.
    omitted_lines: usize,
    /// @brief Whether the report was cut.
    truncated: bool,
}

/// @brief Remarks of the runtime about the pointer that raised a signal.
#[derive(Serialize)]
struct Remarks {
    /// @brief Whether the address is in the first page.
    address_in_zero_page: bool,
    /// @brief Whether the program counter is in the first page.
    pc_in_zero_page: bool,
    /// @brief Whether the address was not canonical.
    high_address: bool,
}

/// @brief A stack.
#[derive(Serialize)]
struct Trace<'a> {
    /// @brief `error`, `freed_by`, `allocated_by` or `other`.
    role: &'static str,
    /// @brief The frames.
    #[serde(serialize_with = "frames")]
    frames: &'a [Frame],
    /// @brief How many are missing.
    omitted_frames: usize,
}

/// @brief A frame.
#[derive(Serialize)]
struct Call {
    /// @brief Its number.
    index: u32,
    /// @brief Program counter.
    #[serde(serialize_with = "hexadecimal")]
    pc: Option<u64>,
    /// @brief The function.
    function: Option<String>,
    /// @brief The file with the source code.
    file: Option<String>,
    /// @brief The line.
    line: Option<u32>,
    /// @brief The column.
    column: Option<u32>,
    /// @brief The program or library.
    module: Option<String>,
    /// @brief Offset in it.
    #[serde(serialize_with = "hexadecimal")]
    module_offset: Option<u64>,
    /// @brief Its build identifier.
    build_id: Option<String>,
}

/// @brief Names in the stack of the error.
#[derive(Serialize)]
struct Symbolization {
    /// @brief `program`, `not_found` or `disabled`.
    symbolizer: &'static str,
    /// @brief Path of the program.
    path: Option<String>,
    /// @brief Whether there are names.
    symbolized: Option<bool>,
    /// @brief Why there are none.
    reason: Option<&'static str>,
}

/// @brief The standard error of the target.
#[derive(Serialize)]
struct Diagnostics {
    /// @brief How many bytes were captured.
    size: usize,
    /// @brief Whether they came close to the limit, so that some may be missing.
    near_limit: bool,
    /// @brief The bytes, escaped.
    text: String,
}

/// @brief Writes a number as `0x` and hexadecimal digits. Many readers of JSON
/// round a number of 64 bits.
///
/// @param value The number.
///
/// @param serializer Destination.
///
/// @return The result of writing.
///
/// @retval `Err(_)` The destination failed.
#[expect(
    clippy::ref_option,
    reason = "serde passes a reference to the field, whatever its type is"
)]
fn hexadecimal<S: Serializer>(value: &Option<u64>, serializer: S) -> Result<S::Ok, S::Error> {
    value
        .map(|value| format!("{value:#x}"))
        .serialize(serializer)
}

/// @brief Writes the frames one by one, without a copy of all of them.
///
/// @param frames The frames.
///
/// @param serializer Destination.
///
/// @return The result of writing.
///
/// @retval `Err(_)` The destination failed.
fn frames<S: Serializer>(frames: &[Frame], serializer: S) -> Result<S::Ok, S::Error> {
    serializer.collect_seq(frames.iter().map(|frame| {
        let source = frame.source.as_ref();
        Call {
            index: frame.index,
            pc: Some(frame.pc),
            function: frame.function.as_ref().map(Text::to_string),
            file: source.map(|source| source.file.to_string()),
            // The parser gives 0 for a line that the report does not have.
            line: source.map(|source| source.line).filter(|line| *line > 0),
            column: source.and_then(|source| source.column),
            module: frame.module.as_ref().map(Text::to_string),
            module_offset: frame.module_offset,
            build_id: frame.build_id.as_ref().map(Text::to_string),
        }
    }))
}

/// @brief Escapes a path.
///
/// @param path The path.
///
/// @return Printable ASCII.
fn escaped(path: &Path) -> String {
    Escaped::new(path.as_os_str().as_bytes()).to_string()
}

/// @brief Describes a stack.
///
/// @param stack The stack.
///
/// @return Its serialized form.
fn trace(stack: &Stack) -> Trace<'_> {
    Trace {
        role: match stack.role {
            StackRole::Error => "error",
            StackRole::FreedBy => "freed_by",
            StackRole::AllocatedBy => "allocated_by",
            StackRole::Other => "other",
        },
        frames: &stack.frames,
        omitted_frames: stack.omitted,
    }
}

/// @brief Describes a report.
///
/// @param report The report.
///
/// @return Its serialized form.
fn describe(report: &AsanReport) -> Report<'_> {
    Report {
        pid: report.pid,
        reports_seen: report.reports_seen,
        kind: report.kind.to_string(),
        access: report.access.map(|access| match access.kind {
            AccessKind::Read => "read",
            AccessKind::Write => "write",
        }),
        access_size: report.access.and_then(|access| access.size),
        address: report.address,
        pc: report.pc,
        thread: report.thread,
        hints: Remarks {
            address_in_zero_page: report.hints.address_in_zero_page,
            pc_in_zero_page: report.hints.pc_in_zero_page,
            high_address: report.hints.high_address,
        },
        summary: report.summary.as_ref().map(Text::to_string),
        stacks: report.stacks.iter().map(trace).collect(),
        omitted_stacks: report.omitted_stacks,
        omitted_lines: report.omitted_lines,
        truncated: report.truncated,
    }
}

impl Serialize for ReproReport {
    /// @brief Writes the object that `docs/cli.md` describes.
    ///
    /// @param serializer Destination.
    ///
    /// @return The result of writing.
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let result = &self.result;
        let (symbolizer, path) = match &self.symbolizer {
            Symbolizer::Program(path) => ("program", Some(escaped(path))),
            Symbolizer::NotFound => ("not_found", None),
            Symbolizer::Disabled => ("disabled", None),
        };
        Document {
            schema: SCHEMA,
            verdict: match result.verdict {
                Verdict::Completed { exit_code } => Ending::Completed { exit_code },
                Verdict::Crashed { signal } => Ending::Crashed {
                    signal: signal.number(),
                    signal_name: signal_name(signal),
                },
                Verdict::TimedOut => Ending::TimedOut,
            },
            finding: result.verdict.is_finding(),
            contradictory: result.is_contradictory(),
            elapsed_us: u64::try_from(result.elapsed.as_micros()).unwrap_or(u64::MAX),
            input: Input {
                path: escaped(&self.input),
                size: self.input_len,
            },
            target: escaped(&self.target),
            pid: self.pid,
            cleanup_complete: self.cleanup_complete,
            sanitizer: match &result.report {
                ReportOutcome::None => Sanitizer::None,
                ReportOutcome::Asan(report) => Sanitizer::Asan {
                    report: describe(report),
                },
                ReportOutcome::Malformed(error) => Sanitizer::Malformed {
                    error: error.to_string(),
                },
            },
            report_pid_matches: self.report_pid_matches(),
            symbolization: Symbolization {
                symbolizer,
                path,
                symbolized: self.symbolized(),
                reason: self.why_not_symbolized(),
            },
            warnings: self.warnings(),
            diagnostics: Diagnostics {
                size: result.diagnostics.len(),
                near_limit: self.capture_near_limit,
                text: Escaped::new(&result.diagnostics).to_string(),
            },
        }
        .serialize(serializer)
    }
}
