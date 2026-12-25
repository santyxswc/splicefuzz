/*
 * @file fixtures.rs
 * @brief Compares the reports of real programs with what they say.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

//! @brief Compares the reports of real programs with what they say.

use std::collections::BTreeSet;
use std::fmt::{LowerHex, Write as _};
use std::fs;
use std::path::{Path, PathBuf};

use splicefuzz_triage::{AccessKind, AsanReport, Frame, Limits, ParseError, parse_asan};

use crate::check::check_report;
use crate::expected::REPORTS;

/// @brief Fixtures that have no AddressSanitizer report.
const NO_REPORT: &[&str] = &[
    "no-report.allocation-warning",
    "no-report.clean-run",
    "no-report.leak.symbolized",
    "no-report.leak.unsymbolized",
    "no-report.nested-error",
    "no-report.shadow-memory-failure",
    "no-report.ubsan",
    "no-report.ubsan-stack",
];

/// @brief Gives the directory of the fixtures.
///
/// @return Its path.
fn directory() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/asan")
}

/// @brief Reads a fixture.
///
/// @param name Its file name without the extension.
///
/// @return The contents.
pub fn read(name: &str) -> Vec<u8> {
    fs::read(directory().join(format!("{name}.txt"))).unwrap()
}

/// @brief Lists the fixtures on disk.
///
/// @return The names without the extension.
pub fn names() -> BTreeSet<String> {
    fs::read_dir(directory())
        .unwrap()
        .filter_map(|entry| {
            let name = entry.unwrap().file_name().into_string().unwrap();
            Some(name.strip_suffix(".txt")?.to_owned())
        })
        .collect()
}

/// @brief Parses a report with the default limits.
///
/// @param text The report.
///
/// @return The result.
///
/// @pre The report is valid.
pub fn parse(text: &[u8]) -> AsanReport {
    let limits = Limits::default();
    let report = parse_asan(text, &limits).unwrap();
    check_report(&report, &limits);
    report
}

/// @brief Writes an optional number the way the runtime writes an address.
///
/// @param value The number.
///
/// @return Its digits, or a dash.
fn address(value: Option<impl LowerHex>) -> String {
    value.map_or_else(|| "-".to_owned(), |value| format!("{value:#014x}"))
}

/// @brief Writes a frame as one line, with the names of its parts.
///
/// @param frame The frame.
///
/// @return The line.
pub fn describe_frame(frame: &Frame) -> String {
    let mut line = format!("#{} {}", frame.index, address(Some(frame.pc)));
    if let Some(function) = &frame.function {
        write!(line, " fn={function}").unwrap();
    }
    if let Some(module) = &frame.module {
        write!(line, " module={module}").unwrap();
    }
    if let Some(offset) = frame.module_offset {
        write!(line, " offset={offset:#x}").unwrap();
    }
    if let Some(build_id) = &frame.build_id {
        write!(line, " build={build_id}").unwrap();
    }
    if let Some(source) = &frame.source {
        let column = source
            .column
            .map_or_else(|| "-".to_owned(), |column| column.to_string());
        write!(line, " source={}:{}:{column}", source.file, source.line).unwrap();
    }
    line
}

/// @brief Writes the header and the access of a report as one line.
///
/// @param report The report.
///
/// @return The line.
pub fn describe_header(report: &AsanReport) -> String {
    let access = report.access.map_or_else(
        || "-".to_owned(),
        |access| {
            let kind = match access.kind {
                AccessKind::Read => "READ",
                AccessKind::Write => "WRITE",
            };
            access
                .size
                .map_or_else(|| kind.to_owned(), |size| format!("{kind} {size}"))
        },
    );
    let thread = report
        .thread
        .map_or_else(|| "-".to_owned(), |thread| thread.to_string());
    let hints: Vec<&str> = [
        (report.hints.address_in_zero_page, "address"),
        (report.hints.pc_in_zero_page, "pc"),
        (report.hints.high_address, "high"),
    ]
    .into_iter()
    .filter_map(|(set, name)| set.then_some(name))
    .collect();
    let hints = if hints.is_empty() {
        "-".to_owned()
    } else {
        hints.join(" ")
    };
    format!(
        "{}; access {access}; address {}; pc {}; bp {}; sp {}; thread {thread}; hints {hints}",
        report.kind,
        address(report.address),
        address(report.pc),
        address(report.bp),
        address(report.sp),
    )
}

/// @brief Writes a report in the form of the table of expectations: the first
/// three frames and the last one of the error stack, and the first two of the
/// others.
///
/// @param report The report.
///
/// @return The lines.
fn describe(report: &AsanReport) -> Vec<String> {
    let mut lines = vec![
        format!("pid {}, reports {}", report.pid, report.reports_seen),
        describe_header(report),
    ];
    if let Some(summary) = &report.summary {
        lines.push(format!("summary {summary}"));
    }
    for (at, stack) in report.stacks.iter().enumerate() {
        lines.push(format!("{:?} {}", stack.role, stack.frames.len()));
        assert_eq!(stack.omitted, 0);
        for (number, frame) in stack.frames.iter().enumerate() {
            assert_eq!(usize::try_from(frame.index).unwrap(), number);
        }
        let error = report.error_stack().is_some() && at == 0;
        let shown = if error { 3 } else { 2 };
        lines.extend(stack.frames.iter().take(shown).map(describe_frame));
        if error && stack.frames.len() > shown {
            lines.extend(stack.frames.last().map(describe_frame));
        }
    }
    lines
}

#[test]
fn every_report_says_what_is_expected() {
    for (name, expected) in REPORTS {
        let report = parse(&read(name));
        assert_eq!(describe(&report), *expected, "{name}");
        assert!(!report.truncated, "{name}");
        assert_eq!(report.omitted_stacks, 0, "{name}");
        assert_eq!(report.omitted_lines, 0, "{name}");
    }
}

#[test]
fn other_output_has_no_report() {
    for name in NO_REPORT {
        assert_eq!(
            parse_asan(&read(name), &Limits::default()),
            Err(ParseError::NoReport),
            "{name}"
        );
    }
}

#[test]
fn every_fixture_is_in_a_table() {
    let listed: BTreeSet<String> = REPORTS
        .iter()
        .map(|(name, _)| *name)
        .chain(NO_REPORT.iter().copied())
        .map(str::to_owned)
        .collect();
    assert_eq!(listed, names());
}

#[test]
fn a_report_is_found_among_other_output() {
    let report = read("heap-use-after-free.symbolized");
    let expected = parse(&report);
    let leak = read("no-report.leak.symbolized");
    let undefined = read("no-report.ubsan-stack");
    let failure = read("no-report.shadow-memory-failure");

    for before in [&leak, &undefined, &failure] {
        for after in [&leak, &undefined, &failure] {
            let text = [&before[..], &report, after].concat();
            assert_eq!(parse(&text), expected);
        }
    }
    // The target wrote half a line before it crashed. The runtime starts with
    // a line of its own, so the header is not affected.
    assert_eq!(parse(&[b"reading 12", &report[..]].concat()), expected);
}

#[test]
fn a_report_without_summary_ends_at_the_next_one() {
    let report = read("heap-use-after-free.symbolized");
    let end = report
        .windows(8)
        .position(|window| window == b"SUMMARY:")
        .unwrap();
    let report = &report[..end];
    let expected = parse(report);
    assert_eq!(expected.summary, None);
    assert_eq!(expected.stacks.len(), 3);

    for name in ["no-report.leak.symbolized", "no-report.ubsan-stack"] {
        assert_eq!(parse(&[report, &read(name)].concat()), expected, "{name}");
    }
    for end in [
        "==1==ABORTING\n",
        "SUMMARY: UndefinedBehaviorSanitizer: x\n",
    ] {
        let text = [report, end.as_bytes(), b"    #0 0x1 in f /a.c:1\n"].concat();
        assert_eq!(parse(&text), expected, "{end}");
    }
}

#[test]
fn windows_line_ends_change_nothing() {
    let report = read("heap-use-after-free.mixed");
    let text = String::from_utf8(report.clone()).unwrap();
    assert_eq!(parse(text.replace('\n', "\r\n").as_bytes()), parse(&report));
}
