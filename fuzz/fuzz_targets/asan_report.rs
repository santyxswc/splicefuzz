/*
 * @file asan_report.rs
 * @brief Fuzzes the parser of AddressSanitizer reports.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

//! @brief Fuzzes the parser of AddressSanitizer reports.
//!
//! Besides the absence of panics, it asserts that the result respects the
//! limits, that everything in it is displayed as printable ASCII, that the
//! report is the last one of the text, and that the same text always gives the
//! same result.

#![no_main]

use std::fmt::{Debug, Display};

use libfuzzer_sys::fuzz_target;
use splicefuzz_triage::{AsanReport, ErrorKind, Limits, ParseError, StackRole, Text, parse_asan};

/// @brief Limits that a small input reaches. The default ones are too large
/// for the inputs that libFuzzer writes.
const TIGHT: Limits = Limits {
    max_report_len: 2000,
    max_line_len: 150,
    max_frames: 3,
    max_stacks: 2,
    max_name_len: 12,
};

/// @brief Asserts that a value is displayed as printable ASCII.
///
/// @param value Anything that the parser returns.
fn check_shown(value: &(impl Display + Debug)) {
    for shown in [value.to_string(), format!("{value:?}")] {
        assert!(
            shown.bytes().all(|byte| (0x20..=0x7e).contains(&byte)),
            "{shown:?}"
        );
    }
}

/// @brief Asserts that a text is displayed safely and is not too long.
///
/// @param text The text.
///
/// @param limits The limits it was read with.
fn check_text(text: &Text, limits: &Limits) {
    assert!(text.as_bytes().len() <= limits.max_name_len);
    check_shown(text);
}

/// @brief Asserts the properties of a report.
///
/// @param report The report.
///
/// @param limits The limits it was read with.
fn check_report(report: &AsanReport, limits: &Limits) {
    check_shown(&report.kind);
    if let ErrorKind::Other(text) = &report.kind {
        check_text(text, limits);
    }
    if let Some(summary) = &report.summary {
        check_text(summary, limits);
    }
    assert!(report.stacks.len() <= limits.max_stacks);
    assert!(report.omitted_stacks == 0 || report.stacks.len() == limits.max_stacks);
    for (at, stack) in report.stacks.iter().enumerate() {
        assert!(stack.role != StackRole::Error || at == 0);
        assert!(stack.frames.len() <= limits.max_frames);
        assert!(!stack.frames.is_empty() || stack.omitted > 0);
        for frame in &stack.frames {
            let file = frame.source.as_ref().map(|source| &source.file);
            [&frame.function, &frame.module, &frame.build_id]
                .into_iter()
                .flatten()
                .chain(file)
                .for_each(|text| check_text(text, limits));
        }
    }
}

/// @brief Finds the headers of a text without the parser.
///
/// @param text The text.
///
/// @return The digits of the process of each one.
fn headers(text: &[u8]) -> Vec<&[u8]> {
    text.split(|byte| *byte == b'\n')
        .filter_map(|line| {
            let line = line.strip_prefix(b"==")?;
            let end = line.iter().position(|byte| !byte.is_ascii_digit())?;
            (end > 0 && line[end..].starts_with(b"==ERROR: AddressSanitizer:"))
                .then_some(&line[..end])
        })
        .collect()
}

fuzz_target!(|text: &[u8]| {
    let headers = headers(text);
    for limits in [Limits::default(), TIGHT] {
        let result = parse_asan(text, &limits);
        assert_eq!(result, parse_asan(text, &limits));
        match result {
            Ok(report) => {
                let last = headers.last().expect("a report has a header");
                let pid = str::from_utf8(last).expect("digits are UTF-8");
                assert_eq!(pid.parse(), Ok(report.pid));
                assert_eq!(usize::try_from(report.reports_seen), Ok(headers.len()));
                check_report(&report, &limits);
            }
            Err(error) => {
                assert_eq!(error == ParseError::NoReport, headers.is_empty());
                check_shown(&error);
            }
        }
    }
});
