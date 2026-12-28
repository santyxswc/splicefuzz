/*
 * @file check.rs
 * @brief Properties of every report, whatever the text.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

//! @brief Properties of every report, whatever the text.

use splicefuzz_triage::{
    AsanReport, ErrorKind, Limits, ParseError, Stack, StackRole, Text, parse_asan,
};

/// @brief Asserts that a text displays as printable ASCII and is short enough.
///
/// @param text The text.
///
/// @param limits The limits it was read with.
pub fn check_text(text: &Text, limits: &Limits) {
    assert!(text.as_bytes().len() <= limits.max_name_len);
    for shown in [text.to_string(), format!("{text:?}")] {
        assert!(is_printable(&shown), "{shown:?}");
    }
}

/// @brief Tells whether a text is only printable ASCII.
///
/// @param text The text.
///
/// @return `false` if it has any other character, a line feed too.
pub fn is_printable(text: &str) -> bool {
    text.bytes().all(|byte| (0x20..=0x7e).contains(&byte))
}

/// @brief Asserts that a report respects the limits and can be displayed.
///
/// @param report The report.
///
/// @param limits The limits it was read with.
pub fn check_report(report: &AsanReport, limits: &Limits) {
    assert!(is_printable(&report.kind.to_string()));
    if let ErrorKind::Other(text) = &report.kind {
        assert!(!text.as_bytes().is_empty() || limits.max_name_len == 0);
        check_text(text, limits);
    }
    if let Some(summary) = &report.summary {
        check_text(summary, limits);
    }
    check_stacks(&report.stacks, limits);
}

/// @brief Asserts that stacks respect the limits and can be displayed.
///
/// @param stacks The stacks.
///
/// @param limits The limits they were read with.
pub fn check_stacks(stacks: &[Stack], limits: &Limits) {
    assert!(stacks.len() <= limits.max_stacks);
    for (at, stack) in stacks.iter().enumerate() {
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

/// @brief Parses a text and checks what comes out, an error too.
///
/// @param text The text.
///
/// @param limits The limits.
///
/// @return Whether there was a report.
pub fn check_input(text: &[u8], limits: &Limits) -> bool {
    let headers = headers(text);
    match parse_asan(text, limits) {
        Ok(report) => {
            // It is the last one, and all of them were counted.
            assert_eq!(usize::try_from(report.reports_seen), Ok(headers.len()));
            let pid = str::from_utf8(headers[headers.len() - 1]).unwrap();
            assert_eq!(pid.parse(), Ok(report.pid));
            check_report(&report, limits);
            true
        }
        Err(error) => {
            assert_eq!(error == ParseError::NoReport, headers.is_empty());
            assert!(is_printable(&error.to_string()));
            false
        }
    }
}
