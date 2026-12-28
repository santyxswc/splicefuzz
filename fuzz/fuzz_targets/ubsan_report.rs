/*
 * @file ubsan_report.rs
 * @brief Fuzzes the parser of UndefinedBehaviorSanitizer reports.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.7.0
 * @copyright Apache-2.0
 */

//! @brief Fuzzes the parser of UndefinedBehaviorSanitizer reports.
//!
//! Besides the absence of panics, it asserts that the result respects the limits, that
//! everything in it is displayed as printable ASCII, that no text without the words of
//! the sanitizer has a report, and that the same text always gives the same result.

#![no_main]

use std::fmt::{Debug, Display};

use libfuzzer_sys::fuzz_target;
use splicefuzz_triage::{Limits, ParseError, Text, UbsanKind, UbsanReport, parse_ubsan};

/// @brief Limits that a small input reaches.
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
        let printable = shown.bytes().all(|byte| (0x20..=0x7e).contains(&byte));
        assert!(printable, "{shown:?}");
    }
}

/// @brief Asserts the properties of a report.
///
/// @param report The report.
///
/// @param limits The limits it was read with.
fn check_report(report: &UbsanReport, limits: &Limits) {
    check_shown(&report.kind);
    let is_signal = matches!(report.kind, UbsanKind::Signal(_));
    assert_eq!(report.message.is_none(), is_signal);
    assert_eq!(report.pid.is_some(), is_signal);
    assert!(report.stacks.len() <= limits.max_stacks);
    let place = report.place.as_ref().map(|place| &place.file);
    let mut texts: Vec<&Text> = [report.message.as_ref(), report.summary.as_ref(), place]
        .into_iter()
        .flatten()
        .collect();
    for stack in &report.stacks {
        assert!(stack.frames.len() <= limits.max_frames);
        for frame in &stack.frames {
            let file = frame.source.as_ref().map(|source| &source.file);
            let names = [&frame.function, &frame.module, &frame.build_id];
            texts.extend(names.into_iter().flatten().chain(file));
        }
    }
    for text in texts {
        assert!(text.as_bytes().len() <= limits.max_name_len);
        check_shown(text);
    }
}

/// @brief Counts the lines that have the words of a header. Not all of them are one.
///
/// @param text The text.
///
/// @return The number.
fn candidates(text: &[u8]) -> usize {
    let has = |line: &[u8], words: &[u8]| line.windows(words.len()).any(|part| part == words);
    text.split(|byte| *byte == b'\n')
        .filter(|line| {
            has(line, b": runtime error: ") || has(line, b"==ERROR: UndefinedBehaviorSanitizer:")
        })
        .count()
}

fuzz_target!(|text: &[u8]| {
    let candidates = candidates(text);
    for limits in [Limits::default(), TIGHT] {
        let result = parse_ubsan(text, &limits);
        assert_eq!(result, parse_ubsan(text, &limits));
        match result {
            Ok(report) => {
                let seen = usize::try_from(report.reports_seen).expect("a small number");
                assert!((1..=candidates).contains(&seen));
                check_report(&report, &limits);
            }
            Err(error) => {
                assert!(error == ParseError::NoReport || candidates > 0);
                check_shown(&error);
            }
        }
    }
});
