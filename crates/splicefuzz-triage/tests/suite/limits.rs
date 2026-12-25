/*
 * @file limits.rs
 * @brief Reports that go over a limit.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

//! @brief Reports that go over a limit.

use splicefuzz_triage::{LimitKind, Limits, ParseError, parse_asan};

use crate::check::check_report;

/// @brief A header without values.
const HEADER: &str = "==1==ERROR: AddressSanitizer: SEGV\n";

#[test]
fn frames_beyond_the_limit_are_counted_and_not_read() {
    let limits = Limits {
        max_frames: 2,
        ..Limits::default()
    };
    // The last one would be an error if it was read.
    let text = format!("{HEADER}    #0 0x1\n    #1 0x2\n    #2 0x3\n    #3 zz\n");
    let report = parse_asan(text.as_bytes(), &limits).unwrap();
    assert_eq!(report.stacks[0].frames.len(), 2);
    assert_eq!(report.stacks[0].omitted, 2);
}

#[test]
fn stacks_beyond_the_limit_are_counted() {
    let limits = Limits {
        max_stacks: 1,
        ..Limits::default()
    };
    let text = format!("{HEADER}    #0 0x1\n\n    #0 0x2\n    #1 0x2\n\n    #0 zz\n");
    let report = parse_asan(text.as_bytes(), &limits).unwrap();
    assert_eq!(report.stacks.len(), 1);
    assert_eq!(report.omitted_stacks, 2);

    let limits = Limits {
        max_stacks: 0,
        ..Limits::default()
    };
    let report = parse_asan(text.as_bytes(), &limits).unwrap();
    assert_eq!(report.error_stack(), None);
    assert_eq!(report.omitted_stacks, 3);
}

#[test]
fn names_are_cut() {
    let limits = Limits {
        max_name_len: 3,
        ..Limits::default()
    };
    let text = "==1==ERROR: AddressSanitizer: future\n    #0 0x1 in main /src/a.c:4:8\n\
                SUMMARY: AddressSanitizer: abc\n";
    let report = parse_asan(text.as_bytes(), &limits).unwrap();
    check_report(&report, &limits);
    assert_eq!(report.kind.to_string(), r"fut\[3 bytes omitted]");
    let frame = &report.stacks[0].frames[0];
    let function = frame.function.as_ref().unwrap();
    assert_eq!(function.as_bytes(), b"mai");
    assert_eq!(function.omitted(), 1);
    assert_eq!(function.to_string(), r"mai\[1 byte omitted]");
    let source = frame.source.as_ref().unwrap();
    assert_eq!(source.file.omitted(), 5);
    // What follows the name is not lost.
    assert_eq!((source.line, source.column), (4, Some(8)));
    assert_eq!(report.summary.unwrap().omitted(), 0);
}

#[test]
fn a_long_report_is_read_up_to_a_complete_line() {
    let text = format!("before\n{HEADER}    #0 0x11\n    #1 0x22\nSUMMARY: AddressSanitizer: a\n");
    let start = "before\n".len();
    let complete = text.len() - start;
    let parse = |max_report_len| {
        let limits = Limits {
            max_report_len,
            ..Limits::default()
        };
        parse_asan(text.as_bytes(), &limits)
    };
    let whole = parse(complete).unwrap();
    assert!(!whole.truncated);
    assert!(whole.summary.is_some());

    for length in 0..complete {
        let kept = &text[start..start + length];
        let Some(end) = kept.rfind('\n') else {
            assert_eq!(
                parse(length),
                Err(ParseError::LimitExceeded {
                    limit: LimitKind::ReportLength,
                    maximum: length
                })
            );
            continue;
        };
        let report = parse(length).unwrap();
        let mut expected = parse_asan(&kept.as_bytes()[..end], &Limits::default()).unwrap();
        assert!(report.truncated, "{length}");
        expected.truncated = true;
        assert_eq!(report, expected, "{length}");
    }
}

#[test]
fn what_follows_the_summary_does_not_truncate_it() {
    let report = format!("{HEADER}SUMMARY: AddressSanitizer: a\n");
    let limits = Limits {
        max_report_len: report.len() + 1,
        ..Limits::default()
    };
    let text = report + &"noise\n".repeat(100);
    assert!(!parse_asan(text.as_bytes(), &limits).unwrap().truncated);
}

#[test]
fn a_long_line_is_skipped_unless_it_is_needed() {
    let limits = Limits {
        max_line_len: 40,
        ..Limits::default()
    };
    let long = "x".repeat(41);
    let error = Err(ParseError::LimitExceeded {
        limit: LimitKind::LineLength,
        maximum: 40,
    });

    let text = format!("{long}\n{HEADER}{long}\n    #0 0x1\n");
    let report = parse_asan(text.as_bytes(), &limits).unwrap();
    assert_eq!(report.omitted_lines, 1);
    assert_eq!(report.stacks[0].frames.len(), 1);

    let text = format!("==1==ERROR: AddressSanitizer: {long}\n");
    assert_eq!(parse_asan(text.as_bytes(), &limits), error);

    let frame = format!("    #0 0x1 in {long} /a.c:1\n");
    assert_eq!(
        parse_asan(format!("{HEADER}{frame}").as_bytes(), &limits),
        error
    );

    let text = format!("{HEADER}    #0 0x1\n\n{frame}    #1 0x2\n");
    let report = parse_asan(text.as_bytes(), &limits).unwrap();
    assert_eq!(report.stacks[1].omitted, 1);
    assert_eq!(report.stacks[1].frames[0].pc, 2);
    assert_eq!(report.omitted_lines, 0);
}

/// @brief Repeats a piece up to 10 MiB after a header.
///
/// @param piece The piece.
///
/// @return The text.
fn huge(piece: &str) -> Vec<u8> {
    let count = (10 << 20) / piece.len();
    format!("{HEADER}{}", piece.repeat(count)).into_bytes()
}

#[test]
fn ten_mebibytes_stay_inside_the_limits() {
    let default = Limits::default();
    let unbounded = Limits {
        max_report_len: usize::MAX,
        max_line_len: usize::MAX,
        ..default
    };

    // The default length of a report cuts it first.
    let text = huge("    #1 0x1\n");
    let report = parse_asan(&text, &default).unwrap();
    assert!(report.truncated);
    assert_eq!(report.stacks.len(), 1);
    assert_eq!(report.stacks[0].frames.len(), default.max_frames);

    // Close to a million frames, and every one is accounted for.
    let report = parse_asan(&text, &unbounded).unwrap();
    let total = (10 << 20) / "    #1 0x1\n".len();
    assert!(total > 950_000);
    assert_eq!(report.stacks[0].omitted, total - default.max_frames);

    let report = parse_asan(&huge("    #0 0x1\n"), &unbounded).unwrap();
    assert_eq!(report.stacks.len(), default.max_stacks);
    assert_eq!(report.omitted_stacks, total - default.max_stacks);

    // Searches that begin again and again, in one line and in many.
    for piece in [
        "1==ERROR: AddressSanitizer:",
        "==1==ERROR:",
        "9",
        " (",
        "SUMMARY: ",
        "==1==ERROR: AddressSanitizer\n",
    ] {
        let mut text = huge(piece);
        // Once without a header, so that all of it is searched for one.
        text[0] = b'x';
        assert_eq!(
            parse_asan(&text, &unbounded),
            Err(ParseError::NoReport),
            "{piece}"
        );
        text[0] = b'=';
        let report = parse_asan(&text, &unbounded).unwrap();
        check_report(&report, &unbounded);
        assert_eq!(report.stacks, []);
    }

    // A header in every line.
    let header = "==2==ERROR: AddressSanitizer: a\n";
    let report = parse_asan(&huge(header), &default).unwrap();
    assert_eq!(report.pid, 2);
    let total = (10 << 20) / header.len() + 1;
    assert_eq!(usize::try_from(report.reports_seen), Ok(total));

    // One frame that takes all of it.
    let mut text = format!("{HEADER}    #0 0x1 in ").into_bytes();
    text.extend(" (+0x1:1".repeat((10 << 20) / 8).bytes());
    let report = parse_asan(&text, &unbounded).unwrap();
    check_report(&report, &unbounded);
    assert!(
        report.stacks[0].frames[0]
            .function
            .as_ref()
            .unwrap()
            .omitted()
            > 10_000_000
    );
    // With the default limits the cut leaves only the header.
    let report = parse_asan(&text, &default).unwrap();
    assert!(report.truncated);
    assert_eq!(report.stacks, []);
}
