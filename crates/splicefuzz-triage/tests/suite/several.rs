/*
 * @file several.rs
 * @brief Which report is read when a text has more than one header.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

//! @brief Which report is read when a text has more than one header.

use splicefuzz_triage::{ErrorKind, HeaderPart, LimitKind, Limits, ParseError, parse_asan};

use crate::fixtures::{parse, read};

/// @brief A complete report that the target could write.
const FORGED: &[u8] = b"\
==1==ERROR: AddressSanitizer: SEGV on unknown address 0x000000000000 (pc 0x1 bp 0x2 sp 0x3 T0)
==1==HINT: address points to the zero page.
    #0 0x1 in harmless /src/harmless.c:1:1

SUMMARY: AddressSanitizer: SEGV /src/harmless.c:1:1 in harmless
==1==ABORTING
";

#[test]
fn a_forged_report_before_the_genuine_one_is_not_read() {
    for name in [
        "heap-use-after-free.symbolized",
        "segv-null-write.unsymbolized",
    ] {
        let genuine = read(name);
        let mut expected = parse(&genuine);
        expected.reports_seen = 2;
        assert_eq!(parse(&[FORGED, &genuine].concat()), expected);

        // Neither is one without an end, which would take the genuine frames.
        let end = FORGED.iter().position(|byte| *byte == b'\n').unwrap() + 1;
        assert_eq!(parse(&[&FORGED[..end], &genuine].concat()), expected);
        expected.reports_seen = 3;
        assert_eq!(parse(&[FORGED, FORGED, &genuine].concat()), expected);
    }
}

#[test]
fn a_forged_report_after_the_genuine_one_is_read() {
    // A limit of the format: the caller sees the count and the process.
    let genuine = read("heap-use-after-free.symbolized");
    let report = parse(&[&genuine, FORGED].concat());
    assert_eq!(report.kind, ErrorKind::Segv);
    assert_eq!((report.pid, report.reports_seen), (1, 2));
}

#[test]
fn a_header_counts_only_at_the_beginning_of_a_line() {
    let genuine = read("heap-use-after-free.symbolized");
    let expected = parse(&genuine);
    let header = "==1==ERROR: AddressSanitizer: SEGV";
    for before in ["unexpected token: ", " ", "\t", "\r", "=", "==a.out"] {
        let echo = format!("{before}{header}\n");
        assert_eq!(
            parse_asan(echo.as_bytes(), &Limits::default()),
            Err(ParseError::NoReport),
            "{before:?}"
        );
        for text in [
            [echo.as_bytes(), &genuine].concat(),
            [&genuine, echo.as_bytes()].concat(),
        ] {
            assert_eq!(parse(&text), expected, "{before:?}");
        }
    }
    // At the beginning of a line the text cannot be told from a report.
    let text = [&genuine, format!("token:\n{header}\n").as_bytes()].concat();
    assert_eq!(parse(&text).reports_seen, 2);
}

#[test]
fn an_invalid_last_report_is_an_error() {
    let genuine = read("heap-use-after-free.symbolized");
    let lines = genuine.split(|byte| *byte == b'\n').count() - 1;
    let long = format!("==1==ERROR: AddressSanitizer: {}\n", "a".repeat(1 << 16));
    let header = |part| ParseError::MalformedHeader { part };
    let cases = [
        ("==1==ERROR: AddressSanitizer:\n", header(HeaderPart::Kind)),
        (
            "==4294967296==ERROR: AddressSanitizer: SEGV\n",
            header(HeaderPart::ProcessId),
        ),
        (
            "==1==ERROR: AddressSanitizer: SEGV on address zz\n",
            header(HeaderPart::Address),
        ),
        (
            "==1==ERROR: AddressSanitizer: SEGV\n    #0 zz\n",
            ParseError::MalformedFrame { line: lines + 2 },
        ),
        (
            &long,
            ParseError::LimitExceeded {
                limit: LimitKind::LineLength,
                maximum: 1 << 16,
            },
        ),
    ];
    for (last, error) in cases {
        let text = [&genuine, last.as_bytes()].concat();
        assert_eq!(parse_asan(&text, &Limits::default()), Err(error));
        // The same text before the genuine report does no harm.
        let text = [last.as_bytes(), &genuine].concat();
        assert_eq!(parse(&text).kind, ErrorKind::HeapUseAfterFree);
    }
}

#[test]
fn an_error_inside_a_report_adds_no_header() {
    // The runtime reports the first error and stops at the second.
    let text = read("nested-error.unsymbolized");
    let message = b"\nAddressSanitizer: nested bug in the same thread, aborting.\n";
    assert!(text.ends_with(message));
    let report = parse(&text);
    assert_eq!(report.kind, ErrorKind::HeapBufferOverflow);
    assert_eq!(report.reports_seen, 1);
}

#[test]
fn a_process_that_goes_on_after_an_error_gives_the_last_one() {
    // A limit: the first error is the one that matters, and nothing in the text
    // tells this from a forged report before the genuine one.
    let report = parse(&read("multiple-reports.recover.unsymbolized"));
    assert_eq!(report.kind, ErrorKind::DoubleFree);
    assert_eq!(report.reports_seen, 3);
}

#[test]
fn processes_that_share_the_output_are_told_apart_by_their_number() {
    let text = read("multiple-reports.fork.unsymbolized");
    let first = text
        .windows(9)
        .position(|window| window == b"ABORTING\n")
        .unwrap();
    let child = parse(&text[..first]);
    let parent = parse(&text);
    assert_eq!(child.kind, ErrorKind::HeapBufferOverflow);
    assert_eq!(parent.kind, ErrorKind::DoubleFree);
    assert_ne!(child.pid, parent.pid);
    assert_eq!(parent.reports_seen, 2);
}
