/*
 * @file refusals.rs
 * @brief Every error of the parser, and how it is displayed.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

//! @brief Every error of the parser, and how it is displayed.

use splicefuzz_triage::{HeaderPart, LimitKind, Limits, ParseError, parse_asan};

/// @brief Parses a text that must be refused.
///
/// @param text The text.
///
/// @return The error.
fn refusal(text: &str) -> ParseError {
    parse_asan(text.as_bytes(), &Limits::default()).unwrap_err()
}

#[test]
fn no_report() {
    for text in [
        "",
        "\n",
        "ERROR: AddressSanitizer: SEGV",
        "==ERROR: AddressSanitizer: SEGV",
        "1==ERROR: AddressSanitizer: SEGV",
        "==x1==ERROR: AddressSanitizer: SEGV",
        "==1==ERROR: AddressSanitizer failed to allocate 0x10 (16) bytes",
        "==1==ERROR: ThreadSanitizer: SEGV",
        "==1==WARNING: AddressSanitizer: SEGV",
    ] {
        assert_eq!(refusal(text), ParseError::NoReport, "{text}");
    }
}

#[test]
fn malformed_headers() {
    let long = "0x12345678901234567";
    let cases = [
        (String::new(), HeaderPart::Kind),
        (" : 0x1".to_owned(), HeaderPart::Kind),
        (
            " SEGV on unknown address zz".to_owned(),
            HeaderPart::Address,
        ),
        (
            format!(" SEGV on unknown address {long}"),
            HeaderPart::Address,
        ),
        (format!(" SEGV on address {long}"), HeaderPart::Address),
        (
            format!(" attempting double-free on {long}"),
            HeaderPart::Address,
        ),
        (format!(" odr-violation ({long})"), HeaderPart::Address),
        (
            " SEGV on address 0x (pc 0x1".to_owned(),
            HeaderPart::Address,
        ),
        (
            format!(" SEGV on address 0x1 at pc {long}"),
            HeaderPart::ProgramCounter,
        ),
        (
            " SEGV on address 0x1 (pc 1".to_owned(),
            HeaderPart::ProgramCounter,
        ),
        (
            " SEGV on address 0x1 at pc 0x1".to_owned(),
            HeaderPart::BasePointer,
        ),
        (
            format!(" SEGV on address 0x1 at pc 0x1 bp {long}"),
            HeaderPart::BasePointer,
        ),
        (
            " SEGV on address 0x1 at pc 0x1 bp 0x2".to_owned(),
            HeaderPart::StackPointer,
        ),
        (
            format!(" SEGV on address 0x1 at pc 0x1 bp 0x2 sp {long}"),
            HeaderPart::StackPointer,
        ),
        (
            " SEGV on address 0x1 (pc 0x1 bp 0x2 sp 0x3 Tx)".to_owned(),
            HeaderPart::Thread,
        ),
        (
            " attempting double-free on 0x1 in thread T4294967296".to_owned(),
            HeaderPart::Thread,
        ),
        (
            " out of memory (thread T99999999999999999999999)".to_owned(),
            HeaderPart::Thread,
        ),
        (" a\nREAD of size x".to_owned(), HeaderPart::AccessSize),
        (
            " a\nREAD of size 18446744073709551616".to_owned(),
            HeaderPart::AccessSize,
        ),
        (
            format!(" a\nWRITE of size 1 at {long}"),
            HeaderPart::Address,
        ),
        (
            " a\nREAD of size 1 at 0x1 thread Tx".to_owned(),
            HeaderPart::Thread,
        ),
    ];
    for (text, part) in cases {
        assert_eq!(
            refusal(&format!("==1==ERROR: AddressSanitizer:{text}")),
            ParseError::MalformedHeader { part },
            "{text}"
        );
    }
}

#[test]
fn a_process_number_has_32_bits() {
    let parse = |pid: &str| {
        let text = format!("=={pid}==ERROR: AddressSanitizer: SEGV\n");
        parse_asan(text.as_bytes(), &Limits::default()).map(|report| report.pid)
    };
    assert_eq!(parse("0"), Ok(0));
    assert_eq!(parse("4294967295"), Ok(u32::MAX));
    for pid in ["4294967296", "18446744073709551616", &"9".repeat(1000)] {
        assert_eq!(
            parse(pid),
            Err(ParseError::MalformedHeader {
                part: HeaderPart::ProcessId
            }),
            "{pid}"
        );
    }
}

#[test]
fn malformed_frames() {
    for frame in [
        "#0",
        "#0 ",
        "#0 zz",
        "#0 0x",
        "#0  0x1",
        "#4294967296 0x1",
        "#99999999999999999999999 0x1",
        "#0 0x12345678901234567",
        "#0 0x1zz",
        "#0 0x1 garbage",
        "#0 0x1  src/a.c:1",
        "#0 0x1/src/a.c:1",
        "#0 0x1 f (/a+0x1)",
        "#0 0x1  (/a+0x12345678901234567)",
        "#0 0x1 in f+0x12345678901234567 (/a+0x1)",
        "#0 0x1 in f (/a+0x1) (BuildId: 12",
        "#0 0x1 in f /a.c:4294967296",
        "#0 0x1 in f /a.c:1:4294967296",
        "#0 0x1 in f /a.c:4294967296:1",
        "#0 0x1  /a.c:4294967296",
    ] {
        let header = "x\n==1==ERROR: AddressSanitizer: SEGV\n";
        assert_eq!(
            refusal(&format!("{header}    {frame}\n")),
            ParseError::MalformedFrame { line: 3 },
            "{frame}"
        );
        // In another stack it is skipped and counted.
        let text =
            format!("{header}    #0 0x1\n\nfreed by thread T0 here:\n    {frame}\n    #1 0x2\n");
        let report = parse_asan(text.as_bytes(), &Limits::default()).unwrap();
        assert_eq!(report.stacks[1].omitted, 1, "{frame}");
        assert_eq!(report.stacks[1].frames[0].pc, 2, "{frame}");
    }
}

#[test]
fn errors_are_displayed_without_text_of_the_target() {
    let header = |part| ParseError::MalformedHeader { part };
    let limit = |limit| ParseError::LimitExceeded { limit, maximum: 9 };
    let cases = [
        (ParseError::NoReport, "no AddressSanitizer report found"),
        (
            header(HeaderPart::ProcessId),
            "the header of the report has no valid process number",
        ),
        (
            header(HeaderPart::Kind),
            "the header of the report has no valid kind of error",
        ),
        (
            header(HeaderPart::Address),
            "the header of the report has no valid address",
        ),
        (
            header(HeaderPart::ProgramCounter),
            "the header of the report has no valid program counter",
        ),
        (
            header(HeaderPart::BasePointer),
            "the header of the report has no valid base pointer",
        ),
        (
            header(HeaderPart::StackPointer),
            "the header of the report has no valid stack pointer",
        ),
        (
            header(HeaderPart::Thread),
            "the header of the report has no valid thread number",
        ),
        (
            header(HeaderPart::AccessSize),
            "the header of the report has no valid access size",
        ),
        (
            limit(LimitKind::ReportLength),
            "a report is longer than the limit of 9 bytes",
        ),
        (
            limit(LimitKind::LineLength),
            "a line is longer than the limit of 9 bytes",
        ),
        (
            ParseError::MalformedFrame { line: 7 },
            "line 7: malformed frame in the error stack",
        ),
    ];
    for (error, expected) in cases {
        let error: Box<dyn std::error::Error> = Box::new(error);
        assert_eq!(error.to_string(), expected);
    }
}
