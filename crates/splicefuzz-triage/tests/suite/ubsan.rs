/*
 * @file ubsan.rs
 * @brief Reports of UndefinedBehaviorSanitizer: real ones, other forms, refusals and
 * limits.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.7.0
 * @copyright Apache-2.0
 */

//! @brief Reports of UndefinedBehaviorSanitizer: real ones, other forms, refusals and
//! limits.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use splicefuzz_triage::{
    AccessKind, HeaderPart, LimitKind, Limits, ParseError, UbsanKind, UbsanReport, parse_ubsan,
};

use crate::check::{check_stacks, check_text, is_printable};
use crate::fixtures::describe_frame;
use crate::ubsan_expected::REPORTS;

/// @brief Fixtures without a report.
const NO_REPORT: &[&str] = &["no-report.minimal-runtime"];

/// @brief Gives the directory of the fixtures.
///
/// @return Its path.
fn directory() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/ubsan")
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

/// @brief Asserts that a report respects the limits and can be displayed.
///
/// @param report The report.
///
/// @param limits The limits it was read with.
pub fn check_report(report: &UbsanReport, limits: &Limits) {
    assert!(is_printable(&report.kind.to_string()));
    assert!(report.reports_seen > 0);
    let file = report.place.as_ref().map(|place| &place.file);
    [report.message.as_ref(), report.summary.as_ref(), file]
        .into_iter()
        .flatten()
        .for_each(|text| check_text(text, limits));
    check_stacks(&report.stacks, limits);
}

/// @brief Parses a report with the default limits.
///
/// @param text The text.
///
/// @return What it says.
///
/// @pre The report is valid.
#[track_caller]
fn parse(text: &str) -> UbsanReport {
    let limits = Limits::default();
    let report = parse_ubsan(text.as_bytes(), &limits).unwrap();
    check_report(&report, &limits);
    report
}

/// @brief Parses a text that is refused.
///
/// @param text The text.
///
/// @return Why.
#[track_caller]
fn refusal(text: &str) -> ParseError {
    parse_ubsan(text.as_bytes(), &Limits::default()).unwrap_err()
}

/// @brief Writes the place of a report.
///
/// @param report The report.
///
/// @return The file, the line and the column, or a dash.
fn place(report: &UbsanReport) -> String {
    report.place.as_ref().map_or_else(
        || "-".to_owned(),
        |place| {
            let column = place.column.map_or(String::new(), |it| format!(":{it}"));
            format!("{}:{}{column}", place.file, place.line)
        },
    )
}

/// @brief Writes a report in the form of the table of expectations.
///
/// @param report The report.
///
/// @return The lines: the kind and the place, the values, the message, and the first two
/// frames and the last one.
fn describe(report: &UbsanReport) -> Vec<String> {
    let access = report.access.map(|access| {
        assert_eq!(access.size, None);
        access.kind
    });
    let hex = |value: Option<u64>| value.map_or("-".to_owned(), |value| format!("{value:#x}"));
    let mut lines = vec![
        format!("{} at {}", report.kind, place(report)),
        format!(
            "access {}; address {}; pc {}; pid {:?}; zero page {}",
            match access {
                Some(AccessKind::Read) => "read",
                Some(AccessKind::Write) => "write",
                None => "-",
            },
            hex(report.address),
            hex(report.pc),
            report.pid,
            report.hints.address_in_zero_page
        ),
    ];
    lines.extend(report.message.as_ref().map(ToString::to_string));
    let stack = report.error_stack().unwrap();
    assert_eq!(report.stacks.len(), 1);
    lines.push(format!("{} frames", stack.frames.len()));
    lines.extend(stack.frames.iter().take(2).map(describe_frame));
    lines.extend(stack.frames.last().map(describe_frame));
    lines
}

#[test]
fn every_report_says_what_is_expected() {
    for (name, expected) in REPORTS {
        let limits = Limits::default();
        let report = parse_ubsan(&read(name), &limits).unwrap();
        check_report(&report, &limits);
        assert_eq!(describe(&report), *expected, "{name}");
        assert_eq!(report.reports_seen, 1, "{name}");
        assert!(report.summary.is_some(), "{name}");
        assert!(!report.truncated, "{name}");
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
fn other_output_has_no_report() {
    for name in NO_REPORT {
        let result = parse_ubsan(&read(name), &Limits::default());
        assert_eq!(result, Err(ParseError::NoReport), "{name}");
    }
    for name in crate::fixtures::names() {
        let result = parse_ubsan(&crate::fixtures::read(&name), &Limits::default());
        assert_eq!(
            result.is_ok(),
            name.starts_with("no-report.ubsan"),
            "{name}"
        );
    }
}

#[test]
fn every_sentence_of_the_runtime_has_its_kind() {
    use UbsanKind as Kind;
    let table = [
        (
            "unsigned integer overflow: 0 - 1 cannot be represented in type 'unsigned int'",
            Kind::UnsignedIntegerOverflow,
        ),
        (
            "negation of 1 cannot be represented in type 'unsigned int'",
            Kind::UnsignedIntegerOverflow,
        ),
        (
            "load of value 7, which is not a valid value for type 'bool'",
            Kind::InvalidBoolLoad,
        ),
        (
            "addition of unsigned offset to 0xffffffffffffffff overflowed to 0x000000000001",
            Kind::PointerOverflow,
        ),
        (
            "subtraction of unsigned offset from 0x000000000001 overflowed to 0xffffffffffffffff",
            Kind::PointerOverflow,
        ),
        (
            "applying zero offset to null pointer",
            Kind::NullPointerOffset,
        ),
        (
            "applying non-zero offset to non-null pointer 0x000000000001 produced null pointer",
            Kind::NullPointerOffset,
        ),
        (
            "reference binding to null pointer of type 'int'",
            Kind::NullPointerUse,
        ),
        (
            "member call on null pointer of type 'A'",
            Kind::NullPointerUse,
        ),
        (
            "constructor call on misaligned address 0x000000000001 for type 'A', which requires 8 byte alignment",
            Kind::MisalignedPointerUse,
        ),
        (
            "store to address 0x000000000008 with insufficient space for an object of type 'int'",
            Kind::InsufficientObjectSize,
        ),
        (
            "downcast of address 0x000000000008 which does not point to an object of type 'B'",
            Kind::DynamicTypeMismatch,
        ),
        ("upcast of null pointer of type 'B'", Kind::NullPointerUse),
        (
            "cast to virtual base of null pointer of type 'B'",
            Kind::NullPointerUse,
        ),
        (
            "_Nonnull binding to null pointer of type 'int *'",
            Kind::NullPointerUse,
        ),
        (
            "dynamic operation on address 0x000000000008 which does not point to an object of type 'B'",
            Kind::DynamicTypeMismatch,
        ),
        ("access out of bounds", Kind::LocalOutOfBounds),
        (
            "assumption is violated during execution",
            Kind::InvalidBuiltinUse,
        ),
        (
            "passing zero to __builtin_ctz(), which is not a valid argument",
            Kind::InvalidBuiltinUse,
        ),
        (
            "invalid ObjC cast, object is a 'A', but expected a 'B'",
            Kind::InvalidObjcCast,
        ),
    ];
    for (message, kind) in table {
        let report = parse(&format!("a.c:1:2: runtime error: {message}\n"));
        assert_eq!(report.kind, kind, "{message}");
        assert_eq!(report.message.unwrap().as_bytes(), message.as_bytes());
        // The words of the sentence are not looked for in the middle of another one.
        let text = format!("a.c:1:2: runtime error: x {message}\n");
        if let Ok(report) = parse_ubsan(text.as_bytes(), &Limits::default()) {
            assert_eq!(report.kind, kind);
            assert_eq!(kind, Kind::FloatCastOverflow);
        }
    }
}

#[test]
fn a_signal_can_be_of_a_kind_that_is_not_known() {
    let report =
        parse("==7==ERROR: UndefinedBehaviorSanitizer: new\x1b (pc 0x1 bp 0x2 sp 0x3 T7)\n");
    assert_eq!(report.kind.name(), None);
    assert_eq!(report.kind.to_string(), "new\\x1b");
    assert_eq!((report.pid, report.pc), (Some(7), Some(1)));
}

#[test]
fn an_unknown_sentence_needs_the_summary() {
    let text = "a.c:1:2: runtime error: something new 5\n    #0 0x1 in f /a.c:1:2\n";
    assert_eq!(refusal(text), ParseError::NoReport);
    let report = parse(&format!(
        "{text}\nSUMMARY: UndefinedBehaviorSanitizer: undefined-behavior a.c:1:2\n"
    ));
    assert_eq!(report.kind, UbsanKind::Unknown);
    assert_eq!(report.kind.to_string(), "undefined-behavior");
    assert_eq!(report.stacks.len(), 1);
    // It is not taken over a known one, nor is it lost behind one.
    let known = "b.c:3:4: runtime error: division by zero\n";
    assert_eq!(
        parse(&format!("{known}{text}")).kind,
        UbsanKind::DivisionByZero
    );
    assert_eq!(parse(&format!("{text}{known}")).reports_seen, 1);
}

#[test]
fn places() {
    let table = [
        ("a.c:1:2", "a.c:1:2"),
        ("a.c:1", "a.c:1"),
        ("/src/a b:7.c:1:2", "/src/a b:7.c:1:2"),
        ("a:c:1:2", "a:c:1:2"),
        ("a:9:1:2", "a:9:1:2"),
        ("<unknown>", "-"),
        ("(/build/a+0x12)", "-"),
        ("(/build/a+0x12) (BuildId: ab)", "-"),
        ("0x12", "-"),
        ("text 0x12", "-"),
    ];
    for (text, expected) in table {
        let report = parse(&format!("{text}: runtime error: division by zero\n"));
        assert_eq!(place(&report), expected, "{text}");
    }
}

#[test]
fn what_the_target_wrote_in_the_line_is_not_in_the_path() {
    let line = "reading 12/src/a.c:3:1: runtime error: division by zero\n";
    // Nothing tells where the path starts.
    assert_eq!(place(&parse(line)), "reading 12/src/a.c:3:1");
    let summary = "SUMMARY: UndefinedBehaviorSanitizer: undefined-behavior /src/a.c:3:1 \n";
    assert_eq!(place(&parse(&format!("{line}{summary}"))), "/src/a.c:3:1");
    // One of another place does not cut it.
    let summary = "SUMMARY: UndefinedBehaviorSanitizer: undefined-behavior /b.c:3:1\n";
    assert_eq!(
        place(&parse(&format!("{line}{summary}"))),
        "reading 12/src/a.c:3:1"
    );
    // The mark of the target is not the one of the runtime.
    let twice = format!("x: runtime error: {line}");
    assert_eq!(parse(&twice).kind, UbsanKind::DivisionByZero);
    let limits = Limits {
        max_name_len: 30,
        ..Limits::default()
    };
    let summary = "SUMMARY: UndefinedBehaviorSanitizer: undefined-behavior /src/a.c:3:1 \n";
    let cut = parse_ubsan(format!("{line}{summary}").as_bytes(), &limits).unwrap();
    assert_eq!(cut.summary.unwrap().omitted(), 1);
    assert_eq!(cut.place.unwrap().file.as_bytes(), b"reading 12/src/a.c");
}

#[test]
fn what_is_not_a_report() {
    for text in [
        "",
        "runtime error: division by zero\n",
        ": runtime error: division by zero\n",
        "main.go: runtime error: division by zero\n",
        ":1: runtime error: division by zero\n",
        "a.c:: runtime error: division by zero\n",
        "a.c:1:2: runtime error:division by zero\n",
        "(a): runtime error: division by zero\n",
        "(a+0xz): runtime error: division by zero\n",
        "(a+0x): runtime error: division by zero\n",
        "panic: runtime error: index 5 out of bounds for type 'x'\n",
        "    #0 0x1 in a:1: runtime error: division by zero\n",
        "SUMMARY: a:1: runtime error: division by zero\n",
        "==1==a:1: runtime error: division by zero\n",
        "==1==ERROR: AddressSanitizer: SEGV\n",
        " ==1==ERROR: UndefinedBehaviorSanitizer: SEGV\n",
        "ubsan: add-overflow by 0x0000559145ccadfd\n",
    ] {
        assert_eq!(refusal(text), ParseError::NoReport, "{text}");
    }
}

#[test]
fn malformed_reports() {
    let malformed = |part| ParseError::MalformedHeader { part };
    let table = [
        (
            "a.c:4294967296:2: runtime error: division by zero\n",
            malformed(HeaderPart::Place),
        ),
        (
            "a.c:1:99999999999999999999999: runtime error: division by zero\n",
            malformed(HeaderPart::Place),
        ),
        (
            "a.c:1:2: runtime error: load of misaligned address 0xz for type 'int', which requires 4\n",
            malformed(HeaderPart::Address),
        ),
        (
            "==4294967296==ERROR: UndefinedBehaviorSanitizer: SEGV\n",
            malformed(HeaderPart::ProcessId),
        ),
        (
            "==1==ERROR: UndefinedBehaviorSanitizer: SEGV on unknown address 0x1 (pc zz bp 0x1 sp 0x1 T1)\n",
            malformed(HeaderPart::ProgramCounter),
        ),
    ];
    for (text, error) in table {
        assert_eq!(refusal(text), error, "{text}");
        assert!(is_printable(&error.to_string()));
    }
    for start in [
        "a.c:1:2: runtime error: division by zero\n",
        "==1==ERROR: UndefinedBehaviorSanitizer: SEGV\n",
    ] {
        assert_eq!(
            refusal(&format!("{start}    #0 zz\n")),
            ParseError::MalformedFrame { line: 2 }
        );
    }
}

#[test]
fn the_last_report_is_read_and_an_earlier_one_never_instead() {
    let first = "a.c:1:2: runtime error: division by zero\n    #0 0x1 in f /a.c:1:2\n";
    let signal = "==1==ERROR: UndefinedBehaviorSanitizer: SEGV\n    #0 0x2 in g /a.c:3:4\n";
    let report = parse(&format!("{first}{signal}"));
    assert_eq!(report.kind.to_string(), "SEGV");
    assert_eq!((report.reports_seen, report.stacks.len()), (2, 1));
    let report = parse(&format!("{signal}{first}"));
    assert_eq!(report.kind, UbsanKind::DivisionByZero);
    assert_eq!((report.reports_seen, report.stacks.len()), (2, 1));
    assert_eq!(
        refusal(&format!("{first}{first}    #1 zz\n")),
        ParseError::MalformedFrame { line: 5 }
    );
}

#[test]
fn limits_are_respected() {
    let text = "/src/file.c:1:2: runtime error: division by zero\n    #0 0x1 in f /a.c:1:2\n    \
                #1 0x2 in g /a.c:1:2\nSUMMARY: UndefinedBehaviorSanitizer: undefined-behavior\n";
    let limits = Limits {
        max_frames: 1,
        max_name_len: 4,
        ..Limits::default()
    };
    let report = parse_ubsan(text.as_bytes(), &limits).unwrap();
    check_report(&report, &limits);
    assert_eq!(report.stacks[0].omitted, 1);
    assert_eq!(
        report.message.unwrap().to_string(),
        r"divi\[12 bytes omitted]"
    );
    // The kind is known although the sentence was cut.
    assert_eq!(report.kind, UbsanKind::DivisionByZero);

    let limits = Limits {
        max_line_len: 20,
        ..Limits::default()
    };
    assert_eq!(
        parse_ubsan(text.as_bytes(), &limits),
        Err(ParseError::LimitExceeded {
            limit: LimitKind::LineLength,
            maximum: 20
        })
    );
    let limits = Limits {
        max_report_len: 60,
        ..Limits::default()
    };
    let report = parse_ubsan(text.as_bytes(), &limits).unwrap();
    assert!(report.truncated);
    assert_eq!(report.stacks, []);
}

#[test]
fn names_of_a_megabyte_are_cut() {
    let long = "A".repeat(1 << 20);
    let limits = Limits {
        max_line_len: 1 << 22,
        max_report_len: 1 << 24,
        ..Limits::default()
    };
    let text = format!(
        "/{long}.c:1:2: runtime error: division by zero\n    #0 0x1 in {long} /{long}.c:1:2\n"
    );
    let report = parse_ubsan(text.as_bytes(), &limits).unwrap();
    check_report(&report, &limits);
    assert_eq!(report.stacks[0].frames.len(), 1);
}
