/*
 * @file lineage.rs
 * @brief The record of a lineage: its form, its round trip and its refusals.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

//! @brief The record of a lineage: its form, its round trip and its refusals.

use splicefuzz_core::lineage::{
    DecodeError, EntryId, Field, Limits, LineError, Lineage, decode, encode,
};
use splicefuzz_core::rng::Rng;

use crate::generate;

/// @brief A record with every operation, layout and extreme value.
const EVERY_OPERATION: &str = include_str!("../fixtures/lineage/every-operation.txt");

/// @brief Decodes with the default limits.
///
/// @param record The record.
///
/// @return The lineage.
///
/// @retval `Err(_)` The record is refused.
fn read(record: &str) -> Result<Lineage, DecodeError> {
    decode(record.as_bytes(), &Limits::default())
}

/// @brief Puts lines after the version of a record.
///
/// @param rest The lines.
///
/// @return The record.
fn record(rest: &str) -> String {
    format!("splicefuzz-lineage 1\n{rest}")
}

/// @brief Decodes a record that must be refused because of a line.
///
/// @param record The record.
///
/// @return The number of the line, and what is wrong with it.
fn refusal(record: &str) -> (usize, LineError) {
    match read(record) {
        Err(DecodeError::Line { line, error }) => (line, error),
        other => panic!("{record:?} gave {other:?}"),
    }
}

#[test]
fn seeds_and_unchanged_copies() {
    let seed = include_str!("../fixtures/lineage/seed.txt");
    assert_eq!(read(seed), Ok(Lineage::Seed));
    assert_eq!(encode(&Lineage::Seed), seed);

    let unchanged = include_str!("../fixtures/lineage/unchanged.txt");
    let lineage = Lineage::Derived {
        parent: EntryId::new(0),
        ops: Vec::new(),
    };
    assert_eq!(encode(&lineage), unchanged);
    assert_eq!(read(unchanged), Ok(lineage));
}

#[test]
fn every_operation() {
    let lineage = read(EVERY_OPERATION).unwrap();
    assert_eq!(encode(&lineage), EVERY_OPERATION);
    let Lineage::Derived { parent, ops } = lineage else {
        panic!("it has a parent");
    };
    assert_eq!((parent.number(), ops.len()), (17, 20));
    // An operation alone is displayed as its line.
    let lines = EVERY_OPERATION.lines().skip(2);
    assert!(lines.eq(ops.iter().map(ToString::to_string)));
    // The meaning of the words, on operations with fields that differ.
    let text = format!("{ops:?}");
    for expected in [
        "FlipBit { offset: 0, bit: Bit(7) }",
        "XorByte { offset: 1, mask: 15 }",
        "SetByte { offset: 2, value: 74 }",
        "AddInteger { offset: 4, layout: U16Be, delta: 127 }",
        "SetInteger { offset: 4, value: U16Be(32768) }",
        "Delete { offset: 10, len: 2 }",
        "InsertCopy { offset: 12, source: 0, len: 4 }",
        "InsertRun { offset: 0, len: 3, value: 0 }",
        "OverwriteCopy { offset: 1, source: 5, len: 6 }",
        "OverwriteRun { offset: 4294967295, len: 4294967295, value: 255 }",
    ] {
        assert!(text.contains(expected), "{expected} in {text}");
    }
}

#[test]
fn generated_lineages_come_back() {
    let mut rng = Rng::from_seed(11);
    for _ in 0..5000 {
        let lineage = generate::lineage(&mut rng);
        let text = encode(&lineage);
        assert_eq!(read(&text), Ok(lineage), "{text}");
    }
}

#[test]
fn changed_records_are_refused_or_canonical() {
    let mut rng = Rng::from_seed(12);
    let mut accepted = 0;
    for _ in 0..20_000 {
        let mut text = encode(&generate::lineage(&mut rng)).into_bytes();
        let at = rng.index(text.len().try_into().unwrap());
        let other = b"0123456789abcdefA +-\n\r\t\0u"[rng.index(25.try_into().unwrap())];
        match rng.next_u64() % 3 {
            0 => text[at] = other,
            1 => text.insert(at, other),
            _ => drop(text.remove(at)),
        }
        if let Ok(lineage) = decode(&text, &Limits::default()) {
            assert_eq!(encode(&lineage).as_bytes(), text);
            accepted += 1;
        }
    }
    assert!(accepted > 1000, "only {accepted} were accepted");
}

#[test]
fn wrong_lines() {
    let line = |number, error| (number, error);
    for (text, expected) in [
        (String::new(), line(1, LineError::Missing)),
        (record(""), line(2, LineError::Missing)),
        (
            "splicefuzz-lineage 1".into(),
            line(1, LineError::Unterminated),
        ),
        (record("seed"), line(2, LineError::Unterminated)),
        (
            record("parent 1\ndelete 0 1"),
            line(3, LineError::Unterminated),
        ),
        (
            record("seed\r\n"),
            line(2, LineError::InvalidByte { byte: b'\r' }),
        ),
        (
            record("parent 1\ndelete\t0 1\n"),
            line(3, LineError::InvalidByte { byte: b'\t' }),
        ),
        (
            record("parent 1\ndelete 0 1\u{e9}\n"),
            line(3, LineError::InvalidByte { byte: 0xc3 }),
        ),
        ("\n".into(), line(1, LineError::NotARecord)),
        (
            "splicefuzz-lineage\nseed\n".into(),
            line(1, LineError::NotARecord),
        ),
        (
            "Splicefuzz-lineage 1\nseed\n".into(),
            line(1, LineError::NotARecord),
        ),
        (
            "splicefuzz-lineage 2\nseed\n".into(),
            line(1, LineError::UnknownVersion),
        ),
        (
            "splicefuzz-lineage 01\nseed\n".into(),
            line(1, LineError::UnknownVersion),
        ),
        (
            "splicefuzz-lineage 1 \nseed\n".into(),
            line(1, LineError::UnknownVersion),
        ),
        (record("\n"), line(2, LineError::Spacing)),
        (record(" seed\n"), line(2, LineError::Spacing)),
        (record("seed \n"), line(2, LineError::Spacing)),
        (record("parent  1\n"), line(2, LineError::Spacing)),
        (record("parent 1\n\n"), line(3, LineError::Spacing)),
        (record("Seed\n"), line(2, LineError::UnknownOrigin)),
        (record("delete 0 1\n"), line(2, LineError::UnknownOrigin)),
        (record("seed\nseed\n"), line(3, LineError::AfterSeed)),
        (record("seed\n\n"), line(3, LineError::AfterSeed)),
        (record("seed 1\n"), line(2, LineError::ExtraField)),
        (record("parent 1 2\n"), line(2, LineError::ExtraField)),
        (
            record("parent 1\ndelete 0 1\ndelete 0 1 1\n"),
            line(4, LineError::ExtraField),
        ),
        (
            record("parent 1\nsplice 0 1\n"),
            line(3, LineError::UnknownOperation),
        ),
        (
            record("parent 1\nDelete 0 1\n"),
            line(3, LineError::UnknownOperation),
        ),
    ] {
        assert_eq!(refusal(&text), expected, "{text:?}");
    }
}

#[test]
fn missing_fields() {
    for (line, fields) in [
        ("flip-bit 1 1", &[Field::Offset, Field::Bit][..]),
        ("xor-byte 1 01", &[Field::Offset, Field::Mask]),
        ("set-byte 1 01", &[Field::Offset, Field::Value]),
        ("add u8 1 +1", &[Field::Layout, Field::Offset, Field::Delta]),
        ("set u8 1 1", &[Field::Layout, Field::Offset, Field::Value]),
        ("delete 1 1", &[Field::Offset, Field::Length]),
        (
            "insert-copy 1 1 1",
            &[Field::Offset, Field::Source, Field::Length],
        ),
        (
            "insert-run 1 1 01",
            &[Field::Offset, Field::Length, Field::Value],
        ),
        (
            "overwrite-copy 1 1 1",
            &[Field::Offset, Field::Source, Field::Length],
        ),
        (
            "overwrite-run 1 1 01",
            &[Field::Offset, Field::Length, Field::Value],
        ),
    ] {
        read(&record(&format!("parent 1\n{line}\n"))).unwrap();
        let words: Vec<&str> = line.split(' ').collect();
        for (at, field) in fields.iter().enumerate() {
            let text = record(&format!("parent 1\n{}\n", words[..=at].join(" ")));
            let error = LineError::MissingField { field: *field };
            assert_eq!(refusal(&text), (3, error), "{text}");
        }
    }
    let error = LineError::MissingField {
        field: Field::Parent,
    };
    assert_eq!(refusal(&record("parent\n")), (2, error));
}

#[test]
fn malformed_fields() {
    for (line, field) in [
        ("delete 00 1", Field::Offset),
        ("delete 01 1", Field::Offset),
        ("delete +1 1", Field::Offset),
        ("delete -1 1", Field::Offset),
        ("delete 1a 1", Field::Offset),
        ("delete 0x1 1", Field::Offset),
        ("delete 0 01", Field::Length),
        ("insert-copy 0 a 1", Field::Source),
        ("flip-bit 0 07", Field::Bit),
        ("xor-byte 0 1", Field::Mask),
        ("xor-byte 0 0F", Field::Mask),
        ("set-byte 0 001", Field::Value),
        ("set-byte 0 g0", Field::Value),
        ("set-byte 0 0g", Field::Value),
        ("set u8 0 ff", Field::Value),
        ("set u16 0 1", Field::Layout),
        ("add U8 0 +1", Field::Layout),
        ("add u8le 0 +1", Field::Layout),
        ("add u8 0 1", Field::Delta),
        ("add u8 0 +", Field::Delta),
        ("add u8 0 +01", Field::Delta),
        ("add u8 0 --1", Field::Delta),
    ] {
        let text = record(&format!("parent 1\n{line}\n"));
        assert_eq!(
            refusal(&text),
            (3, LineError::Malformed { field }),
            "{line}"
        );
    }
    let field = Field::Parent;
    assert_eq!(
        refusal(&record("parent 007\n")),
        (2, LineError::Malformed { field })
    );
}

#[test]
fn values_out_of_range() {
    for (line, field) in [
        ("delete 4294967296 1", Field::Offset),
        ("delete 99999999999999999999999 1", Field::Offset),
        ("delete 0 0", Field::Length),
        ("insert-copy 0 4294967296 1", Field::Source),
        ("flip-bit 0 8", Field::Bit),
        ("flip-bit 0 256", Field::Bit),
        ("xor-byte 0 00", Field::Mask),
        ("set u8 0 256", Field::Value),
        ("set u16le 0 65536", Field::Value),
        ("set u16be 0 65536", Field::Value),
        ("set u32le 0 4294967296", Field::Value),
        ("set u64le 0 1", Field::Layout),
        ("set u64be 0 1", Field::Layout),
        ("add u8 0 +0", Field::Delta),
        ("add u8 0 -0", Field::Delta),
        ("add u8 0 +128", Field::Delta),
        ("add u8 0 -129", Field::Delta),
        ("add u8 0 -4294967296", Field::Delta),
    ] {
        let text = record(&format!("parent 1\n{line}\n"));
        assert_eq!(
            refusal(&text),
            (3, LineError::OutOfRange { field }),
            "{line}"
        );
    }
    let field = Field::Parent;
    assert_eq!(
        refusal(&record("parent 4294967296\n")),
        (2, LineError::OutOfRange { field })
    );
}

#[test]
fn limits() {
    let text = record("parent 1\ndelete 0 1\ndelete 0 1\n");
    let exact = Limits {
        max_record_len: text.len(),
        max_line_len: "splicefuzz-lineage 1".len(),
        max_operations: 2,
    };
    decode(text.as_bytes(), &exact).unwrap();

    let maximum = text.len() - 1;
    let limits = Limits {
        max_record_len: maximum,
        ..exact
    };
    let len = text.len();
    assert_eq!(
        decode(text.as_bytes(), &limits),
        Err(DecodeError::RecordTooLong { len, maximum })
    );

    let limits = Limits {
        max_operations: 1,
        ..exact
    };
    let error = LineError::TooManyOperations { maximum: 1 };
    assert_eq!(
        decode(text.as_bytes(), &limits),
        Err(DecodeError::Line { line: 4, error })
    );

    let limits = Limits {
        max_line_len: 19,
        ..exact
    };
    let error = LineError::TooLong { maximum: 19 };
    assert_eq!(
        decode(text.as_bytes(), &limits),
        Err(DecodeError::Line { line: 1, error })
    );
    // The length counts before anything else about the line, and also if it has
    // no end.
    let error = LineError::TooLong { maximum: 128 };
    assert_eq!(refusal(&record(&"\0".repeat(129))), (2, error));
}

#[test]
fn the_default_limits_agree_with_each_other() {
    let limits = Limits::default();
    let longest = "overwrite-copy 4294967295 4294967295 4294967295\n";
    assert_eq!(longest.len(), 48);
    let text = record("parent 4294967295\n") + &longest.repeat(limits.max_operations);
    assert_eq!(encode(&read(&text).unwrap()), text);
}

#[test]
fn errors_are_displayed() {
    let field = Field::Offset;
    for (error, text) in [
        (
            LineError::TooLong { maximum: 9 },
            "longer than the limit of 9 bytes",
        ),
        (
            LineError::TooManyOperations { maximum: 9 },
            "more operations than the limit of 9",
        ),
        (LineError::Missing, "the record ends before it"),
        (LineError::Unterminated, "no line feed at its end"),
        (
            LineError::InvalidByte { byte: 0x1b },
            "byte 0x1b is not allowed",
        ),
        (LineError::Spacing, "empty, or with a space too many"),
        (LineError::NotARecord, "not the start of a lineage record"),
        (LineError::UnknownVersion, "unknown version of the record"),
        (LineError::UnknownOrigin, "neither `seed` nor `parent`"),
        (LineError::UnknownOperation, "unknown operation"),
        (LineError::MissingField { field }, "no offset"),
        (LineError::ExtraField, "more fields than it should have"),
        (LineError::Malformed { field }, "malformed offset"),
        (LineError::OutOfRange { field }, "offset out of range"),
        (LineError::AfterSeed, "a seed has nothing after it"),
    ] {
        assert_eq!(error.to_string(), text);
        let error = DecodeError::Line { line: 3, error };
        assert_eq!(error.to_string(), format!("line 3: {text}"));
    }
    let error = DecodeError::RecordTooLong { len: 9, maximum: 8 };
    assert_eq!(
        error.to_string(),
        "a record of 9 bytes is longer than the limit of 8"
    );
    let fields = [
        Field::Parent,
        Field::Offset,
        Field::Source,
        Field::Length,
        Field::Bit,
        Field::Mask,
        Field::Value,
        Field::Layout,
        Field::Delta,
    ];
    assert_eq!(
        fields.map(|field| field.to_string()).join(" "),
        "parent offset source length bit mask value layout delta"
    );
}
