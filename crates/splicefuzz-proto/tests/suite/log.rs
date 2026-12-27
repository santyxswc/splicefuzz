/*
 * @file log.rs
 * @brief Tests of the reader of the comparison log.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.6.0
 * @copyright Apache-2.0
 */

//! @brief Tests of the reader of the comparison log.

use splicefuzz_core::comparison::{
    Comparison, Comparisons, Dropped, Kind, LogError, Operand, Site, Width,
};
use splicefuzz_proto::decode_log;
use splicefuzz_proto::layout::*;

/// @brief Puts bytes in a place.
///
/// @param bytes Where they go.
///
/// @param at The position of the first one.
///
/// @param value The bytes.
fn put(bytes: &mut [u8], at: usize, value: &[u8]) {
    bytes[at..at + value.len()].copy_from_slice(value);
}

/// @brief Makes a log with some records.
///
/// @param records The records.
///
/// @return The log.
fn log(records: &[[u8; RECORD_LEN]]) -> Vec<u8> {
    let mut bytes = vec![0; LOG_LEN];
    put(&mut bytes, LOG_MAGIC_AT, &LOG_MAGIC.to_ne_bytes());
    put(&mut bytes, LOG_VERSION_AT, &VERSION.to_ne_bytes());
    let count = u32::try_from(records.len()).unwrap();
    put(&mut bytes, LOG_RECORDS_AT, &count.to_ne_bytes());
    for (index, record) in records.iter().enumerate() {
        put(&mut bytes, LOG_HEADER_LEN + index * RECORD_LEN, record);
    }
    bytes
}

/// @brief Makes a record at the offset 0x1234 of the second module.
///
/// @param kind Its kind.
///
/// @param width The bytes of its numbers.
///
/// @param length Its length.
///
/// @param flags Its flags.
///
/// @param operands Both operands.
///
/// @return The record.
fn record(kind: u8, width: u8, length: u64, flags: u8, operands: [&[u8]; 2]) -> [u8; RECORD_LEN] {
    let mut bytes = [0; RECORD_LEN];
    put(&mut bytes, RECORD_OFFSET_AT, &0x1234_u64.to_ne_bytes());
    put(&mut bytes, RECORD_LENGTH_AT, &length.to_ne_bytes());
    put(&mut bytes, RECORD_MODULE_AT, &1_u32.to_ne_bytes());
    bytes[RECORD_KIND_AT] = kind;
    bytes[RECORD_WIDTH_AT] = width;
    bytes[RECORD_FLAGS_AT] = flags;
    bytes[RECORD_FIRST_LEN_AT] = u8::try_from(operands[0].len()).unwrap();
    bytes[RECORD_SECOND_LEN_AT] = u8::try_from(operands[1].len()).unwrap();
    put(&mut bytes, RECORD_FIRST_AT, operands[0]);
    put(&mut bytes, RECORD_SECOND_AT, operands[1]);
    bytes
}

/// @brief Makes the comparison that a record of [`record`] is read as.
///
/// @param kind Its kind.
///
/// @param first The first operand, and whether it is cut.
///
/// @param second The same of the second one.
///
/// @return The comparison.
fn comparison(kind: Kind, first: (&[u8], bool), second: (&[u8], bool)) -> Comparison {
    Comparison {
        site: Site {
            module: 1,
            offset: 0x1234,
        },
        kind,
        first: Operand::new(first.0, first.1).unwrap(),
        second: Operand::new(second.0, second.1).unwrap(),
    }
}

/// @brief Reads a log with one record that has to be left out.
///
/// @param record The record.
///
/// @param why What is wrong with it.
fn assert_malformed(record: [u8; RECORD_LEN], why: &str) {
    let good = self::record(RECORD_INTEGER, 1, 0, 0, [b"a", b"b"]);
    let read = decode_log(&log(&[good, record, good])).unwrap();
    assert_eq!(read.list.len(), 2, "{why}");
    assert_eq!(read.dropped.malformed, 1, "{why}");
}

#[test]
fn every_kind_of_record_is_read() {
    let long = [b'x'; RECORD_OPERAND_LEN];
    let cut = RECORD_FLAG_FIRST_CUT | RECORD_FLAG_SECOND_CUT;
    let mut cases = Vec::new();
    for width in [1, 2, 4, 8] {
        let bytes = &long[..usize::from(width)];
        let kind = Width::new(width).unwrap();
        for is_first_constant in [false, true] {
            cases.push((
                record(
                    RECORD_INTEGER,
                    width,
                    0,
                    u8::from(is_first_constant),
                    [bytes, bytes],
                ),
                comparison(
                    Kind::Integer {
                        width: kind,
                        is_first_constant,
                    },
                    (bytes, false),
                    (bytes, false),
                ),
            ));
        }
        cases.push((
            record(RECORD_CASE, width, 0, RECORD_FLAG_CONSTANT, [bytes, bytes]),
            comparison(Kind::Case { width: kind }, (bytes, false), (bytes, false)),
        ));
    }
    cases.extend([
        (
            record(RECORD_MEMORY, 0, 3, 0, [b"a\0b", b"abc"]),
            comparison(Kind::Memory { len: 3 }, (b"a\0b", false), (b"abc", false)),
        ),
        (
            record(RECORD_MEMORY, 0, 1 << 40, cut, [&long, b""]),
            comparison(Kind::Memory { len: 1 << 40 }, (&long, true), (b"", true)),
        ),
        (
            record(RECORD_TEXT, 0, RECORD_NO_LIMIT, 0, [b"GET", b""]),
            comparison(
                Kind::Text {
                    limit: None,
                    ignores_case: false,
                },
                (b"GET", false),
                (b"", false),
            ),
        ),
        (
            record(
                RECORD_TEXT,
                0,
                40,
                RECORD_FLAG_IGNORES_CASE | RECORD_FLAG_SECOND_CUT,
                [b"get", &long],
            ),
            comparison(
                Kind::Text {
                    limit: Some(40),
                    ignores_case: true,
                },
                (b"get", false),
                (&long, true),
            ),
        ),
    ]);
    let (records, expected): (Vec<_>, Vec<_>) = cases.into_iter().unzip();
    let read = decode_log(&log(&records)).unwrap();
    assert_eq!(read.list, expected);
    assert_eq!(read.dropped, Dropped::default());
}

#[test]
fn a_record_of_a_wrong_form_is_left_out_and_counted() {
    let constant = RECORD_FLAG_CONSTANT;
    let cut = RECORD_FLAG_FIRST_CUT;
    let long = [b'x'; RECORD_OPERAND_LEN];
    for (record, why) in [
        ([0; RECORD_LEN], "zeros"),
        ([0xff; RECORD_LEN], "ones"),
        (record(0, 1, 0, 0, [b"a", b"b"]), "kind 0"),
        (record(5, 1, 0, 0, [b"a", b"b"]), "kind 5"),
        (record(RECORD_INTEGER, 0, 0, 0, [b"", b""]), "no width"),
        (record(RECORD_INTEGER, 3, 0, 0, [b"abc", b"abc"]), "width 3"),
        (
            record(RECORD_INTEGER, 16, 0, 0, [&long[..16]; 2]),
            "width 16",
        ),
        (
            record(RECORD_INTEGER, 2, 0, 0, [b"ab", b"a"]),
            "short number",
        ),
        (
            record(RECORD_INTEGER, 1, 1, 0, [b"a", b"b"]),
            "number with a length",
        ),
        (
            record(RECORD_INTEGER, 1, 0, cut, [b"a", b"b"]),
            "cut number",
        ),
        (
            record(RECORD_CASE, 1, 0, 0, [b"a", b"b"]),
            "case without constant",
        ),
        (
            record(RECORD_MEMORY, 1, 1, 0, [b"a", b"b"]),
            "block with a width",
        ),
        (
            record(RECORD_MEMORY, 0, 0, 0, [b"", b""]),
            "block of nothing",
        ),
        (
            record(RECORD_MEMORY, 0, 1, constant, [b"a", b"b"]),
            "constant block",
        ),
        (
            record(RECORD_MEMORY, 0, 1, 0, [b"ab", b"a"]),
            "longer than the block",
        ),
        (
            record(RECORD_MEMORY, 0, 2, 0, [b"ab", b"a"]),
            "shorter and not cut",
        ),
        (
            record(RECORD_MEMORY, 0, 2, cut, [b"ab", b"ab"]),
            "complete and cut",
        ),
        (
            record(RECORD_TEXT, 1, 9, 0, [b"a", b"b"]),
            "text with a width",
        ),
        (record(RECORD_TEXT, 0, 0, 0, [b"", b""]), "text of nothing"),
        (
            record(RECORD_TEXT, 0, 9, constant, [b"a", b"b"]),
            "constant text",
        ),
        (
            record(RECORD_TEXT, 0, 1, 0, [b"ab", b"b"]),
            "longer than the limit",
        ),
        (
            record(RECORD_TEXT, 0, 1, cut, [b"a", b"b"]),
            "at the limit and cut",
        ),
        (
            record(RECORD_TEXT, 0, 9, 0, [b"a\0", b"b"]),
            "a zero in a text",
        ),
        (
            record(RECORD_TEXT, 0, 9, 1 << 4, [b"a", b"b"]),
            "unknown flag",
        ),
    ] {
        assert_malformed(record, why);
    }
}

#[test]
fn a_field_that_nobody_uses_has_to_be_zero() {
    let good = record(RECORD_TEXT, 0, 9, 0, [b"ab", b"c"]);
    let unused = (RECORD_RESERVED_AT..RECORD_FIRST_AT)
        .chain(RECORD_FIRST_AT + 2..RECORD_SECOND_AT)
        .chain(RECORD_SECOND_AT + 1..RECORD_LEN);
    for at in unused {
        let mut record = good;
        record[at] = 1;
        assert_malformed(record, &format!("byte {at}"));
    }
}

#[test]
fn an_impossible_length_or_module_is_not_followed() {
    for at in [RECORD_FIRST_LEN_AT, RECORD_SECOND_LEN_AT] {
        for len in [33, 64, 255] {
            let mut record = record(RECORD_TEXT, 0, RECORD_NO_LIMIT, 0, [b"ab", b"c"]);
            record[at] = len;
            assert_malformed(record, &format!("length {len}"));
        }
    }
    let good = record(RECORD_INTEGER, 1, 0, 0, [b"a", b"b"]);
    let with_module = |module: usize| {
        let mut record = good;
        let module = u32::try_from(module).unwrap();
        put(&mut record, RECORD_MODULE_AT, &module.to_ne_bytes());
        record
    };
    assert_malformed(with_module(MAX_MODULES), "module");
    let last = decode_log(&log(&[with_module(MAX_MODULES - 1)])).unwrap();
    assert_eq!(last.list.len(), 1);
}

#[test]
fn a_wrong_header_refuses_all() {
    let good = log(&[record(RECORD_INTEGER, 1, 0, 0, [b"a", b"b"])]);
    let with = |at: usize, value: &[u8]| {
        let mut bytes = good.clone();
        put(&mut bytes, at, value);
        decode_log(&bytes)
    };
    assert_eq!(decode_log(&good).unwrap().list.len(), 1);
    assert_eq!(with(LOG_MAGIC_AT, &[0; 8]), Err(LogError::NotWritten));
    for magic in [MAP_MAGIC, TABLE_MAGIC, u64::MAX, 1] {
        assert_eq!(
            with(LOG_MAGIC_AT, &magic.to_ne_bytes()),
            Err(LogError::Magic)
        );
    }
    for found in [0, VERSION - 1, VERSION + 1, u32::MAX] {
        assert_eq!(
            with(LOG_VERSION_AT, &found.to_ne_bytes()),
            Err(LogError::Version { found })
        );
    }
    for found in [u32::try_from(LOG_RECORDS).unwrap() + 1, u32::MAX] {
        assert_eq!(
            with(LOG_RECORDS_AT, &found.to_ne_bytes()),
            Err(LogError::TooMany {
                found,
                maximum: u32::try_from(LOG_RECORDS).unwrap(),
            })
        );
    }
    for len in [0, 8, LOG_HEADER_LEN, LOG_LEN - 1, LOG_LEN + 1] {
        let mut bytes = good.clone();
        bytes.resize(len, 0);
        assert_eq!(
            decode_log(&bytes),
            Err(LogError::Size {
                found: len,
                expected: LOG_LEN,
            })
        );
    }
}

#[test]
fn a_full_log_is_read_to_its_end_and_not_further() {
    let records = vec![record(RECORD_INTEGER, 1, 0, 0, [b"a", b"b"]); LOG_RECORDS];
    let mut bytes = log(&records);
    assert_eq!(decode_log(&bytes).unwrap().list.len(), LOG_RECORDS);
    // What is behind the announced records is not looked at.
    put(&mut bytes, LOG_RECORDS_AT, &2_u32.to_ne_bytes());
    let read = decode_log(&bytes).unwrap();
    assert_eq!((read.list.len(), read.dropped.malformed), (2, 0));
}

#[test]
fn the_counts_are_repeated_as_they_are() {
    let mut bytes = log(&[]);
    for (at, value) in [
        (LOG_REPEATED_AT, 1_u64),
        (LOG_FULL_SITE_AT, 2),
        (LOG_FULL_SITES_AT, 3),
        (LOG_FULL_LOG_AT, 4),
        (LOG_UNPLACED_AT, 5),
        (LOG_CONTENDED_AT, u64::MAX),
    ] {
        put(&mut bytes, at, &value.to_ne_bytes());
    }
    // The fuzzer wrote this one, and does not read it back.
    put(&mut bytes, LOG_ARMED_AT, &7_u32.to_ne_bytes());
    let expected = Comparisons {
        list: Vec::new(),
        repeated: 1,
        dropped: Dropped {
            full_site: 2,
            full_sites: 3,
            full_log: 4,
            unplaced: 5,
            contended: u64::MAX,
            malformed: 0,
        },
    };
    assert_eq!(decode_log(&bytes), Ok(expected));
}
