/*
 * @file comparison_log.rs
 * @brief Fuzzes the reader of the comparison log.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.6.0
 * @copyright Apache-2.0
 */

//! @brief Fuzzes the reader of the comparison log.
//!
//! The target of a campaign writes the log, so any bytes are a case. If the first
//! byte is odd, the rest is the start of the log. If it is even, the log has a
//! right header, two bytes say how many records it announces, and the rest are
//! records. Besides that nothing panics, it asserts that every announced record is
//! either in the list or counted as wrong, and that a comparison has one form:
//! written again, it is the record that was read.

#![no_main]

use libfuzzer_sys::fuzz_target;
use splicefuzz_core::comparison::{Comparison, Kind, LogError};
use splicefuzz_proto::decode_log;
use splicefuzz_proto::layout::{
    LOG_HEADER_LEN, LOG_LEN, LOG_MAGIC, LOG_MAGIC_AT, LOG_RECORDS, LOG_RECORDS_AT, LOG_VERSION_AT,
    MAX_MODULES, RECORD_CASE, RECORD_FIRST_AT, RECORD_FIRST_LEN_AT, RECORD_FLAG_CONSTANT,
    RECORD_FLAG_FIRST_CUT, RECORD_FLAG_IGNORES_CASE, RECORD_FLAG_SECOND_CUT, RECORD_FLAGS_AT,
    RECORD_INTEGER, RECORD_KIND_AT, RECORD_LEN, RECORD_LENGTH_AT, RECORD_MEMORY, RECORD_MODULE_AT,
    RECORD_NO_LIMIT, RECORD_OFFSET_AT, RECORD_SECOND_AT, RECORD_SECOND_LEN_AT, RECORD_TEXT,
    RECORD_WIDTH_AT, VERSION,
};

/// @brief Writes a comparison as the runtime does.
///
/// @param comparison The comparison.
///
/// @return The record.
fn encode(comparison: &Comparison) -> [u8; RECORD_LEN] {
    let mut record = [0; RECORD_LEN];
    let mut put = |at: usize, bytes: &[u8]| record[at..at + bytes.len()].copy_from_slice(bytes);
    let (kind, width, length, mut flags) = match comparison.kind {
        Kind::Integer {
            width,
            is_first_constant,
        } => {
            let flags = u8::from(is_first_constant) * RECORD_FLAG_CONSTANT;
            (RECORD_INTEGER, width.bytes(), 0, flags)
        }
        Kind::Case { width } => (RECORD_CASE, width.bytes(), 0, RECORD_FLAG_CONSTANT),
        Kind::Memory { len } => (RECORD_MEMORY, 0, len, 0),
        Kind::Text {
            limit,
            ignores_case,
        } => {
            let flags = u8::from(ignores_case) * RECORD_FLAG_IGNORES_CASE;
            (RECORD_TEXT, 0, limit.unwrap_or(RECORD_NO_LIMIT), flags)
        }
    };
    flags |= u8::from(comparison.first.is_cut()) * RECORD_FLAG_FIRST_CUT;
    flags |= u8::from(comparison.second.is_cut()) * RECORD_FLAG_SECOND_CUT;
    let lens = [&comparison.first, &comparison.second]
        .map(|operand| u8::try_from(operand.bytes().len()).unwrap());
    put(RECORD_OFFSET_AT, &comparison.site.offset.to_ne_bytes());
    put(RECORD_LENGTH_AT, &length.to_ne_bytes());
    put(RECORD_MODULE_AT, &comparison.site.module.to_ne_bytes());
    put(RECORD_KIND_AT, &[kind]);
    put(RECORD_WIDTH_AT, &[width]);
    put(RECORD_FLAGS_AT, &[flags]);
    put(RECORD_FIRST_LEN_AT, &lens[..1]);
    put(RECORD_SECOND_LEN_AT, &lens[1..]);
    put(RECORD_FIRST_AT, comparison.first.bytes());
    put(RECORD_SECOND_AT, comparison.second.bytes());
    record
}

fuzz_target!(|data: &[u8]| {
    let [form, rest @ ..] = data else {
        return;
    };
    // Nothing that short is a log.
    assert!(matches!(decode_log(rest), Err(LogError::Size { .. })));
    let mut log = vec![0; LOG_LEN];
    if form % 2 == 1 {
        let len = rest.len().min(LOG_LEN);
        log[..len].copy_from_slice(&rest[..len]);
    } else {
        let [low, high, records @ ..] = rest else {
            return;
        };
        let count = u32::from(u16::from_le_bytes([*low, *high]));
        log[LOG_MAGIC_AT..][..8].copy_from_slice(&LOG_MAGIC.to_ne_bytes());
        log[LOG_VERSION_AT..][..4].copy_from_slice(&VERSION.to_ne_bytes());
        log[LOG_RECORDS_AT..][..4].copy_from_slice(&count.to_ne_bytes());
        let len = records.len().min(LOG_LEN - LOG_HEADER_LEN);
        log[LOG_HEADER_LEN..][..len].copy_from_slice(&records[..len]);
    }

    let found = match decode_log(&log) {
        Ok(found) => found,
        Err(error) => {
            assert_ne!(error.to_string(), "");
            assert!(form % 2 == 1 || matches!(error, LogError::TooMany { .. }));
            return;
        }
    };
    let count = u32::from_ne_bytes(log[LOG_RECORDS_AT..][..4].try_into().unwrap());
    let count = usize::try_from(count).unwrap();
    assert!(count <= LOG_RECORDS);
    let malformed = usize::try_from(found.dropped.malformed).unwrap();
    assert_eq!(found.list.len() + malformed, count);
    assert!(found.dropped.total() >= found.dropped.malformed);
    let mut records = log[LOG_HEADER_LEN..]
        .as_chunks::<RECORD_LEN>()
        .0
        .iter()
        .take(count);
    for comparison in &found.list {
        // They are in the order of the log, so the next equal one is this one.
        let record = encode(comparison);
        assert!(records.any(|found| *found == record), "{comparison:?}");
        assert!(usize::try_from(comparison.site.module).unwrap() < MAX_MODULES);
        assert!(!format!("{comparison:?}").contains('\x1b'));
    }
});
