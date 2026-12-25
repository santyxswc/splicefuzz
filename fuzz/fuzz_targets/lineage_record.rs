/*
 * @file lineage_record.rs
 * @brief Fuzzes the decoder of lineage records.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

//! @brief Fuzzes the decoder of lineage records.
//!
//! Besides the absence of panics, it asserts that a record that is accepted is
//! the only text of its lineage, that the result respects the limits, and that
//! an error names a line that exists or the one after the last.

#![no_main]

use libfuzzer_sys::fuzz_target;
use splicefuzz_core::lineage::{DecodeError, Limits, Lineage, decode, encode};

/// @brief Limits that a small input reaches.
const TIGHT: Limits = Limits {
    max_record_len: 300,
    max_line_len: 30,
    max_operations: 5,
};

fuzz_target!(|record: &[u8]| {
    for limits in [Limits::default(), TIGHT] {
        match decode(record, &limits) {
            Ok(lineage) => {
                let text = encode(&lineage);
                assert_eq!(text.as_bytes(), record);
                assert_eq!(decode(text.as_bytes(), &limits).as_ref(), Ok(&lineage));

                assert!(record.len() <= limits.max_record_len);
                assert!(text.lines().all(|line| line.len() <= limits.max_line_len));
                if let Lineage::Derived { ops, .. } = lineage {
                    assert!(ops.len() <= limits.max_operations);
                }
            }
            Err(DecodeError::RecordTooLong { len, maximum }) => {
                assert_eq!((len, maximum), (record.len(), limits.max_record_len));
                assert!(len > maximum);
            }
            Err(error @ DecodeError::Line { line, .. }) => {
                let lines = record.split(|byte| *byte == b'\n').count();
                assert!((1..=lines).contains(&line), "{error}");
                assert!(error.to_string().is_ascii());
            }
        }
    }
});
