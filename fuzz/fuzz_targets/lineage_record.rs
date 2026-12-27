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
//! an error names a line that exists or the one after the last. What is shown of an
//! operation is one bounded line of printable ASCII, whatever bytes it carries.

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
    // The last ones admit an operation that carries more than the others do.
    for limits in [Limits::default(), TIGHT, TIGHT.carrying(100)] {
        match decode(record, &limits) {
            Ok(lineage) => {
                let text = encode(&lineage);
                assert_eq!(text.as_bytes(), record);
                assert_eq!(decode(text.as_bytes(), &limits).as_ref(), Ok(&lineage));

                assert!(record.len() <= limits.max_record_len);
                assert!(text.lines().all(|line| line.len() <= limits.max_line_len));
                if let Lineage::Derived { ops, .. } = lineage {
                    assert!(ops.len() <= limits.max_operations);
                    for op in ops {
                        let shown = op.shown().to_string();
                        assert!(shown.len() <= 200, "{shown}");
                        assert!(shown.bytes().all(|byte| (b' '..=b'~').contains(&byte)));
                    }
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
