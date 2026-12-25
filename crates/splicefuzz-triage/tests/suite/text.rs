/*
 * @file text.rs
 * @brief The text of a report is only displayed escaped.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

//! @brief The text of a report is only displayed escaped.

use splicefuzz_triage::ErrorKind;

use crate::check::is_printable;
use crate::fixtures::parse;

#[test]
fn display_and_debug_escape() {
    let report = parse(b"==1==ERROR: AddressSanitizer: \x1b]0;a\x07\\\xff\n");
    let ErrorKind::Other(text) = &report.kind else {
        panic!("{:?}", report.kind);
    };
    assert_eq!(text.to_string(), r"\x1b]0;a\x07\\\xff");
    assert_eq!(format!("{text:?}"), r"Text(\x1b]0;a\x07\\\xff)");
    assert_eq!(text.as_bytes(), b"\x1b]0;a\x07\\\xff");
    assert!(is_printable(&format!("{report:?}")));
}
