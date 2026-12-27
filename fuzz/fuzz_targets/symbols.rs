/*
 * @file symbols.rs
 * @brief Fuzzes the parser of the answers of the symbolizer.
 * @author Santiago Caicedo
 * @date 2026-12-26
 * @since 0.3.0
 * @copyright Apache-2.0
 */

//! @brief Fuzzes the parser of the answers of the symbolizer.
//!
//! The first byte says how many addresses were asked for, and they are 0, 16, 32
//! and so on, so that an answer can match them. Besides the absence of panics,
//! it asserts that there is one symbol for each address, that the names respect
//! the limit and are displayed as printable ASCII, and that the start of an
//! answer that is cut is refused.

#![no_main]

use libfuzzer_sys::fuzz_target;
use splicefuzz_triage::{Limits, Text, parse_symbols};

/// @brief A limit that a small input reaches.
const TIGHT: Limits = Limits {
    max_report_len: 2000,
    max_line_len: 150,
    max_frames: 3,
    max_stacks: 2,
    max_name_len: 12,
};

/// @brief Asserts that a text is displayed safely and is not too long.
///
/// @param text The text.
///
/// @param limits The limits it was read with.
fn check_text(text: &Text, limits: &Limits) {
    assert!(text.as_bytes().len() <= limits.max_name_len);
    let shown = text.to_string();
    assert!(
        shown.bytes().all(|byte| (0x20..=0x7e).contains(&byte)),
        "{shown:?}"
    );
}

fuzz_target!(|bytes: &[u8]| {
    let Some((count, answer)) = bytes.split_first() else {
        return;
    };
    let addresses: Vec<u64> = (0..u64::from(count % 8)).map(|index| index * 16).collect();
    for limits in [Limits::default(), TIGHT] {
        let result = parse_symbols(answer, &addresses, &limits);
        assert_eq!(result, parse_symbols(answer, &addresses, &limits));
        let Ok(symbols) = result else {
            continue;
        };
        assert_eq!(symbols.len(), addresses.len());
        for symbol in &symbols {
            let file = symbol.source.as_ref().map(|source| &source.file);
            symbol
                .function
                .iter()
                .chain(file)
                .for_each(|text| check_text(text, &limits));
        }
        // One question more has no answer.
        let more = [&addresses[..], &[0xffff]].concat();
        assert!(parse_symbols(answer, &more, &limits).is_err());
        if !addresses.is_empty() {
            assert!(parse_symbols(answer, &addresses[1..], &limits).is_err());
        }
    }
});
