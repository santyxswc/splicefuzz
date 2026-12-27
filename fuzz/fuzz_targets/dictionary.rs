/*
 * @file dictionary.rs
 * @brief Fuzzes the parser of dictionaries.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.5.0
 * @copyright Apache-2.0
 */

//! @brief Fuzzes the parser of dictionaries.
//!
//! The first byte is the level that is asked for. Besides the absence of panics, it
//! asserts that the tokens respect the limits, are in order and are not repeated, that
//! no entry is lost without being counted, that writing the tokens as a dictionary and
//! reading it gives them again, and that an error names a line that exists.

#![no_main]

use std::fmt::Write as _;

use libfuzzer_sys::fuzz_target;
use splicefuzz_core::dictionary::{Dictionary, DictionaryError, DictionaryLimits, parse};

/// @brief Limits that a small text reaches.
const TIGHT: DictionaryLimits = DictionaryLimits {
    max_text_len: 300,
    max_tokens: 5,
    max_token_len: 8,
};

/// @brief Writes tokens as the text of a dictionary.
///
/// @param dictionary The tokens.
///
/// @return The text, with every byte escaped.
fn text(dictionary: &Dictionary) -> String {
    let mut text = String::new();
    for token in dictionary.tokens() {
        text.push('"');
        for byte in token.as_slice() {
            write!(text, "\\x{byte:02x}").expect("a string accepts everything");
        }
        text.push_str("\"\n");
    }
    text
}

/// @brief Checks what an accepted text gave.
///
/// @param dictionary The result.
///
/// @param lines How many lines the text has.
///
/// @param limits The limits.
fn check(dictionary: &Dictionary, lines: usize, limits: &DictionaryLimits) {
    let tokens = dictionary.tokens();
    let entries = tokens.len() + dictionary.repeated() + dictionary.above_level();
    assert!(entries <= limits.max_tokens.min(lines));
    assert!(
        tokens
            .iter()
            .all(|token| token.as_slice().len() <= limits.max_token_len)
    );
    let key = |at: usize| (tokens[at].len(), tokens[at].as_slice());
    assert!((1..tokens.len()).all(|at| key(at - 1) < key(at)));
    for len in 0..=9 {
        let fitting = dictionary.fitting(len);
        assert_eq!(fitting, &tokens[..fitting.len()]);
        let fits = |token: &&_| splicefuzz_core::mutation::CarriedBytes::len(token).get() <= len;
        assert_eq!(fitting.len(), tokens.iter().filter(fits).count());
    }

    let unlimited = DictionaryLimits {
        max_text_len: usize::MAX,
        ..*limits
    };
    let again = parse(text(dictionary).as_bytes(), 0, &unlimited).expect("it was accepted");
    assert_eq!(again.tokens(), tokens);
}

fuzz_target!(|bytes: &[u8]| {
    let Some((level, written)) = bytes.split_first() else {
        return;
    };
    let lines = written.split(|byte| *byte == b'\n').count();
    for limits in [DictionaryLimits::default(), TIGHT] {
        match parse(written, u32::from(*level), &limits) {
            Ok(dictionary) => check(&dictionary, lines, &limits),
            Err(DictionaryError::TextTooLong { len, maximum }) => {
                assert_eq!((len, maximum), (written.len(), limits.max_text_len));
                assert!(len > maximum);
            }
            Err(error @ DictionaryError::Line { line, .. }) => {
                assert!((1..=lines).contains(&line), "{error}");
                assert!(error.to_string().is_ascii());
            }
        }
    }
});
