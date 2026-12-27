/*
 * @file dictionary.rs
 * @brief The text of a dictionary: what is read, what is kept and every refusal.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.5.0
 * @copyright Apache-2.0
 */

//! @brief The text of a dictionary: what is read, what is kept and every refusal.

use splicefuzz_core::dictionary::{
    Dictionary, DictionaryError, DictionaryLimits, EntryError, parse,
};
use splicefuzz_core::mutation::CarriedBytes;
use splicefuzz_core::rng::Rng;

/// @brief A dictionary with every form that a line can have.
const EVERY_FORM: &str = include_str!("../fixtures/dictionary/every-form.txt");

/// @brief Reads a dictionary with the default limits.
///
/// @param text The text.
///
/// @param level The level that is asked for.
///
/// @return The dictionary.
///
/// @retval `Err(_)` It is refused.
fn read(text: impl AsRef<[u8]>, level: u32) -> Result<Dictionary, DictionaryError> {
    parse(text.as_ref(), level, &DictionaryLimits::default())
}

/// @brief Lists the tokens of a dictionary.
///
/// @param dictionary The dictionary.
///
/// @return Their bytes.
fn words(dictionary: &Dictionary) -> Vec<&[u8]> {
    let tokens = dictionary.tokens().iter();
    tokens.map(CarriedBytes::as_slice).collect()
}

#[test]
fn every_form_of_a_line_is_read() {
    let all: [&[u8]; 9] = [
        b"#",
        b"\\\"",
        b"a=b",
        b"IEND",
        b"IHDR",
        b"\xff\xAb\x00",
        b"two words",
        b"\x89PNG\r\n\x1a\n",
        b"no blank after it",
    ];
    let mut expected = all.to_vec();
    expected.sort_by_key(|word| (word.len(), *word));
    let found = read(EVERY_FORM, u32::MAX).unwrap();
    assert_eq!(words(&found), expected);
    assert_eq!((found.repeated(), found.above_level()), (1, 0));

    // `IEND` has level 1, and `two words` has 20.
    let found = read(EVERY_FORM, 0).unwrap();
    assert_eq!((found.tokens().len(), found.above_level()), (7, 2));
    assert!(!words(&found).contains(&&b"IEND"[..]));
    let found = read(EVERY_FORM, 1).unwrap();
    assert!(words(&found).contains(&&b"IEND"[..]));
    assert_eq!(found.above_level(), 1);
    assert_eq!(read(EVERY_FORM, 19).unwrap().above_level(), 1);
    assert_eq!(read(EVERY_FORM, 20).unwrap().above_level(), 0);
}

#[test]
fn a_text_without_entries_is_an_empty_dictionary() {
    for text in ["", "\n", "\r\n \t\n", "# only a comment", " # \x1b\u{e9}\n"] {
        let found = read(text, 0).unwrap();
        assert_eq!(found, Dictionary::new(Vec::new()), "{text:?}");
        assert_eq!(found.fitting(u32::MAX), []);
    }
}

#[test]
fn a_line_that_is_not_an_entry_is_named() {
    for (line, error) in [
        ("word", EntryError::NoValue),
        ("name=", EntryError::NoValue),
        ("name=value", EntryError::NoValue),
        ("name = 'value'", EntryError::NoValue),
        ("=", EntryError::NoValue),
        ("name \"value\"", EntryError::Name),
        ("two names=\"value\"", EntryError::Name),
        ("n\u{e9}=\"value\"", EntryError::Name),
        ("@1=\"value\"", EntryError::Name),
        ("name@=\"value\"", EntryError::Level),
        ("name@-1=\"value\"", EntryError::Level),
        ("name@+1=\"value\"", EntryError::Level),
        ("name@1a=\"value\"", EntryError::Level),
        ("name@1@2=\"value\"", EntryError::Level),
        ("name@4294967296=\"value\"", EntryError::Level),
        ("\"value", EntryError::Unterminated),
        ("\"", EntryError::Unterminated),
        ("\"value\\\"", EntryError::Unterminated),
        ("\"\"", EntryError::EmptyToken),
        ("name=\"\"", EntryError::EmptyToken),
        ("\"value\" # comment", EntryError::AfterValue),
        ("\"a\"b\"", EntryError::AfterValue),
        ("\"a\"\r\r", EntryError::AfterValue),
        ("\"\\n\"", EntryError::Escape),
        ("\"\\", EntryError::Escape),
        ("\"\\x1\"", EntryError::Escape),
        ("\"\\xg0\"", EntryError::Escape),
        ("\"\\x0g\"", EntryError::Escape),
        ("\"\\X00\"", EntryError::Escape),
        ("\"\ta\"", EntryError::InvalidByte { byte: b'\t' }),
        ("\"\u{e9}\"", EntryError::InvalidByte { byte: 0xc3 }),
    ] {
        let text = format!("# comment\n\n\"good\"\n{line}\nalso wrong\n");
        let expected = DictionaryError::Line { line: 4, error };
        assert_eq!(read(text, 0), Err(expected), "{line:?}");
    }
}

#[test]
fn an_entry_of_a_level_that_is_not_asked_for_is_checked_too() {
    let error = EntryError::Escape;
    assert_eq!(
        read("a@9=\"\\q\"", 0),
        Err(DictionaryError::Line { line: 1, error })
    );
}

#[test]
fn the_limits_are_exact() {
    let text = "\"abc\"\n\"abc\"\nx@5=\"\\x00\\x00\\x00\"\n# comment\n";
    let exact = DictionaryLimits {
        max_text_len: text.len(),
        max_tokens: 3,
        max_token_len: 3,
    };
    let found = parse(text.as_bytes(), 0, &exact).unwrap();
    assert_eq!(words(&found), [b"abc"]);

    let refusal = |limits: DictionaryLimits| parse(text.as_bytes(), 0, &limits).unwrap_err();
    let maximum = text.len() - 1;
    assert_eq!(
        refusal(DictionaryLimits {
            max_text_len: maximum,
            ..exact
        }),
        DictionaryError::TextTooLong {
            len: text.len(),
            maximum
        }
    );
    // Entries that are equal, or that are not kept, count too.
    let error = EntryError::TooManyTokens { maximum: 2 };
    assert_eq!(
        refusal(DictionaryLimits {
            max_tokens: 2,
            ..exact
        }),
        DictionaryError::Line { line: 3, error }
    );
    let error = EntryError::TokenTooLong { maximum: 2 };
    assert_eq!(
        refusal(DictionaryLimits {
            max_token_len: 2,
            ..exact
        }),
        DictionaryError::Line { line: 1, error }
    );
}

#[test]
fn the_order_of_the_lines_does_not_matter() {
    let forward = "\"b\"\n\"a\"\n\"ccc\"\n\"dd\"\n\"a\"\n";
    let backward: Vec<&str> = forward.lines().rev().collect();
    let found = read(forward, 0).unwrap();
    assert_eq!(found, read(backward.join("\n"), 0).unwrap());
    assert_eq!(words(&found), [&b"a"[..], b"b", b"dd", b"ccc"]);
    assert_eq!(found.repeated(), 1);
}

#[test]
fn the_tokens_that_fit_are_the_first_ones() {
    let found = read("\"a\"\n\"bb\"\n\"cc\"\n\"dddd\"\n", 0).unwrap();
    for (len, count) in [(0, 0), (1, 1), (2, 3), (3, 3), (4, 4), (u32::MAX, 4)] {
        assert_eq!(found.fitting(len), &found.tokens()[..count], "{len}");
    }
}

#[test]
fn damaged_dictionaries_are_read_or_refused() {
    let mut rng = Rng::from_seed(21);
    let mut accepted = 0;
    for _ in 0..20_000 {
        let mut text = EVERY_FORM.as_bytes().to_vec();
        for _ in 0..=rng.next_u64() % 3 {
            let at = rng.index(text.len().try_into().unwrap());
            let other = b"\"\\=@#x0 \n\r\t\0\xff"[rng.index(13.try_into().unwrap())];
            match rng.next_u64() % 3 {
                0 => text[at] = other,
                1 => text.insert(at, other),
                _ => drop(text.remove(at)),
            }
        }
        match read(&text, 3) {
            Ok(found) => {
                assert!(found.tokens().iter().all(|token| token.len().get() <= 128));
                accepted += 1;
            }
            Err(error) => assert!(error.to_string().is_ascii()),
        }
    }
    assert!(accepted > 1000, "only {accepted} were accepted");
}

#[test]
fn errors_are_displayed() {
    for (error, text) in [
        (
            EntryError::TooManyTokens { maximum: 9 },
            "more tokens than the limit of 9",
        ),
        (
            EntryError::TokenTooLong { maximum: 9 },
            "a token longer than the limit of 9 bytes",
        ),
        (EntryError::EmptyToken, "an empty token"),
        (EntryError::Name, "malformed name, or no `=` after it"),
        (
            EntryError::Level,
            "the level after the `@` is not a number of 32 bits",
        ),
        (EntryError::NoValue, "no value in quotes"),
        (EntryError::Unterminated, "no quote at the end of the value"),
        (EntryError::AfterValue, "something follows the value"),
        (
            EntryError::Escape,
            r#"a backslash that is not the start of `\\`, `\"` or `\xNN`"#,
        ),
        (
            EntryError::InvalidByte { byte: 0x1b },
            r"byte 0x1b has to be written as \x1b",
        ),
    ] {
        assert_eq!(error.to_string(), text);
        let error = DictionaryError::Line { line: 3, error };
        assert_eq!(error.to_string(), format!("line 3: {text}"));
    }
    let error = DictionaryError::TextTooLong { len: 9, maximum: 8 };
    assert_eq!(
        error.to_string(),
        "a dictionary of 9 bytes is longer than the limit of 8"
    );
}
