/*
 * @file untrusted.rs
 * @brief Tests of the escaping of bytes that the target controls.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

//! @brief Tests of the escaping of bytes that the target controls.

use std::collections::BTreeSet;

use splicefuzz_core::Escaped;

/// @brief Generates the same bytes in every run (xorshift64).
struct Generator(u64);

impl Generator {
    /// @brief Gives the next number.
    ///
    /// @return A number that is never 0.
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    /// @brief Gives up to 63 bytes. Half of them come from the characters
    /// that an escape consists of, where a collision would be.
    ///
    /// @return The bytes.
    fn bytes(&mut self) -> Vec<u8> {
        let length = self.next() % 64;
        (0..length)
            .map(|_| {
                let [kind, any, choice, ..] = self.next().to_be_bytes();
                if kind % 2 == 0 {
                    any
                } else {
                    b"\\x0a[]\n1"[usize::from(choice % 8)]
                }
            })
            .collect()
    }
}

/// @brief Reads the original bytes back, or fails on text that escaping
/// does not produce.
///
/// @param text What was displayed.
///
/// @return The bytes that were escaped.
fn unescape(text: &str) -> Vec<u8> {
    let mut bytes = Vec::new();
    let mut rest = text;
    while let Some(character) = rest.chars().next() {
        let (byte, length) = if let Some(escape) = rest.strip_prefix("\\x") {
            (u8::from_str_radix(&escape[..2], 16).unwrap(), 4)
        } else if rest.starts_with('\\') {
            assert!(rest.starts_with("\\\\"), "{rest}");
            (b'\\', 2)
        } else {
            (u8::try_from(character).unwrap(), 1)
        };
        bytes.push(byte);
        rest = &rest[length..];
    }
    bytes
}

/// @brief Tells whether a text is only printable ASCII.
///
/// @param text The text.
///
/// @return `false` if it has any other character, a line feed too.
fn is_printable(text: &str) -> bool {
    text.bytes().all(|byte| (0x20..=0x7e).contains(&byte))
}

#[test]
fn every_byte() {
    for byte in 0..=u8::MAX {
        let expected = match byte {
            b'\\' => String::from("\\\\"),
            0x20..=0x7e => char::from(byte).to_string(),
            _ => format!("\\x{byte:02x}"),
        };
        assert_eq!(Escaped::new(&[byte]).to_string(), expected);
        let multiline = Escaped::multiline(&[byte]).to_string();
        if byte == b'\n' {
            assert_eq!(multiline, "\n");
        } else {
            assert_eq!(multiline, expected);
        }
    }
}

#[test]
fn a_bidirectional_override_is_escaped() {
    assert_eq!(
        Escaped::multiline("a\u{202e}b".as_bytes()).to_string(),
        r"a\xe2\x80\xaeb"
    );
}

#[test]
fn short_inputs_never_render_the_same() {
    let mut inputs = vec![Vec::new()];
    for first in 0..=u8::MAX {
        inputs.push(vec![first]);
        inputs.extend((0..=u8::MAX).map(|second| vec![first, second]));
    }
    for render in [Escaped::new, Escaped::multiline] {
        let texts: BTreeSet<String> = inputs
            .iter()
            .map(|input| render(input).to_string())
            .collect();
        assert_eq!(texts.len(), inputs.len());
    }
}

#[test]
fn generated_inputs_are_printable_and_can_be_read_back() {
    let mut generator = Generator(0x5eed);
    for _ in 0..20_000 {
        let input = generator.bytes();
        let line = Escaped::new(&input).to_string();
        assert!(is_printable(&line), "{line:?}");
        // A function that has an inverse is injective.
        assert_eq!(unescape(&line), input);

        let lines = Escaped::multiline(&input).to_string();
        assert!(is_printable(&lines.replace('\n', "")), "{lines:?}");
        assert_eq!(unescape(&lines), input);
    }
}

#[test]
fn generated_inputs_are_cut_with_the_right_count() {
    let mut generator = Generator(0xc07);
    for _ in 0..20_000 {
        let input = generator.bytes();
        let max = usize::from(generator.next().to_be_bytes()[0] % 80);
        let text = Escaped::truncated(&input, max).to_string();
        assert!(is_printable(&text), "{text:?}");
        let shown = input.len().min(max);
        let start = Escaped::new(&input[..shown]).to_string();
        let marker = match input.len() - shown {
            0 => String::new(),
            1 => String::from("\\[1 byte omitted]"),
            omitted => format!("\\[{omitted} bytes omitted]"),
        };
        assert_eq!(text, start + &marker);
    }
}

#[test]
fn the_target_cannot_write_the_marker() {
    let forged = Escaped::new(b"a\\[4 bytes omitted]").to_string();
    assert_eq!(forged, r"a\\[4 bytes omitted]");
    assert_ne!(forged, Escaped::truncated(b"abcde", 1).to_string());
    assert_eq!(
        Escaped::truncated(b"abc", 0).to_string(),
        r"\[3 bytes omitted]"
    );
}
