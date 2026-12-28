/*
 * @file mutation.rs
 * @brief Damaged reports never make the parser panic.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

//! @brief Damaged reports never make the parser panic, and what is read from
//! them respects the limits and can be displayed.

use splicefuzz_triage::{Limits, parse_ubsan};

use crate::check::check_input;
use crate::fixtures::{names, read};
use crate::ubsan;

/// @brief Damaged versions of each fixture, besides the cut ones.
const VERSIONS: usize = 1000;

/// @brief Limits that a small report reaches.
const TIGHT: Limits = Limits {
    max_report_len: 1500,
    max_line_len: 120,
    max_frames: 3,
    max_stacks: 2,
    max_name_len: 10,
};

/// @brief Pieces that mean something to the parser or to a terminal.
const PIECES: &[&[u8]] = &[
    b"\0",
    b"\n",
    b"\r\n",
    b"\n\n",
    b"\x1b[31m",
    b"\x1b]0;title\x07",
    b"\xff\xfe",
    b"\xe2\x80\xae",
    b" ",
    b":",
    b"(",
    b")",
    b" (/",
    b" /",
    b" in ",
    b"+0x",
    b"0x",
    b":4294967296",
    b"0xffffffffffffffff",
    b"0x10000000000000000",
    b"99999999999999999999999999",
    b"-1",
    b"    #0 0x1\n",
    b"    #99999999999 0x1\n",
    b" (BuildId: ",
    b"==1==ERROR: AddressSanitizer: ",
    b"\n==2==ERROR: AddressSanitizer: SEGV\n",
    b"\n==4294967296==ERROR: AddressSanitizer: SEGV\n",
    b"==1==ERROR: LeakSanitizer: ",
    b"SUMMARY: AddressSanitizer: ",
    b"READ of size ",
    b" on address ",
    b" (pc ",
    b"\nfreed by thread T0 here:\n",
    b": runtime error: ",
    b"\na.c:1:2: runtime error: division by zero\n",
    b"\n==3==ERROR: UndefinedBehaviorSanitizer: SEGV\n",
    b"SUMMARY: UndefinedBehaviorSanitizer: ",
    b" misaligned address ",
];

/// @brief Generates the same numbers in every run (xorshift64).
struct Generator(u64);

impl Generator {
    /// @brief Gives a number below a bound.
    ///
    /// @param bound The bound. For 0 the number is 0.
    ///
    /// @return The number.
    fn below(&mut self, bound: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        let bound = u64::try_from(bound.max(1)).unwrap();
        usize::try_from(self.0 % bound).unwrap()
    }

    /// @brief Gives a place in a text, more often in its first lines, where
    /// the header is.
    ///
    /// @param text The text.
    ///
    /// @return An offset, at most the length.
    fn place(&mut self, text: &[u8]) -> usize {
        let end = if self.below(2) == 0 {
            text.len().min(400)
        } else {
            text.len()
        };
        self.below(end + 1)
    }
}

/// @brief Finds where the lines of a text begin.
///
/// @param text The text.
///
/// @return The offsets, 0 first and the length last.
fn boundaries(text: &[u8]) -> Vec<usize> {
    let mut starts = vec![0];
    starts.extend((1..text.len()).filter(|at| text[at - 1] == b'\n'));
    starts.push(text.len());
    starts
}

/// @brief Damages a text in one way.
///
/// @param text The text.
///
/// @param generator Source of the decisions.
fn mutate(text: &mut Vec<u8>, generator: &mut Generator) {
    let at = generator.place(text);
    match generator.below(8) {
        0 => {
            if let Some(byte) = text.get_mut(at) {
                *byte ^= 1 << generator.below(8);
            }
        }
        1 => text.insert(at, u8::try_from(generator.below(256)).unwrap()),
        2 => {
            let end = (at + 1 + generator.below(20)).min(text.len());
            text.drain(at..end);
        }
        3 => {
            let lines = boundaries(text);
            let line = generator.below(lines.len() - 1);
            let line = text[lines[line]..lines[line + 1]].to_vec();
            let to = lines[generator.below(lines.len())];
            text.splice(to..to, line);
        }
        4 => text.truncate(at),
        // A number becomes a huge one.
        5 => {
            if let Some(digit) = text[at..].iter().position(u8::is_ascii_digit) {
                let digits = vec![b'9'; 1 + generator.below(40)];
                text.splice(at + digit..at + digit, digits);
            }
        }
        // A line longer than the default limit is expensive, so it is rare.
        6 if generator.below(50) == 0 => {
            text.splice(at..at, vec![b'A'; 70_000]);
        }
        6 => {
            text.splice(at..at, vec![b'A'; 200]);
        }
        _ => {
            let piece = PIECES[generator.below(PIECES.len())];
            text.splice(at..at, piece.iter().copied());
        }
    }
}

#[test]
fn damaged_reports_are_read_or_refused() {
    let mut generator = Generator(0x5eed);
    let mut accepted = 0;
    let mut refused = 0;
    for name in names() {
        let original = read(&name);
        for _ in 0..VERSIONS {
            let mut text = original.clone();
            for _ in 0..=generator.below(4) {
                mutate(&mut text, &mut generator);
            }
            if check_input(&text, &Limits::default()) {
                accepted += 1;
            } else {
                refused += 1;
            }
            check_input(&text, &TIGHT);
        }
    }
    // Damage that is always fatal, or never, would not test much.
    assert!(accepted > 10_000, "{accepted}");
    assert!(refused > 3_000, "{refused}");
}

#[test]
fn damaged_reports_of_ubsan_are_read_or_refused() {
    let mut generator = Generator(0x5eed);
    let (mut accepted, mut refused) = (0, 0);
    for name in ubsan::names() {
        let original = ubsan::read(&name);
        for _ in 0..VERSIONS {
            let mut text = original.clone();
            for _ in 0..=generator.below(4) {
                mutate(&mut text, &mut generator);
            }
            for limits in [Limits::default(), TIGHT] {
                match parse_ubsan(&text, &limits) {
                    Ok(report) => {
                        ubsan::check_report(&report, &limits);
                        accepted += 1;
                    }
                    Err(_) => refused += 1,
                }
            }
        }
    }
    assert!(accepted > 10_000, "{accepted}");
    assert!(refused > 3_000, "{refused}");
}

#[test]
fn reports_cut_after_any_line_are_read() {
    for name in names() {
        let text = read(&name);
        let header = text
            .windows(27)
            .position(|window| window == b"==ERROR: AddressSanitizer: ");
        for end in boundaries(&text) {
            assert_eq!(
                check_input(&text[..end], &Limits::default()),
                header.is_some_and(|header| header < end),
                "{name} {end}"
            );
        }
    }
}

#[test]
fn hostile_names_are_escaped_in_every_field() {
    let hostile = b"\x1b[2J\0\xff";
    for name in names() {
        let text = read(&name);
        for target in [
            &b"main"[..],
            b"/src/",
            b"/build/",
            b"BuildId: ",
            b"SUMMARY: AddressSanitizer: ",
        ] {
            let mut damaged = Vec::new();
            let mut rest = &text[..];
            while let Some(at) = rest
                .windows(target.len())
                .position(|window| window == target)
            {
                damaged.extend_from_slice(&rest[..at + target.len()]);
                damaged.extend_from_slice(hostile);
                rest = &rest[at + target.len()..];
            }
            damaged.extend_from_slice(rest);
            assert_eq!(
                check_input(&damaged, &Limits::default()),
                !name.starts_with("no-report."),
                "{name}"
            );
        }
    }
}
