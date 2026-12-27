/*
 * @file values.rs
 * @brief The values that a walk writes over the integers of an input.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.5.0
 * @copyright Apache-2.0
 */

//! @brief The values that a walk writes over the integers of an input.
//!
//! They are a part of what [`boundary`](crate::boundary) draws, for the same
//! reasons, and few enough to write each one at each place.
//!
//! For two and four bytes there are two lists. If the bytes of a value of the first
//! one are swapped, the result is in that list too. So writing the first list with
//! the least significant byte first, and the second one in both orders, gives
//! everything once.

use splicefuzz_core::mutation::IntegerValue;

use super::Span;

/// @brief The values of one byte.
const BYTES: [u8; 10] = [0, 1, 10, 16, 32, 64, 100, 0x7f, 0x80, 0xff];

/// @brief The values of two bytes that are in the list in both orders: 0 and -1, 1
/// and 256, 128 and the smallest number, the largest one and -129.
const WORDS_SYMMETRIC: [u16; 8] = [0, 0xffff, 1, 0x100, 0x80, 0x8000, 0x7fff, 0xff7f];

/// @brief The other ones of two bytes.
const WORDS: [u16; 8] = [0x7f, 0xff, 0x200, 0x400, 1000, 0x1000, 10_000, 0xff80];

/// @brief The values of four bytes that are in the list in both orders: 0 and -1,
/// 128 and the smallest number, the largest one and -129, 256 and 65536, 4096 and a
/// mebibyte.
const LONGS_SYMMETRIC: [u32; 10] = [
    0,
    0xffff_ffff,
    0x80,
    0x8000_0000,
    0x7fff_ffff,
    0xffff_ff7f,
    0x100,
    0x1_0000,
    0x1000,
    0x10_0000,
];

/// @brief The other ones of four bytes.
const LONGS: [u32; 11] = [
    1,
    0x7f,
    0xff,
    1000,
    0x7fff,
    0x8000,
    0xffff,
    1_000_000,
    0xffff_7fff,
    0xffff_8000,
    0xffff_ff80,
];

/// @brief Counts the values of a width, with the orders of their bytes.
///
/// @param span The width.
///
/// @return How many there are.
pub fn count(span: Span) -> u64 {
    let both = |once: usize, twice: usize| once.saturating_add(twice.saturating_mul(2));
    let count = match span {
        Span::One => BYTES.len(),
        Span::Two => both(WORDS_SYMMETRIC.len(), WORDS.len()),
        Span::Four => both(LONGS_SYMMETRIC.len(), LONGS.len()),
    };
    u64::try_from(count).unwrap_or(u64::MAX)
}

/// @brief Gives a value.
///
/// @param span The width.
///
/// @param number Its number.
///
/// @return The value, or `None` if the number is not below [`count`].
pub fn nth(span: Span, number: u64) -> Option<IntegerValue> {
    let number = usize::try_from(number).ok()?;
    match span {
        Span::One => BYTES.get(number).copied().map(IntegerValue::U8),
        Span::Two => {
            let first = WORDS_SYMMETRIC.iter().chain(&WORDS);
            let first = first.copied().map(IntegerValue::U16Le);
            let swapped = WORDS.iter().copied().map(IntegerValue::U16Be);
            first.chain(swapped).nth(number)
        }
        Span::Four => {
            let first = LONGS_SYMMETRIC.iter().chain(&LONGS);
            let first = first.copied().map(IntegerValue::U32Le);
            let swapped = LONGS.iter().copied().map(IntegerValue::U32Be);
            first.chain(swapped).nth(number)
        }
    }
}

/// @brief Tells whether some bytes are a value in one of its orders.
///
/// @param bytes One, two or four bytes.
///
/// @return Whether they are.
pub fn has(bytes: &[u8]) -> bool {
    match *bytes {
        [byte] => BYTES.contains(&byte),
        [one, other] => {
            let (little, big) = (
                u16::from_le_bytes([one, other]),
                u16::from_be_bytes([one, other]),
            );
            WORDS_SYMMETRIC.contains(&little) || WORDS.contains(&little) || WORDS.contains(&big)
        }
        [a, b, c, d] => {
            let bytes = [a, b, c, d];
            let (little, big) = (u32::from_le_bytes(bytes), u32::from_be_bytes(bytes));
            LONGS_SYMMETRIC.contains(&little) || LONGS.contains(&little) || LONGS.contains(&big)
        }
        _ => false,
    }
}
