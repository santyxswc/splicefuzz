/*
 * @file support.rs
 * @brief Reads the fixtures, and writes fields over them.
 * @author Santiago Caicedo
 * @date 2026-12-26
 * @since 0.3.0
 * @copyright Apache-2.0
 */

//! @brief Reads the fixtures, and writes fields over them.

/// @brief Reads a fixture.
///
/// @param text Its text. The format is in the README of the fixtures.
///
/// @return The bytes.
pub fn fixture(text: &str) -> Vec<u8> {
    let mut lines = text.lines();
    let len = lines.next().unwrap().strip_prefix("length ").unwrap();
    let mut bytes = vec![0; len.parse().unwrap()];
    for line in lines {
        let (at, digits) = line.split_once(' ').unwrap();
        let at = usize::from_str_radix(at, 16).unwrap();
        for (index, digits) in digits.as_bytes().chunks(2).enumerate() {
            let digits = str::from_utf8(digits).unwrap();
            bytes[at + index] = u8::from_str_radix(digits, 16).unwrap();
        }
    }
    bytes
}

/// @brief The greeting of a real program.
///
/// @return The bytes.
pub fn greeting() -> Vec<u8> {
    fixture(include_str!("../fixtures/greeting.txt"))
}

/// @brief The table of the same program.
///
/// @return The bytes.
pub fn table() -> Vec<u8> {
    fixture(include_str!("../fixtures/table.txt"))
}

/// @brief Changes some bytes.
///
/// @param bytes All of them.
///
/// @param at Where the change starts.
///
/// @param field What goes there.
///
/// @return The result.
pub fn with(mut bytes: Vec<u8>, at: usize, field: &[u8]) -> Vec<u8> {
    bytes[at..at + field.len()].copy_from_slice(field);
    bytes
}
