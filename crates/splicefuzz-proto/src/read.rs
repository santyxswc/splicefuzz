/*
 * @file read.rs
 * @brief Reads numbers at a position of some bytes.
 * @author Santiago Caicedo
 * @date 2026-12-26
 * @since 0.3.0
 * @copyright Apache-2.0
 */

//! @brief Reads numbers at a position of some bytes.

/// @brief Gives the bytes at a position.
///
/// @param bytes Where to read.
///
/// @param at The position.
///
/// @return `None` if they are not all there.
fn array<const N: usize>(bytes: &[u8], at: usize) -> Option<[u8; N]> {
    bytes.get(at..)?.first_chunk::<N>().copied()
}

/// @brief Reads a number of 32 bits.
///
/// @param bytes Where to read.
///
/// @param at The position.
///
/// @return `None` if it is not all there.
pub(crate) fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    array(bytes, at).map(u32::from_ne_bytes)
}

/// @brief Reads a number of 64 bits.
///
/// @param bytes Where to read.
///
/// @param at The position.
///
/// @return `None` if it is not all there.
pub(crate) fn u64_at(bytes: &[u8], at: usize) -> Option<u64> {
    array(bytes, at).map(u64::from_ne_bytes)
}

/// @brief Reads a byte.
///
/// @param bytes Where to read.
///
/// @param at The position.
///
/// @return `None` if it is not there.
pub(crate) fn u8_at(bytes: &[u8], at: usize) -> Option<u8> {
    bytes.get(at).copied()
}
