/*
 * @file digest.rs
 * @brief A short number for many bytes, to notice that they changed.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.8.0
 * @copyright Apache-2.0
 */

//! @brief A short number for many bytes, to notice that they changed.

/// @brief The hash FNV-1a of 64 bits (G. Fowler, L. C. Noll and K.-P. Vo).
///
/// Bytes of the same length that differ in a single one never have the same hash: each
/// step gives different results for different bytes, and for different states. Any other
/// two have the same one by chance, about once in 2^64 pairs.
///
/// @warning It is not made to resist somebody who looks for collisions. It tells an
/// accident from the right bytes, and not an attack.
///
/// @example
///
/// ```
/// use splicefuzz_core::Fnv;
///
/// let mut hash = Fnv::new();
/// hash.write(b"foo");
/// hash.write(b"bar");
/// assert_eq!(hash.number(), 0x8594_4171_f739_67e8);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fnv(u64);

impl Fnv {
    /// @brief Starts a hash.
    ///
    /// @return The hash of no bytes.
    #[must_use]
    pub const fn new() -> Self {
        Self(0xcbf2_9ce4_8422_2325)
    }

    /// @brief Goes on with a hash.
    ///
    /// @param number What [`Fnv::number`] gave.
    ///
    /// @return The hash of the same bytes.
    #[must_use]
    pub const fn resumed_at(number: u64) -> Self {
        Self(number)
    }

    /// @brief Hashes some bytes.
    ///
    /// @param bytes The bytes.
    ///
    /// @return The number.
    #[must_use]
    pub fn of(bytes: &[u8]) -> u64 {
        let mut hash = Self::new();
        hash.write(bytes);
        hash.number()
    }

    /// @brief Adds bytes.
    ///
    /// @param bytes The bytes.
    pub fn write(&mut self, bytes: &[u8]) {
        for byte in bytes {
            self.0 = (self.0 ^ u64::from(*byte)).wrapping_mul(0x0000_0100_0000_01b3);
        }
    }

    /// @brief Adds a number, and then as many bytes as it says. So where one piece ends and
    /// the next one starts is part of the hash.
    ///
    /// @param bytes The bytes.
    pub fn write_piece(&mut self, bytes: &[u8]) {
        let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        self.write(&len.to_le_bytes());
        self.write(bytes);
    }

    /// @brief Gives the hash of what was added so far.
    ///
    /// @return The number.
    #[must_use]
    pub const fn number(self) -> u64 {
        self.0
    }
}

impl Default for Fnv {
    /// @brief Starts a hash.
    ///
    /// @return The same as [`Fnv::new`].
    fn default() -> Self {
        Self::new()
    }
}
