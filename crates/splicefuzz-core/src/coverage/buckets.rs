/*
 * @file buckets.rs
 * @brief The tables that turn a count into one of eight bits.
 * @author Santiago Caicedo
 * @date 2026-12-26
 * @since 0.3.0
 * @copyright Apache-2.0
 */

//! @brief The tables that turn a count into one of eight bits.

/// @brief How counts are grouped. Two counts of the same bucket are the same
/// behaviour.
///
/// Both tables have eight buckets, one for each bit of a byte, so what was seen
/// at a position fits in one byte.
///
/// | Bit | [`Classic`](Self::Classic) | [`V5`](Self::V5) |
/// | --- | --- | --- |
/// | 0 | 1 | 1 |
/// | 1 | 2 | 2 to 3 |
/// | 2 | 3 | 4 to 7 |
/// | 3 | 4 to 7 | 8 to 15 |
/// | 4 | 8 to 15 | 16 to 31 |
/// | 5 | 16 to 31 | 32 to 63 |
/// | 6 | 32 to 127 | 64 to 127 |
/// | 7 | 128 or more | 128 or more |
///
/// @example
///
/// ```
/// use splicefuzz_core::coverage::Buckets;
///
/// assert_eq!(Buckets::default(), Buckets::Classic);
/// assert_eq!(Buckets::Classic.bit(3), 0b100);
/// assert_eq!(Buckets::V5.bit(3), 0b10);
/// assert_eq!(Buckets::V5.bit(0), 0);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Buckets {
    /// @brief The ones of the original AFL. They tell 2 from 3.
    #[default]
    Classic,
    /// @brief The ones that AFL++ uses since its version 5.00c, which are the
    /// powers of two. They tell 32 from 64.
    V5,
}

impl Buckets {
    /// @brief Every table.
    pub const ALL: [Self; 2] = [Self::Classic, Self::V5];

    /// @brief Gives the bit of a count.
    ///
    /// @param count How many times a position was reached.
    ///
    /// @return A byte with exactly one bit, or zero if the count is zero.
    #[must_use]
    pub const fn bit(self, count: u8) -> u8 {
        match self {
            Self::Classic => match count {
                0 => 0,
                1 => 1,
                2 => 1 << 1,
                3 => 1 << 2,
                4..=7 => 1 << 3,
                8..=15 => 1 << 4,
                16..=31 => 1 << 5,
                32..=127 => 1 << 6,
                128..=255 => 1 << 7,
            },
            Self::V5 => match count {
                0 => 0,
                1 => 1,
                2..=3 => 1 << 1,
                4..=7 => 1 << 2,
                8..=15 => 1 << 3,
                16..=31 => 1 << 4,
                32..=63 => 1 << 5,
                64..=127 => 1 << 6,
                128..=255 => 1 << 7,
            },
        }
    }

    /// @brief Gives the smallest count of a bucket.
    ///
    /// @param bit What [`Buckets::bit`] gave. If it has several bits, the highest
    /// one counts.
    ///
    /// @return The count, or zero if there is no bit.
    #[must_use]
    pub const fn least(self, bit: u8) -> u8 {
        let Some(bucket) = bit.checked_ilog2() else {
            return 0;
        };
        match self {
            // The first three buckets of this table have one count each.
            Self::Classic => match bucket {
                0 => 1,
                1 => 2,
                2 => 3,
                3 => 4,
                4 => 8,
                5 => 16,
                6 => 32,
                _ => 128,
            },
            // And this one starts each bucket at a power of two.
            Self::V5 => 1_u8.wrapping_shl(bucket),
        }
    }
}
