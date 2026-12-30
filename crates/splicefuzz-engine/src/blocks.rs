/*
 * @file blocks.rs
 * @brief Which blocks of an input are tried when it is made smaller, and in which order.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.5.0
 * @copyright Apache-2.0
 */

//! @brief Which blocks of an input are tried when it is made smaller, and in which order.

use core::num::NonZeroU32;

use splicefuzz_core::mutation::MutationOp;

/// @brief The smallest block that the trimming of a campaign removes, in bytes.
///
/// `afl-fuzz` has the same limit. Going down to single bytes costs one execution
/// for each byte that stays, and leaves nothing for the mutator to overwrite.
pub const SMALLEST_BLOCK: u32 = 4;

/// @brief The blocks to remove from an input, one after the other.
///
/// The trimming of a campaign and [`tmin`](crate::tmin()) use them.
///
/// The size of a block starts at the largest power of two that is not over half
/// of the input, and is halved after each pass, down to the smallest one. A pass goes from
/// the end of the input to its start, so what a removal moves was tried already.
/// The last block of a pass can be shorter. At least one byte stays.
///
/// The idea of removing blocks from large to small while the trace stays the same
/// is of `afl-fuzz` (M. Zalewski, "Technical 'whitepaper' for afl-fuzz",
/// section 5). The order and the sizes are of this project.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Blocks {
    /// @brief The size of the blocks of the last pass, in bytes.
    smallest: u32,
    /// @brief The length of the input as it is now.
    len: u32,
    /// @brief The size of the blocks of this pass.
    size: u32,
    /// @brief Where the next block ends.
    end: u32,
    /// @brief The length of the block that was given last.
    given: u32,
}

impl Blocks {
    /// @brief Starts with an input.
    ///
    /// @param len Its length. What is past an offset of 32 bits is not tried.
    ///
    /// @param smallest The size of the blocks of the last pass, in bytes. It is at
    /// least 1.
    ///
    /// @return The blocks.
    pub fn new(len: usize, smallest: u32) -> Self {
        let len = u32::try_from(len).unwrap_or(u32::MAX);
        let size = (len / 2)
            .checked_ilog2()
            .map_or(0, |power| 1_u32.wrapping_shl(power));
        Self {
            smallest: smallest.max(1),
            len,
            size,
            end: len,
            given: 0,
        }
    }

    /// @brief Goes on with an input whose blocks were tried in part, down to the smallest
    /// ones of the trimming.
    ///
    /// @param len Its length now.
    ///
    /// @param size The first number of [`Blocks::place`].
    ///
    /// @param end The second one.
    ///
    /// @return The blocks that are left, or `None` if there is no such place.
    pub fn resumed_at(len: usize, size: u32, end: u32) -> Option<Self> {
        let whole = Self::new(len, SMALLEST_BLOCK);
        (end <= whole.len && (size == 0 || size.is_power_of_two())).then_some(Self {
            size,
            end,
            ..whole
        })
    }

    /// @brief Says where it is, before the next block is asked for.
    ///
    /// @return The size of the blocks of this pass, and where the next one ends.
    pub const fn place(&self) -> (u32, u32) {
        (self.size, self.end)
    }

    /// @brief Gives the next block to try.
    ///
    /// @return The operation that removes it, or `None` if there is none left.
    pub fn next(&mut self) -> Option<MutationOp> {
        while self.size >= self.smallest {
            let start = self.end.saturating_sub(self.size);
            let given = self.end.saturating_sub(start);
            if given > 0 && given < self.len {
                self.end = start;
                self.given = given;
                return Some(MutationOp::Delete {
                    offset: start,
                    len: NonZeroU32::MIN.saturating_add(given.saturating_sub(1)),
                });
            }
            self.size /= 2;
            self.end = self.len;
        }
        None
    }

    /// @brief Is told that the block that was given last is not in the input any
    /// more.
    pub fn removed(&mut self) {
        self.len = self.len.saturating_sub(self.given);
        self.given = 0;
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use super::*;

    /// @brief Goes through all the blocks of an entry.
    ///
    /// @param len Its length.
    ///
    /// @param removes Tells whether a block can be removed.
    ///
    /// @return Each block, with its offset and its length, and the length that is
    /// left.
    fn walk(len: usize, removes: impl Fn(u32, u32) -> bool) -> (Vec<(u32, u32)>, u32) {
        let mut blocks = Blocks::new(len, 4);
        let mut tried = Vec::new();
        while let Some(MutationOp::Delete { offset, len }) = blocks.next() {
            assert!(
                offset.saturating_add(len.get()) <= blocks.len,
                "it is inside the entry"
            );
            assert!(len.get() < blocks.len, "something stays");
            tried.push((offset, len.get()));
            if removes(offset, len.get()) {
                blocks.removed();
            }
        }
        (tried, blocks.len)
    }

    #[test]
    fn blocks_go_from_large_to_small_and_from_the_end() {
        let (tried, left) = walk(18, |_, _| false);
        let expected = [
            (10, 8),
            (2, 8),
            (0, 2),
            (14, 4),
            (10, 4),
            (6, 4),
            (2, 4),
            (0, 2),
        ];
        assert_eq!(tried, expected);
        assert_eq!(left, 18);
    }

    #[test]
    fn short_entries_are_left_alone() {
        for len in 0..8 {
            assert_eq!(walk(len, |_, _| true).0, []);
        }
        assert_eq!(walk(8, |_, _| true), ([(4, 4)].to_vec(), 4));
    }

    #[test]
    fn the_last_pass_can_be_of_single_bytes() {
        let mut blocks = Blocks::new(3, 1);
        let mut tried = Vec::new();
        while let Some(MutationOp::Delete { offset, len }) = blocks.next() {
            tried.push((offset, len.get()));
        }
        assert_eq!(tried, [(2, 1), (1, 1), (0, 1)]);
        assert_eq!(Blocks::new(1, 1).next(), None);
        assert_eq!(Blocks::new(0, 0).next(), None);
    }

    #[test]
    fn something_always_stays() {
        for len in 1..300 {
            let (_, left) = walk(len, |_, _| true);
            assert!((1..=4).contains(&left) || len < 8, "{len}: {left}");
        }
    }

    #[test]
    fn it_goes_on_from_every_place_and_from_no_other() {
        for len in 0..40 {
            let mut blocks = Blocks::new(len, SMALLEST_BLOCK);
            loop {
                let (size, end) = blocks.place();
                let resumed = Blocks::resumed_at(len, size, end);
                let next = blocks.next();
                let is_last = next.is_none();
                let resumed = resumed.map(|mut resumed| resumed.next());
                assert_eq!(resumed, Some(next), "{len} {size} {end}");
                if is_last {
                    break;
                }
            }
        }
        // It ends after the input.
        assert_eq!(Blocks::resumed_at(16, 8, 17), None);
        // The size of a block is a power of two.
        assert_eq!(Blocks::resumed_at(16, 6, 16), None);
        assert_eq!(Blocks::resumed_at(16, 6, 17), None);
    }

    #[test]
    fn a_length_over_32_bits_does_not_fail() {
        let mut blocks = Blocks::new(usize::MAX, 4);
        assert!(blocks.next().is_some());
        blocks.removed();
        assert!(blocks.next().is_some());
    }
}
