/*
 * @file blocks.rs
 * @brief Which blocks of an entry trimming tries to remove, and in which order.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.5.0
 * @copyright Apache-2.0
 */

//! @brief Which blocks of an entry trimming tries to remove, and in which order.

use core::num::NonZeroU32;

use splicefuzz_core::mutation::MutationOp;

/// @brief The smallest block that is tried, in bytes.
///
/// `afl-fuzz` has the same limit. Going down to single bytes costs one execution
/// for each byte that stays, and leaves nothing for the mutator to overwrite.
const SMALLEST: u32 = 4;

/// @brief The blocks to remove from an entry, one after the other.
///
/// The size of a block starts at the largest power of two that is not over half
/// of the entry, and is halved after each pass, down to 4 bytes. A pass goes from
/// the end of the entry to its start, so what a removal moves was tried already.
/// The last block of a pass can be shorter. At least one byte stays.
///
/// The idea of removing blocks from large to small while the trace stays the same
/// is of `afl-fuzz` (M. Zalewski, "Technical 'whitepaper' for afl-fuzz",
/// section 5). The order and the sizes are of this project.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Blocks {
    /// @brief The length of the entry as it is now.
    len: u32,
    /// @brief The size of the blocks of this pass.
    size: u32,
    /// @brief Where the next block ends.
    end: u32,
    /// @brief The length of the block that was given last.
    given: u32,
}

impl Blocks {
    /// @brief Starts with an entry.
    ///
    /// @param len Its length. What is past an offset of 32 bits is not tried.
    ///
    /// @return The blocks.
    pub fn new(len: usize) -> Self {
        let len = u32::try_from(len).unwrap_or(u32::MAX);
        let size = (len / 2)
            .checked_ilog2()
            .map_or(0, |power| 1_u32.wrapping_shl(power));
        Self {
            len,
            size,
            end: len,
            given: 0,
        }
    }

    /// @brief Gives the next block to try.
    ///
    /// @return The operation that removes it, or `None` if there is none left.
    pub fn next(&mut self) -> Option<MutationOp> {
        while self.size >= SMALLEST {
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

    /// @brief Is told that the block that was given last is not in the entry any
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
        let mut blocks = Blocks::new(len);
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
    fn something_always_stays() {
        for len in 1..300 {
            let (_, left) = walk(len, |_, _| true);
            assert!((1..=4).contains(&left) || len < 8, "{len}: {left}");
        }
    }

    #[test]
    fn a_length_over_32_bits_does_not_fail() {
        let mut blocks = Blocks::new(usize::MAX);
        assert!(blocks.next().is_some());
        blocks.removed();
        assert!(blocks.next().is_some());
    }
}
