/*
 * @file stable.rs
 * @brief What a trace says when its unstable positions are left out.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.5.0
 * @copyright Apache-2.0
 */

//! @brief What a trace says when its unstable positions are left out.
//!
//! [`Seen`](super::Seen) says whether a trace is new. The functions here are
//! about one trace, or about two of the same map: which positions it reached,
//! how much work is behind it, which path it is, and whether another one is the
//! same.

use super::seen::stable_words;
use super::{Buckets, Classified, LengthMismatch, Positions, Trace, WORD, same_length};

/// @brief An odd constant with its bits spread out: 2^64 divided by the golden
/// ratio.
const SPREAD: u64 = 0x9e37_79b9_7f4a_7c15;

/// @brief The name of what an execution reached: a hash of its classified trace.
///
/// Two traces that are the same have the same name. Two that are different have
/// different ones except by chance, about once in 2^64 pairs, or because a target
/// made its counts so on purpose. So it is good for counting how often something
/// was seen, and not for deciding that two executions did the same:
/// [`Trace::is_same`] does that.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct PathId(u64);

impl PathId {
    /// @brief Makes a name out of its number.
    ///
    /// @param number What [`PathId::number`] gave.
    ///
    /// @return The name.
    #[must_use]
    pub const fn from_number(number: u64) -> Self {
        Self(number)
    }

    /// @brief Gives the number.
    ///
    /// @return All the 64 bits, which are equally good.
    #[must_use]
    pub const fn number(self) -> u64 {
        self.0
    }
}

/// @brief How much an execution did, as far as its trace tells.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Work {
    /// @brief Positions that it reached.
    pub reached: usize,
    /// @brief How many times it passed through all of them together, at the least:
    /// each position counts as the smallest number of its bucket.
    pub passes: u64,
}

impl Trace<Classified> {
    /// @brief Lists the positions that were reached.
    ///
    /// @param unstable The positions that are left out.
    ///
    /// @return The others that have a bucket, in order.
    ///
    /// @retval `Err(LengthMismatch)` The set is about a map of another length.
    ///
    /// @example
    ///
    /// ```
    /// use splicefuzz_core::coverage::{Buckets, Positions, Trace};
    ///
    /// let mut trace = Trace::new();
    /// trace.reset(12);
    /// trace.counts_mut()[2] = 1;
    /// trace.counts_mut()[9] = 40;
    /// let trace = trace.classify(&Buckets::Classic);
    /// let none = Positions::new(12);
    /// assert_eq!(trace.stable_positions(&none)?.collect::<Vec<_>>(), [2, 9]);
    /// assert_eq!(trace.work(&none, Buckets::Classic)?.passes, 1 + 32);
    /// # Ok::<(), splicefuzz_core::coverage::LengthMismatch>(())
    /// ```
    pub fn stable_positions<'a>(
        &'a self,
        unstable: &'a Positions,
    ) -> Result<impl Iterator<Item = usize> + use<'a>, LengthMismatch> {
        same_length(self.len(), unstable.map_len())?;
        Ok(reached_words(self, unstable).flat_map(|(index, word)| {
            let first = index.saturating_mul(WORD);
            (first..)
                .zip(word.to_le_bytes())
                .filter(|(_, bits)| *bits != 0)
                .map(|(position, _)| position)
        }))
    }

    /// @brief Says how much the execution did.
    ///
    /// @param unstable The positions that are left out.
    ///
    /// @param buckets The table with which the trace was classified.
    ///
    /// @return The numbers. They depend only on what is stable in the trace, so
    /// two runs of the same input give the same ones.
    ///
    /// @retval `Err(LengthMismatch)` The set is about a map of another length.
    pub fn work(&self, unstable: &Positions, buckets: Buckets) -> Result<Work, LengthMismatch> {
        same_length(self.len(), unstable.map_len())?;
        let mut work = Work::default();
        for (_, word) in reached_words(self, unstable) {
            for bits in word.to_le_bytes().into_iter().filter(|bits| *bits != 0) {
                work.reached = work.reached.saturating_add(1);
                work.passes = work.passes.saturating_add(buckets.least(bits).into());
            }
        }
        Ok(work)
    }

    /// @brief Names what the execution reached.
    ///
    /// @param unstable The positions that are left out.
    ///
    /// @return The name. It is not the same for the same input after a position
    /// that it reached was found to be unstable.
    ///
    /// @retval `Err(LengthMismatch)` The set is about a map of another length.
    pub fn path(&self, unstable: &Positions) -> Result<PathId, LengthMismatch> {
        same_length(self.len(), unstable.map_len())?;
        let mut hash: u64 = 0;
        for (index, word) in reached_words(self, unstable) {
            // The place is part of it: the same counts somewhere else are
            // another path.
            let place = u64::try_from(index).unwrap_or(u64::MAX);
            for part in [place, word] {
                hash = (hash.rotate_left(29) ^ part).wrapping_mul(SPREAD);
                hash ^= hash >> 32;
            }
        }
        hash = (hash ^ (hash >> 29)).wrapping_mul(SPREAD);
        Ok(PathId(hash ^ (hash >> 32)))
    }

    /// @brief Tells whether another execution reached the same, position by
    /// position. No hash takes part in the answer.
    ///
    /// @param other The other trace.
    ///
    /// @param unstable The positions that are left out.
    ///
    /// @return Whether every other position has the same bucket in both.
    ///
    /// @retval `Err(LengthMismatch)` The three are not about the same map.
    pub fn is_same(&self, other: &Self, unstable: &Positions) -> Result<bool, LengthMismatch> {
        same_length(self.len(), other.len())?;
        same_length(self.len(), unstable.map_len())?;
        Ok(stable_words(self, unstable).eq(stable_words(other, unstable)))
    }
}

/// @brief Goes through the words of a trace that are not zero.
///
/// @param trace The trace.
///
/// @param unstable The positions that are cleared.
///
/// @return The number of each word, from 0, and its bits.
fn reached_words<'a>(
    trace: &'a Trace<Classified>,
    unstable: &'a Positions,
) -> impl Iterator<Item = (usize, u64)> + use<'a> {
    stable_words(trace, unstable)
        .enumerate()
        .filter(|(_, word)| *word != 0)
}
