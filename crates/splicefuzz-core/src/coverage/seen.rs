/*
 * @file seen.rs
 * @brief What was reached so far, what is not to be trusted, and what is new.
 * @author Santiago Caicedo
 * @date 2026-12-26
 * @since 0.3.0
 * @copyright Apache-2.0
 */

//! @brief What was reached so far, what is not to be trusted, and what is new.

use alloc::vec;
use alloc::vec::Vec;

use super::{Classified, LengthMismatch, Trace, WORD, load, same_length};

/// @brief How new a trace is. The order is from the least to the most.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Novelty {
    /// @brief Every position was seen with the same bucket.
    Nothing,
    /// @brief Every position was seen, and at least one never with this bucket.
    NewBucket,
    /// @brief At least one position was never seen.
    NewPosition,
}

impl Novelty {
    /// @brief Tells whether there is something new.
    ///
    /// @return `false` only for [`Novelty::Nothing`].
    #[must_use]
    pub const fn is_new(self) -> bool {
        !matches!(self, Self::Nothing)
    }
}

/// @brief A set of positions of a map, such as the ones that change between two
/// executions of the same input.
///
/// @example
///
/// ```
/// use splicefuzz_core::coverage::{Buckets, Positions, Trace};
///
/// let trace = |counts: &[u8]| {
///     let mut trace = Trace::new();
///     trace.reset(counts.len());
///     trace.counts_mut().copy_from_slice(counts);
///     trace.classify(&Buckets::Classic)
/// };
/// let (first, second) = (trace(&[1, 0, 9]), trace(&[1, 1, 10]));
/// let mut unstable = Positions::new(3);
/// unstable.add_differences(&first, &second)?;
/// assert!(unstable.contains(1));
/// assert_eq!(unstable.count(), 1, "9 and 10 have the same bucket");
/// # Ok::<(), splicefuzz_core::coverage::LengthMismatch>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Positions {
    /// @brief 0xff for each position of the set, and 0 for the others, so that
    /// a word of it is a mask for a word of a trace.
    marks: Vec<u8>,
    /// @brief How many are in it.
    count: usize,
}

impl Positions {
    /// @brief Creates an empty set.
    ///
    /// @param len How many positions the map has.
    ///
    /// @return The set.
    #[must_use]
    pub fn new(len: usize) -> Self {
        Self {
            marks: vec![0; len],
            count: 0,
        }
    }

    /// @brief Counts the positions of the map.
    ///
    /// @return How many could be in the set.
    #[must_use]
    pub const fn map_len(&self) -> usize {
        self.marks.len()
    }

    /// @brief Counts the positions of the set.
    ///
    /// @return How many are in it.
    #[must_use]
    pub const fn count(&self) -> usize {
        self.count
    }

    /// @brief Makes a set out of its marks.
    ///
    /// @param marks One for each position of the map: 0 if it is not in the set, and
    /// anything else if it is.
    ///
    /// @return The set.
    #[must_use]
    pub fn from_marks(mut marks: Vec<u8>) -> Self {
        let mut count: usize = 0;
        for mark in marks.iter_mut().filter(|mark| **mark != 0) {
            *mark = u8::MAX;
            count = count.saturating_add(1);
        }
        Self { marks, count }
    }

    /// @brief Gives the marks.
    ///
    /// @return One for each position: 0xff for those of the set, and 0 for the others.
    #[must_use]
    pub fn marks(&self) -> &[u8] {
        &self.marks
    }

    /// @brief Looks for a position.
    ///
    /// @param position The position.
    ///
    /// @return Whether it is in the set. One outside the map is not.
    #[must_use]
    pub fn contains(&self, position: usize) -> bool {
        self.marks.get(position).is_some_and(|mark| *mark != 0)
    }

    /// @brief Takes every position out.
    pub fn clear(&mut self) {
        self.marks.fill(0);
        self.count = 0;
    }

    /// @brief Adds the positions at which two traces are different.
    ///
    /// @param first A trace.
    ///
    /// @param second Another one of the same map.
    ///
    /// @return Nothing.
    ///
    /// @retval `Err(LengthMismatch)` One of them has another length than the
    /// map of the set. The set does not change.
    pub fn add_differences(
        &mut self,
        first: &Trace<Classified>,
        second: &Trace<Classified>,
    ) -> Result<(), LengthMismatch> {
        same_length(self.marks.len(), first.len())?;
        same_length(self.marks.len(), second.len())?;
        let words = first.bits().chunks(WORD).zip(second.bits().chunks(WORD));
        for (marks, (first, second)) in self.marks.chunks_mut(WORD).zip(words) {
            let different = load(first) ^ load(second);
            if different != 0 {
                self.count = self.count.saturating_add(mark(marks, different));
            }
        }
        Ok(())
    }

    /// @brief Adds the positions of another set.
    ///
    /// @param other The other set.
    ///
    /// @return Nothing.
    ///
    /// @retval `Err(LengthMismatch)` It is about a map of another length. This
    /// one does not change.
    pub fn add_all(&mut self, other: &Self) -> Result<(), LengthMismatch> {
        same_length(self.marks.len(), other.marks.len())?;
        let words = other.marks.chunks(WORD).map(load);
        for (marks, others) in self.marks.chunks_mut(WORD).zip(words) {
            if others != 0 {
                self.count = self.count.saturating_add(mark(marks, others));
            }
        }
        Ok(())
    }

    /// @brief Counts the positions that a trace reached or that are in the set.
    ///
    /// If the set has the differences between that trace and others, it is what
    /// all of them reached together.
    ///
    /// @param trace The trace.
    ///
    /// @return How many there are.
    ///
    /// @retval `Err(LengthMismatch)` The trace has another length.
    pub fn count_with(&self, trace: &Trace<Classified>) -> Result<usize, LengthMismatch> {
        same_length(self.marks.len(), trace.len())?;
        let words = self.marks.chunks(WORD).zip(trace.bits().chunks(WORD));
        Ok(words
            .map(|(marks, bits)| load(marks) | load(bits))
            .filter(|word| *word != 0)
            .flat_map(u64::to_le_bytes)
            .filter(|byte| *byte != 0)
            .count())
    }
}

/// @brief Marks the positions of a word at which another one is not zero.
///
/// @param\[in,out\] marks The marks, up to 8.
///
/// @param word The other word.
///
/// @return How many were not marked before.
fn mark(marks: &mut [u8], word: u64) -> usize {
    let mut added: usize = 0;
    for (mark, byte) in marks.iter_mut().zip(word.to_le_bytes()) {
        if byte != 0 && *mark == 0 {
            *mark = u8::MAX;
            added = added.saturating_add(1);
        }
    }
    added
}

/// @brief The buckets that were seen at each position.
///
/// Judging does not change it and merging does, and both give the same answer.
/// Both take the positions that are unstable. They are cleared from what the
/// trace says before it is compared, so they are never new and never merged.
/// The trace itself does not change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Seen {
    /// @brief The bits of all the traces that were merged.
    bits: Vec<u8>,
    /// @brief How many positions have a bit.
    positions: usize,
}

impl Seen {
    /// @brief Creates a map in which nothing was seen.
    ///
    /// @param len How many positions it has.
    ///
    /// @return The map.
    #[must_use]
    pub fn new(len: usize) -> Self {
        Self {
            bits: vec![0; len],
            positions: 0,
        }
    }

    /// @brief Makes a map out of what was seen.
    ///
    /// @param bits The bits of the buckets of each position, as [`Seen::bits`] gives
    /// them. Any bytes are valid.
    ///
    /// @return The map.
    ///
    /// @example
    ///
    /// ```
    /// use splicefuzz_core::coverage::Seen;
    ///
    /// let seen = Seen::from_bits(vec![0, 3, 128]);
    /// assert_eq!((seen.map_len(), seen.positions()), (3, 2));
    /// assert_eq!(seen.bits(), [0, 3, 128]);
    /// ```
    #[must_use]
    pub fn from_bits(bits: Vec<u8>) -> Self {
        let positions = bits.iter().filter(|bits| **bits != 0).count();
        Self { bits, positions }
    }

    /// @brief Gives what was seen.
    ///
    /// @return The bits of the buckets of each position.
    #[must_use]
    pub fn bits(&self) -> &[u8] {
        &self.bits
    }

    /// @brief Counts the positions of the map.
    ///
    /// @return How many there are, seen or not.
    #[must_use]
    pub const fn map_len(&self) -> usize {
        self.bits.len()
    }

    /// @brief Counts the positions that were seen.
    ///
    /// @return How many have at least one bucket.
    #[must_use]
    pub const fn positions(&self) -> usize {
        self.positions
    }

    /// @brief Says how new a trace is.
    ///
    /// @param trace The trace.
    ///
    /// @param unstable The positions that do not count.
    ///
    /// @return The answer.
    ///
    /// @retval `Err(LengthMismatch)` One of the two has another length than the
    /// map.
    pub fn judge(
        &self,
        trace: &Trace<Classified>,
        unstable: &Positions,
    ) -> Result<Novelty, LengthMismatch> {
        self.check(trace, unstable)?;
        let mut novelty = Novelty::Nothing;
        for (seen, bits) in self.bits.chunks(WORD).zip(stable_words(trace, unstable)) {
            if bits != 0 {
                novelty = novelty.max(compare(load(seen), bits));
                if novelty == Novelty::NewPosition {
                    break;
                }
            }
        }
        Ok(novelty)
    }

    /// @brief Says how new a trace is, and adds it to what was seen.
    ///
    /// @param trace The trace.
    ///
    /// @param unstable The positions that do not count.
    ///
    /// @return What [`Seen::judge`] would have said before. After it, the same
    /// trace has nothing new.
    ///
    /// @retval `Err(LengthMismatch)` One of the two has another length than the
    /// map, which does not change.
    pub fn merge(
        &mut self,
        trace: &Trace<Classified>,
        unstable: &Positions,
    ) -> Result<Novelty, LengthMismatch> {
        self.check(trace, unstable)?;
        let mut novelty = Novelty::Nothing;
        let words = stable_words(trace, unstable);
        for (seen, bits) in self.bits.chunks_mut(WORD).zip(words) {
            if bits == 0 {
                continue;
            }
            let found = compare(load(seen), bits);
            if !found.is_new() {
                continue;
            }
            novelty = novelty.max(found);
            for (seen, bits) in seen.iter_mut().zip(bits.to_le_bytes()) {
                if *seen == 0 && bits != 0 {
                    self.positions = self.positions.saturating_add(1);
                }
                *seen |= bits;
            }
        }
        Ok(novelty)
    }

    /// @brief Checks that everything is about the same map.
    ///
    /// @param trace A trace.
    ///
    /// @param unstable A set of positions.
    ///
    /// @return Nothing.
    ///
    /// @retval `Err(LengthMismatch)` One of them is not.
    fn check(&self, trace: &Trace<Classified>, unstable: &Positions) -> Result<(), LengthMismatch> {
        same_length(self.bits.len(), trace.len())?;
        same_length(self.bits.len(), unstable.map_len())
    }
}

/// @brief Goes through a trace without its unstable positions.
///
/// @param trace The trace.
///
/// @param unstable The positions that are cleared.
///
/// @return The words of the trace.
pub(super) fn stable_words(
    trace: &Trace<Classified>,
    unstable: &Positions,
) -> impl Iterator<Item = u64> {
    let words = trace.bits().chunks(WORD).zip(unstable.marks.chunks(WORD));
    words.map(|(bits, marks)| load(bits) & !load(marks))
}

/// @brief Says how new one word is.
///
/// @param seen What was seen at its positions.
///
/// @param bits What was reached.
///
/// @return The answer for these positions.
fn compare(seen: u64, bits: u64) -> Novelty {
    if bits & !seen == 0 {
        return Novelty::Nothing;
    }
    let mut pairs = seen.to_le_bytes().into_iter().zip(bits.to_le_bytes());
    if pairs.any(|(seen, bits)| seen == 0 && bits != 0) {
        Novelty::NewPosition
    } else {
        Novelty::NewBucket
    }
}
