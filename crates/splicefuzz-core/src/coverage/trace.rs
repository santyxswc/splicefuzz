/*
 * @file trace.rs
 * @brief What one execution reached, with its state in its type.
 * @author Santiago Caicedo
 * @date 2026-12-26
 * @since 0.3.0
 * @copyright Apache-2.0
 */

//! @brief What one execution reached, with its state in its type.

use alloc::vec::Vec;
use core::marker::PhantomData;

use super::{Buckets, WORD, load};

/// @brief The state of a [`Trace`] that has counts, as the target left them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Raw;

/// @brief The state of a [`Trace`] that has one bucket bit at each position
/// that was reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Classified;

/// @brief What one execution reached: one byte for each position of the map.
///
/// `S` is [`Raw`] or [`Classified`]. The buffer is used again: an execution
/// fills a raw trace, [`Trace::classify`] changes it in place, and
/// [`Trace::recycle`] gives it back for the next one. Once it has grown, none of
/// that allocates.
///
/// A classified trace can be compared with what was seen:
///
/// ```
/// use splicefuzz_core::coverage::{Buckets, Positions, Seen, Trace};
///
/// let trace = Trace::new().classify(&Buckets::Classic);
/// let _ = Seen::new(0).judge(&trace, &Positions::new(0));
/// ```
///
/// One with counts cannot. This is the same without the call, and it does not
/// compile:
///
/// ```compile_fail,E0308
/// use splicefuzz_core::coverage::{Buckets, Positions, Seen, Trace};
///
/// let trace = Trace::new();
/// let _ = Seen::new(0).judge(&trace, &Positions::new(0));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Trace<S> {
    /// @brief A count or a bucket bit for each position.
    bytes: Vec<u8>,
    /// @brief The state. It takes no memory.
    state: PhantomData<S>,
}

impl<S> Trace<S> {
    /// @brief Counts the positions of the map, also the ones that were not
    /// reached.
    ///
    /// @return How many there are.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.bytes.len()
    }

    /// @brief Tells whether the map has no positions, which is what an
    /// execution without coverage has.
    ///
    /// @return Whether the length is zero.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// @brief Counts the positions that were reached.
    ///
    /// @return How many are not zero.
    #[must_use]
    pub fn reached(&self) -> usize {
        self.bytes
            .chunks(WORD)
            .filter(|word| load(word) != 0)
            .flatten()
            .filter(|byte| **byte != 0)
            .count()
    }
}

impl Trace<Raw> {
    /// @brief Creates a trace without positions. It allocates nothing.
    ///
    /// @return The trace.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            bytes: Vec::new(),
            state: PhantomData,
        }
    }

    /// @brief Gives the trace a length and sets every count to zero, whatever it
    /// had.
    ///
    /// @param len How many positions the map has. It allocates only if the
    /// buffer never had so many.
    pub fn reset(&mut self, len: usize) {
        self.bytes.clear();
        self.bytes.resize(len, 0);
    }

    /// @brief Gives the counts.
    ///
    /// @return One for each position.
    #[must_use]
    pub fn counts(&self) -> &[u8] {
        &self.bytes
    }

    /// @brief Gives the counts to be written. The length does not change.
    ///
    /// @return One for each position.
    pub fn counts_mut(&mut self) -> &mut [u8] {
        &mut self.bytes
    }

    /// @brief Replaces each count with the bit of its bucket.
    ///
    /// @param buckets The table.
    ///
    /// @return The same buffer. Every byte has one bit, or none if the position
    /// was not reached.
    #[must_use]
    pub fn classify(mut self, buckets: &Buckets) -> Trace<Classified> {
        for word in self.bytes.chunks_mut(WORD) {
            if load(word) != 0 {
                for count in word {
                    *count = buckets.bit(*count);
                }
            }
        }
        Trace {
            bytes: self.bytes,
            state: PhantomData,
        }
    }
}

impl Default for Trace<Raw> {
    /// @brief Creates a trace without positions.
    ///
    /// @return The same as [`Trace::new`].
    fn default() -> Self {
        Self::new()
    }
}

impl Trace<Classified> {
    /// @brief Makes a trace out of its bucket bits.
    ///
    /// @param bits A byte for each position, as [`Trace::bits`] gives them.
    ///
    /// @return The trace, or `None` if a byte has more than one bit.
    #[must_use]
    pub fn from_bits(bits: Vec<u8>) -> Option<Self> {
        let is_one_bucket = |byte: &u8| *byte == 0 || byte.is_power_of_two();
        bits.iter().all(is_one_bucket).then_some(Self {
            bytes: bits,
            state: PhantomData,
        })
    }

    /// @brief Gives the bucket bits.
    ///
    /// @return A byte for each position, with one bit or none.
    #[must_use]
    pub fn bits(&self) -> &[u8] {
        &self.bytes
    }

    /// @brief Gives the buffer back for another execution.
    ///
    /// @return A trace without positions that keeps the memory. It has none of
    /// the old contents, so an executor that forgets to fill it is noticed by
    /// its length and is not taken for the execution before.
    #[must_use]
    pub fn recycle(mut self) -> Trace<Raw> {
        self.bytes.clear();
        Trace {
            bytes: self.bytes,
            state: PhantomData,
        }
    }
}
