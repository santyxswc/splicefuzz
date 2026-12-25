/*
 * @file rng.rs
 * @brief The random generator of a campaign and its independent streams.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

//! @brief The random generator of a campaign and its independent streams.
//!
//! The algorithm is xoshiro256++ 1.0, and its state is filled with four
//! outputs of SplitMix64, as its authors recommend. Both are by David Blackman
//! and Sebastiano Vigna, who placed them in the public domain:
//! <https://prng.di.unimi.it/>. The paper is "Scrambled Linear Pseudorandom
//! Number Generators", ACM Transactions on Mathematical Software 47(4), 2021.
//!
//! **The values are a contract.** A campaign is repeated by giving its seed
//! again, so what a seed produces never changes between releases. That covers
//! how each function turns outputs of [`Rng::next_u64`] into its result, and
//! how many of them it takes. The documentation of each one says how many.
//!
//! The generator is not suitable for secrets: whoever sees a few outputs can
//! compute the rest.

use core::fmt;
use core::num::{NonZeroU32, NonZeroU64, NonZeroUsize};

/// @brief The polynomial of the reference `jump()`, which advances 2^128 steps.
const JUMP: [u64; 4] = [
    0x180e_c6d3_3cfd_0aba,
    0xd5a6_1266_f0c9_392c,
    0xa958_2618_e03f_c9aa,
    0x39ab_dc45_29b1_661c,
];

/// @brief Advances SplitMix64 and gives its next output.
///
/// @param state The state of the generator.
///
/// @return The output.
fn splitmix64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut mixed = *state;
    mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    mixed ^ (mixed >> 31)
}

/// @brief A random generator that gives the same values for the same seed.
///
/// It cannot be cloned, because two copies would give the same values to two
/// consumers that are meant to be independent. To save it and continue later,
/// there are [`Rng::state`] and [`Rng::from_state`].
///
/// @invariant The state is not zero in all its bits.
///
/// @see [`Streams`], for a campaign with several consumers.
///
/// @example
///
/// ```
/// use core::num::NonZeroU64;
///
/// use splicefuzz_core::rng::Rng;
///
/// let six = NonZeroU64::new(6).unwrap();
/// let mut rng = Rng::from_seed(7);
/// let rolls = [rng.below(six), rng.below(six), rng.below(six)];
///
/// let mut again = Rng::from_seed(7);
/// assert_eq!(rolls, [again.below(six), again.below(six), again.below(six)]);
/// ```
#[derive(Debug, PartialEq, Eq)]
pub struct Rng {
    /// @brief The 256 bits of the state.
    state: [u64; 4],
}

impl Rng {
    /// @brief Creates the generator of a seed.
    ///
    /// SplitMix64 gives 0 for one single state, and it does not repeat a state
    /// in four steps, so no seed leads to the state that is all zeros.
    ///
    /// @param seed Any number. Similar seeds give unrelated values.
    ///
    /// @return The generator, which is also the first stream of the seed.
    #[must_use]
    pub fn from_seed(mut seed: u64) -> Self {
        Self {
            state: core::array::from_fn(|_| splitmix64(&mut seed)),
        }
    }

    /// @brief Continues from a state that was saved.
    ///
    /// @param state What [`Rng::state`] gave.
    ///
    /// @return A generator that gives the values that the saved one had left.
    ///
    /// @retval `Err(ZeroStateError)` Every bit is zero. From there the generator
    /// would only give zeros, and it never gets there by itself.
    ///
    /// @example
    ///
    /// ```
    /// use splicefuzz_core::rng::{Rng, ZeroStateError};
    ///
    /// let mut rng = Rng::from_seed(1);
    /// let mut restored = Rng::from_state(rng.state())?;
    /// assert_eq!(restored.next_u64(), rng.next_u64());
    /// assert_eq!(Rng::from_state([0; 4]), Err(ZeroStateError));
    /// # Ok::<(), ZeroStateError>(())
    /// ```
    pub fn from_state(state: [u64; 4]) -> Result<Self, ZeroStateError> {
        if state == [0; 4] {
            Err(ZeroStateError)
        } else {
            Ok(Self { state })
        }
    }

    /// @brief Gives the state, to save it.
    ///
    /// @return The state. It is never all zeros.
    #[must_use]
    pub const fn state(&self) -> [u64; 4] {
        self.state
    }

    /// @brief Advances 2^128 steps, as the reference `jump()`.
    ///
    /// The period is 2^256 - 1, so a generator and its copy after a jump do not
    /// meet in less than 2^128 outputs.
    pub fn jump(&mut self) {
        let mut sum = [0; 4];
        for mut word in JUMP {
            for _ in 0..u64::BITS {
                if word & 1 == 1 {
                    for (total, part) in sum.iter_mut().zip(self.state) {
                        *total ^= part;
                    }
                }
                word >>= 1;
                self.next_u64();
            }
        }
        self.state = sum;
    }

    /// @brief Draws 64 random bits.
    ///
    /// It is the unit in which the other functions count what they take.
    ///
    /// @return Any number, all with the same probability.
    pub fn next_u64(&mut self) -> u64 {
        let [s0, s1, s2, s3] = self.state;
        let result = s0.wrapping_add(s3).rotate_left(23).wrapping_add(s0);
        let s2 = s2 ^ s0;
        let s3 = s3 ^ s1;
        self.state = [s0 ^ s3, s1 ^ s2, s2 ^ (s1 << 17), s3.rotate_left(45)];
        result
    }

    /// @brief Draws a number below a bound, without bias.
    ///
    /// The method is the one of D. Lemire, "Fast Random Integer Generation in an
    /// Interval", ACM TOMACS 29(1), 2019: the number is the high half of the
    /// product of an output and the bound, and the outputs that would make some
    /// numbers more likely are discarded.
    ///
    /// @param bound One more than the largest number.
    ///
    /// @return A number from 0 to `bound - 1`, all with the same probability.
    ///
    /// @note It takes one output, and one more each time that one is discarded.
    /// That happens with probability (2^64 mod `bound`) / 2^64: never if the
    /// bound is a power of two, in less than one of 2^32 draws if the bound fits
    /// in 32 bits, and always in less than half of them.
    pub fn below(&mut self, bound: NonZeroU64) -> u64 {
        // 2^64 mod bound, computed without the 65th bit.
        let biased = bound.get().wrapping_neg() % bound;
        loop {
            let (low, high) = self.next_u64().carrying_mul(bound.get(), 0);
            if low >= biased {
                return high;
            }
        }
    }

    /// @brief Draws a 32-bit number below a bound, without bias.
    ///
    /// @param bound One more than the largest number.
    ///
    /// @return The number that [`Rng::below`] gives for the same bound.
    ///
    /// @note It takes as many outputs as [`Rng::below`].
    pub fn below_u32(&mut self, bound: NonZeroU32) -> u32 {
        // The number is below a bound of 32 bits, so the other half is zero.
        let [a, b, c, d, ..] = self.below(bound.into()).to_le_bytes();
        u32::from_le_bytes([a, b, c, d])
    }

    /// @brief Draws an index of a collection, without bias.
    ///
    /// @param len Length of the collection.
    ///
    /// @return The number that [`Rng::below`] gives for the same bound, on every
    /// platform.
    ///
    /// @note It takes as many outputs as [`Rng::below`].
    pub fn index(&mut self, len: NonZeroUsize) -> usize {
        // No platform of Rust has a `usize` of more than 64 bits, and the result
        // is below a `usize`: neither conversion fails.
        let bound = NonZeroU64::try_from(len).unwrap_or(NonZeroU64::MAX);
        usize::try_from(self.below(bound)).unwrap_or(0)
    }

    /// @brief Answers yes with a given probability.
    ///
    /// @param numerator How many times out of `denominator` the answer is yes.
    /// With 0 it never is, and from `denominator` on it always is.
    ///
    /// @param denominator Out of how many.
    ///
    /// @return The answer.
    ///
    /// @note It takes as many outputs as [`Rng::below`] with `denominator` as
    /// bound, also when the answer is certain.
    pub fn chance(&mut self, numerator: u64, denominator: NonZeroU64) -> bool {
        self.below(denominator) < numerator
    }

    /// @brief Fills a slice with random bytes.
    ///
    /// Each output gives eight bytes, the least significant first. What the last
    /// one has left over is lost.
    ///
    /// @param bytes Receives the bytes.
    ///
    /// @note It takes one output for every eight bytes, rounded up: none for an
    /// empty slice.
    pub fn fill(&mut self, bytes: &mut [u8]) {
        for chunk in bytes.chunks_mut(8) {
            for (byte, random) in chunk.iter_mut().zip(self.next_u64().to_le_bytes()) {
                *byte = random;
            }
        }
    }
}

/// @brief The generators of a campaign, one for each consumer.
///
/// With one generator for everything, one more draw in one place would change
/// every value that the others get. Each consumer has its own instead. Stream
/// `k` is the generator of the seed after `k` calls to [`Rng::jump`], so the
/// streams do not overlap in their first 2^128 outputs.
///
/// Each one is a field, and is taken by moving it out. As a generator cannot be
/// cloned, giving the same one to two consumers does not compile.
///
/// @note A new consumer gets a new field after the last one. The order of the
/// fields is part of the contract of the module.
///
/// @example
///
/// ```
/// use splicefuzz_core::rng::Streams;
///
/// let Streams { mut selection, mut mutation, .. } = Streams::from_seed(7);
/// assert_ne!(selection.next_u64(), mutation.next_u64());
/// ```
///
/// Using one twice is an error of the compiler:
///
/// ```compile_fail,E0382
/// use splicefuzz_core::rng::Streams;
///
/// let streams = Streams::from_seed(7);
/// let first = streams.mutation;
/// let second = streams.mutation;
/// ```
#[derive(Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Streams {
    /// @brief Stream 0: which entry of the corpus is mutated next.
    pub selection: Rng,
    /// @brief Stream 1: what the mutators do to it.
    pub mutation: Rng,
}

impl Streams {
    /// @brief Derives the streams of a campaign.
    ///
    /// @param seed The seed of the campaign.
    ///
    /// @return The streams, all at their beginning.
    #[must_use]
    pub fn from_seed(seed: u64) -> Self {
        let mut base = Rng::from_seed(seed);
        let mut next = || {
            let stream = Rng { state: base.state };
            base.jump();
            stream
        };
        Self {
            selection: next(),
            mutation: next(),
        }
    }
}

/// @brief A saved state is zero in all its bits.
///
/// @see [`Rng::from_state`]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZeroStateError;

impl fmt::Display for ZeroStateError {
    /// @brief Writes the reason as one line.
    ///
    /// @param f Destination.
    ///
    /// @return The result of writing.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the state of the random generator is all zeros")
    }
}

impl core::error::Error for ZeroStateError {}
