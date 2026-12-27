/*
 * @file coverage.rs
 * @brief What an execution reached, and whether it is new.
 * @author Santiago Caicedo
 * @date 2026-12-26
 * @since 0.3.0
 * @copyright Apache-2.0
 */

//! @brief What an execution reached, and whether it is new.
//!
//! The target counts how many times it passed through each of its edges, in one
//! byte for each. That is a [`Trace`]. A position is only an index: what is
//! behind it is known to whoever made the trace.
//!
//! **A trace has its state in its type.** The target leaves a `Trace<Raw>`, with
//! counts. [`Trace::classify`] turns it into a `Trace<Classified>`, in which
//! each count is one of eight [`Buckets`], and only that one can be compared
//! with what was [`Seen`]. A count that was compared directly would make 100
//! turns of a loop different from 101.
//!
//! **The counts are not trusted.** Any byte is a valid count, so nothing that
//! the target writes is an error here. Only two lengths that do not agree are,
//! and that is a [`LengthMismatch`].
//!
//! **Zeros are cheap.** Most of a trace is zeros, so every pass goes through it
//! 8 bytes at a time and skips the words that are zero.
//!
//! @example
//!
//! ```
//! use splicefuzz_core::coverage::{Buckets, Novelty, Positions, Seen, Trace};
//!
//! let mut seen = Seen::new(4);
//! let unstable = Positions::new(4);
//! let mut trace = Trace::new();
//! let mut judge = |counts: [u8; 4]| {
//!     trace.reset(4);
//!     trace.counts_mut().copy_from_slice(&counts);
//!     let classified = std::mem::take(&mut trace).classify(&Buckets::Classic);
//!     let novelty = seen.merge(&classified, &unstable);
//!     trace = classified.recycle();
//!     novelty
//! };
//! assert_eq!(judge([1, 0, 0, 9])?, Novelty::NewPosition);
//! assert_eq!(judge([1, 0, 0, 10])?, Novelty::Nothing);
//! assert_eq!(judge([2, 0, 0, 0])?, Novelty::NewBucket);
//! # Ok::<(), splicefuzz_core::coverage::LengthMismatch>(())
//! ```

mod buckets;
mod seen;
mod stable;
mod trace;

use core::error::Error;
use core::fmt;

pub use buckets::Buckets;
pub use seen::{Novelty, Positions, Seen};
pub use stable::{PathId, Work};
pub use trace::{Classified, Raw, Trace};

/// @brief Bytes that a pass looks at together.
const WORD: usize = 8;

/// @brief Two values that belong to maps of different sizes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LengthMismatch {
    /// @brief The positions that there had to be.
    pub expected: usize,
    /// @brief The positions that there were.
    pub found: usize,
}

impl fmt::Display for LengthMismatch {
    /// @brief Writes both lengths.
    ///
    /// @param f Destination.
    ///
    /// @return The result of writing.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self { expected, found } = self;
        write!(f, "expected {expected} positions of coverage, got {found}")
    }
}

impl Error for LengthMismatch {}

/// @brief Checks that two lengths agree.
///
/// @param expected The length that there has to be.
///
/// @param found The other one.
///
/// @return Nothing.
///
/// @retval `Err(LengthMismatch)` They are different.
const fn same_length(expected: usize, found: usize) -> Result<(), LengthMismatch> {
    if expected == found {
        Ok(())
    } else {
        Err(LengthMismatch { expected, found })
    }
}

/// @brief Reads up to 8 bytes as one number, the first one in its lowest bits.
///
/// @param bytes A whole word, or the end of a buffer.
///
/// @return The number. What is missing is zero.
fn load(bytes: &[u8]) -> u64 {
    <[u8; WORD]>::try_from(bytes).map_or_else(
        |_| {
            let mut word = [0; WORD];
            for (to, from) in word.iter_mut().zip(bytes) {
                *to = *from;
            }
            u64::from_le_bytes(word)
        },
        u64::from_le_bytes,
    )
}
