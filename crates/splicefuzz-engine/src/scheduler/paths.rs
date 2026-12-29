/*
 * @file paths.rs
 * @brief How often each path was seen.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.5.0
 * @copyright Apache-2.0
 */

//! @brief How often each path was seen.

use alloc::vec;
use alloc::vec::Vec;

use splicefuzz_core::coverage::PathId;

use crate::memento::{
    Expected, MementoError, Reader, Resumable, Writer, read_sparse, write_sparse,
};

/// @brief Bits of the number of a counter.
const BITS: u32 = 18;

/// @brief How many times each path was seen, in a table of a fixed size.
///
/// There are 2^18 counters of 32 bits, which take 1 MiB, and the name of a path
/// chooses one. **The table is never full**: two paths that get the same counter
/// are counted together, and both look more common than they are. With 10,000
/// paths, about one in 27 shares its counter with another one. Telling them apart
/// would need the name of each path, and a rule for the ones that do not fit.
///
/// A count stays at its maximum when it gets there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathCounts {
    /// @brief The counters.
    counts: Vec<u32>,
}

impl PathCounts {
    /// @brief Creates a table in which nothing was seen.
    ///
    /// @return The table. It allocates all of its memory here.
    #[must_use]
    pub fn new() -> Self {
        Self {
            counts: vec![0; 1 << BITS],
        }
    }

    /// @brief Counts a path once more.
    ///
    /// @param path The path.
    pub fn see(&mut self, path: PathId) {
        if let Some(count) = self.counts.get_mut(slot(path)) {
            *count = count.saturating_add(1);
        }
    }

    /// @brief Says how often a path was seen.
    ///
    /// @param path The path.
    ///
    /// @return The count, with those of the paths that share its counter.
    #[must_use]
    pub fn count(&self, path: PathId) -> u32 {
        self.counts.get(slot(path)).copied().unwrap_or(0)
    }
}

impl Resumable for PathCounts {
    /// @brief Writes the counters that are not zero.
    ///
    /// @param to Where they go.
    fn save(&self, to: &mut Writer) {
        write_sparse(to, &self.counts);
    }

    /// @brief Takes the counters.
    ///
    /// @param from Where they are.
    ///
    /// @param _known Not needed: the table has a fixed size.
    ///
    /// @return Nothing.
    fn restore(&mut self, from: &mut Reader<'_>, _known: &Expected) -> Result<(), MementoError> {
        *self = Self::new();
        read_sparse(from, &mut self.counts)
    }
}

impl Default for PathCounts {
    /// @brief Creates a table in which nothing was seen.
    ///
    /// @return The same as [`PathCounts::new`].
    fn default() -> Self {
        Self::new()
    }
}

/// @brief Chooses the counter of a path.
///
/// @param path The path.
///
/// @return A number below 2^18.
fn slot(path: PathId) -> usize {
    let high = path.number().wrapping_shr(u64::BITS.wrapping_sub(BITS));
    usize::try_from(high).unwrap_or(0)
}
