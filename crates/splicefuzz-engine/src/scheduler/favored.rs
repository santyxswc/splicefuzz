/*
 * @file favored.rs
 * @brief The cheapest entry for each position of the map.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.5.0
 * @copyright Apache-2.0
 */

//! @brief The cheapest entry for each position of the map.

use alloc::vec;
use alloc::vec::Vec;

use splicefuzz_core::coverage::{Classified, LengthMismatch, Positions, Trace};

use crate::memento::{
    Expected, MementoError, Reader, Resumable, Writer, read_sparse, write_sparse,
};

/// @brief One entry of the queue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Entrant {
    /// @brief What it costs.
    cost: u64,
    /// @brief For how many positions it is the best one.
    wins: usize,
}

/// @brief The best entry for each position, and the entries that are the best one
/// for something: the favored ones.
///
/// The best entry of a position is the cheapest one that reaches it, and the
/// oldest one of those with the same cost. The idea of a set of favored entries
/// that together reach everything is of `afl-fuzz` (M. Zalewski, "Technical
/// 'whitepaper' for afl-fuzz", section 4). There, a second pass chooses a
/// smaller set among the best ones. Here every best one is favored.
///
/// **An entry that is added only takes positions**, so one that was there before
/// can stop being favored and never starts to be. Adding an entry goes once
/// through its trace, 8 positions at a time where nothing was reached, and does
/// not look at the other entries: the time depends on the size of the map and
/// not on how many entries there are. The memory is 4 bytes for each position
/// and 16 for each entry.
///
/// @invariant A position has a best entry if and only if some entry reached it
/// when it was added and it was not unstable then or later.
///
/// @example
///
/// ```
/// use splicefuzz_core::coverage::{Buckets, Positions, Trace};
/// use splicefuzz_engine::Favored;
///
/// let trace = |counts: [u8; 3]| {
///     let mut trace = Trace::new();
///     trace.reset(3);
///     trace.counts_mut().copy_from_slice(&counts);
///     trace.classify(&Buckets::Classic)
/// };
/// let stable = Positions::new(3);
/// let mut favored = Favored::new(3);
/// favored.add(50, &trace([1, 1, 0]), &stable)?;
/// favored.add(20, &trace([1, 0, 0]), &stable)?;
/// favored.add(90, &trace([1, 1, 0]), &stable)?;
/// assert_eq!([0, 1, 2].map(|entry| favored.is_favored(entry)), [true, true, false]);
/// assert_eq!([0, 1, 2].map(|position| favored.best(position)), [Some(1), Some(0), None]);
/// # Ok::<(), splicefuzz_core::coverage::LengthMismatch>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Favored {
    /// @brief One more than the best entry of each position, or 0 if there is none.
    best: Vec<u32>,
    /// @brief The entries, in the order in which they were added.
    entries: Vec<Entrant>,
    /// @brief How many of them are the best one for something.
    count: usize,
    /// @brief How many positions have a best entry.
    positions: usize,
}

impl Favored {
    /// @brief Creates the set of an empty queue.
    ///
    /// @param map_len How many positions the map has.
    ///
    /// @return The set.
    #[must_use]
    pub fn new(map_len: usize) -> Self {
        Self {
            best: vec![0; map_len],
            entries: Vec::new(),
            count: 0,
            positions: 0,
        }
    }

    /// @brief Adds an entry after the last one.
    ///
    /// @param cost What it costs.
    ///
    /// @param trace What it reaches.
    ///
    /// @param unstable The positions for which it does not count.
    ///
    /// @return Nothing.
    ///
    /// @retval `Err(LengthMismatch)` One of the two is of another map. Nothing
    /// changed.
    ///
    /// @note Entries from the number 2^32 - 1 on are never the best one. A corpus
    /// has no such entry.
    pub fn add(
        &mut self,
        cost: u64,
        trace: &Trace<Classified>,
        unstable: &Positions,
    ) -> Result<(), LengthMismatch> {
        let (expected, found) = (self.best.len(), trace.len());
        if expected != found {
            return Err(LengthMismatch { expected, found });
        }
        let reached = trace.stable_positions(unstable)?;
        let mut wins: usize = 0;
        if let Some(mark) = u32::try_from(self.entries.len())
            .ok()
            .and_then(|index| index.checked_add(1))
        {
            for position in reached {
                let Some(best) = self.best.get_mut(position) else {
                    continue;
                };
                if *best == 0 {
                    self.positions = self.positions.saturating_add(1);
                } else if let Some(holder) = entrant(&mut self.entries, *best) {
                    if holder.cost <= cost {
                        continue;
                    }
                    lose(holder, &mut self.count);
                }
                *best = mark;
                wins = wins.saturating_add(1);
            }
        }
        self.entries.push(Entrant { cost, wins });
        self.count = self.count.saturating_add(usize::from(wins > 0));
        Ok(())
    }

    /// @brief Takes the best entry away from positions, for good if the caller
    /// passes them as unstable from now on.
    ///
    /// @param positions The positions.
    ///
    /// @return Nothing.
    ///
    /// @retval `Err(LengthMismatch)` They are of another map. Nothing changed.
    pub fn forget(&mut self, positions: &Positions) -> Result<(), LengthMismatch> {
        let (expected, found) = (self.best.len(), positions.map_len());
        if expected != found {
            return Err(LengthMismatch { expected, found });
        }
        for (position, best) in self.best.iter_mut().enumerate() {
            if *best == 0 || !positions.contains(position) {
                continue;
            }
            if let Some(holder) = entrant(&mut self.entries, *best) {
                lose(holder, &mut self.count);
            }
            *best = 0;
            self.positions = self.positions.saturating_sub(1);
        }
        Ok(())
    }

    /// @brief Gives the best entry of a position.
    ///
    /// @param position The position.
    ///
    /// @return The number of the entry, from 0 in the order of the additions.
    /// `None` if no entry reaches the position, or it is not one of the map.
    #[must_use]
    pub fn best(&self, position: usize) -> Option<usize> {
        let mark = self.best.get(position)?;
        usize::try_from(mark.checked_sub(1)?).ok()
    }

    /// @brief Tells whether an entry is the best one for some position.
    ///
    /// @param entry Its number.
    ///
    /// @return Whether it is.
    #[must_use]
    pub fn is_favored(&self, entry: usize) -> bool {
        self.entries.get(entry).is_some_and(|entry| entry.wins > 0)
    }

    /// @brief Counts the favored entries.
    ///
    /// @return How many there are.
    #[must_use]
    pub const fn count(&self) -> usize {
        self.count
    }

    /// @brief Counts the positions that have a best entry.
    ///
    /// @return How many there are.
    #[must_use]
    pub const fn positions(&self) -> usize {
        self.positions
    }
}

impl Resumable for Favored {
    /// @brief Writes the costs, and the best entry of each position. The rest follows from
    /// them.
    ///
    /// @param to Where it goes.
    fn save(&self, to: &mut Writer) {
        for entry in &self.entries {
            to.number(entry.cost);
        }
        write_sparse(to, &self.best);
    }

    /// @brief Takes the costs and the best entries.
    ///
    /// @param from Where they are.
    ///
    /// @param expected How many entries there have to be, and the length of the map.
    ///
    /// @return Nothing.
    fn restore(&mut self, from: &mut Reader<'_>, expected: &Expected) -> Result<(), MementoError> {
        *self = Self::new(expected.map_len);
        for _ in 0..expected.parents {
            let cost = from.number()?;
            self.entries.push(Entrant { cost, wins: 0 });
        }
        read_sparse(from, &mut self.best)?;
        for mark in self.best.iter().filter(|mark| **mark != 0) {
            let holder = entrant(&mut self.entries, *mark).ok_or_else(|| from.invalid())?;
            self.count = self.count.saturating_add(usize::from(holder.wins == 0));
            holder.wins = holder.wins.saturating_add(1);
            self.positions = self.positions.saturating_add(1);
        }
        Ok(())
    }
}

/// @brief Finds the entry of a mark.
///
/// @param entries The entries.
///
/// @param mark One more than its number.
///
/// @return The entry.
fn entrant(entries: &mut [Entrant], mark: u32) -> Option<&mut Entrant> {
    entries.get_mut(usize::try_from(mark.checked_sub(1)?).ok()?)
}

/// @brief Takes one position away from an entry.
///
/// @param holder The entry.
///
/// @param\[in,out\] count How many entries are favored.
fn lose(holder: &mut Entrant, count: &mut usize) {
    holder.wins = holder.wins.saturating_sub(1);
    if holder.wins == 0 {
        *count = count.saturating_sub(1);
    }
}
