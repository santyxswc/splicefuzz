/*
 * @file cycles.rs
 * @brief The scheduler that goes through the queue in cycles, with two ways to give energy.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.5.0
 * @copyright Apache-2.0
 */

//! @brief The scheduler that goes through the queue in cycles, with two ways to
//! give energy.

use alloc::vec::Vec;
use core::num::{NonZeroU32, NonZeroU64, NonZeroUsize};

use splicefuzz_core::coverage::{Classified, LengthMismatch, PathId, Positions, Trace};
use splicefuzz_core::rng::Rng;

use super::{Candidate, Choice, CycleState, Favored, PathCounts, Scheduler};
use crate::memento::{Expected, MementoError, Reader, Resumable, Writer};

/// @brief How the energy of an entry is computed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Power {
    /// @brief By how good the entry looks: how quick it is, how much it covers, how
    /// far it is from a seed, and whether it is new.
    Explore,
    /// @brief The schedule FAST of M. Böhme, V.-T. Pham and A. Roychoudhury,
    /// "Coverage-based Greybox Fuzzing as Markov Chain", CCS 2016: what
    /// [`Power::Explore`] gives, times 2 for each time that the entry was chosen
    /// before, divided by how many inputs took its path.
    Fast,
}

/// @brief What is remembered of an entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Row {
    /// @brief What one execution takes.
    effort: u64,
    /// @brief Positions that it reaches.
    reached: u64,
    /// @brief How far from a seed it is.
    depth: u32,
    /// @brief How many times it was chosen.
    chosen: u32,
    /// @brief The last cycle in which it was chosen. 0 if it never was.
    last_cycle: u64,
    /// @brief How many times in a row it was passed over.
    skipped: u32,
    /// @brief The path that it takes.
    path: PathId,
}

/// @brief Goes through the queue in cycles, the favored entries first.
///
/// **A cycle** gives a turn to every favored entry, in the order of the queue.
/// Then it goes through the others, also in order, and each one gets a turn with
/// a probability: 1 in 4 if it never had one, and 1 in 20 if it had. An entry
/// that was passed over [`Cycles::MAX_SKIPPED`] times in a row gets its turn in
/// any case, so none waits longer than that. An entry that is added in the middle
/// of a cycle takes part in it, and if it is favored it comes before the ones
/// that are not. The two probabilities are those of `afl-fuzz` (M. Zalewski,
/// "Technical 'whitepaper' for afl-fuzz", section 4). The limit is of this
/// project.
///
/// If there is no favored entry, or the set is turned off, every entry gets one
/// turn in each cycle.
///
/// **With [`Power::Fast`], an entry that is behind catches up.** The number of its
/// earlier turns is in the exponent. So one that is found in a late cycle would
/// get few inputs for many cycles, while the old ones get the maximum in each. An
/// entry that has a turn in every cycle therefore gets several at once, until it
/// had as many as there were cycles, or until one had [`Cycles::MAX_ENERGY`]. In
/// the publication the entry with the fewest turns comes next, which does the
/// same. Its second rule, that the rarest path comes first among those with as
/// many turns, is not here.
///
/// **The energy** is how many inputs the random stages make in a turn. With
/// [`Power::Explore`] it starts at 128, and is changed by four things:
///
/// | What | Compared with | Factor |
/// | --- | --- | --- |
/// | The effort of an execution | The average of the queue | 4 at a quarter of it or less, 2 at a half or less, 1/2 at the double or more, 1/4 at four times or more |
/// | The positions that it reaches | The average of the queue | 2 at the double or more, 1/2 at a half or less |
/// | Entries between it and a seed | | 1 up to 3, 2 up to 7, 3 up to 11, 4 from 12 on |
/// | Its first turn | | 2 |
///
/// The result is kept between [`Cycles::MIN_ENERGY`] and
/// [`Cycles::MAX_ENERGY`]. No measurement chose these numbers.
///
/// @note A choice takes the same time whatever the size of the queue is, on
/// average: a cycle looks at each entry twice.
#[derive(Debug, Clone)]
pub struct Cycles {
    /// @brief How the energy is computed.
    power: Power,
    /// @brief The best entries, unless every entry is treated the same.
    favored: Option<Favored>,
    /// @brief How often each path was seen. Only one of the powers needs it.
    paths: Option<PathCounts>,
    /// @brief The entries, in the order in which they were added.
    rows: Vec<Row>,
    /// @brief The sum of the efforts.
    effort: u64,
    /// @brief The sum of the positions.
    reached: u64,
    /// @brief The cycle. 0 before the first choice.
    cycle: u64,
    /// @brief The next entry that is looked at to see whether it is favored.
    next_favored: usize,
    /// @brief The next one that is looked at when no favored one is left.
    next_other: usize,
    /// @brief The entry that had the last turn, if it has to catch up.
    behind: Option<usize>,
}

impl Cycles {
    /// @brief Fewest inputs of a turn.
    pub const MIN_ENERGY: u32 = 16;

    /// @brief Most inputs of a turn.
    pub const MAX_ENERGY: u32 = 4096;

    /// @brief How many times in a row an entry can be passed over.
    pub const MAX_SKIPPED: u32 = 40;

    /// @brief Energy of an entry that is like the average and had a turn.
    const BASE_ENERGY: u64 = 128;

    /// @brief One of so many entries that never had a turn gets one.
    const NEW_ONE_IN: NonZeroU64 = NonZeroU64::MIN.saturating_add(3);

    /// @brief One of so many that had one gets another one.
    const OLD_ONE_IN: NonZeroU64 = NonZeroU64::MIN.saturating_add(19);

    /// @brief Doublings after which the energy is at its maximum in any case.
    const MAX_DOUBLINGS: u32 = 32;

    /// @brief Creates a scheduler for an empty queue.
    ///
    /// @param power How the energy is computed.
    ///
    /// @param favored Whether there is a favored set. If not, every entry gets one
    /// turn in each cycle.
    ///
    /// @return The scheduler.
    #[must_use]
    pub fn new(power: Power, favored: bool) -> Self {
        Self {
            power,
            favored: favored.then(Favored::default),
            paths: None,
            rows: Vec::new(),
            effort: 0,
            reached: 0,
            cycle: 0,
            next_favored: 0,
            next_other: 0,
            behind: None,
        }
    }

    /// @brief Gives the favored set.
    ///
    /// @return The set, or `None` if it is turned off.
    #[must_use]
    pub const fn favored(&self) -> Option<&Favored> {
        self.favored.as_ref()
    }

    /// @brief Tells whether an entry comes first in a cycle.
    ///
    /// @param entry Its position.
    ///
    /// @return Whether it is favored.
    fn is_favored(&self, entry: usize) -> bool {
        let favored = self.favored.as_ref();
        favored.is_some_and(|favored| favored.is_favored(entry))
    }

    /// @brief Goes on in the cycle to the next entry that gets a turn.
    ///
    /// @param rng The generator. One number is drawn for each entry that is not
    /// favored, unless none is or the entry waited long enough.
    ///
    /// @return Its position, or `None` at the end of the cycle.
    fn advance(&mut self, rng: &mut Rng) -> Option<usize> {
        let equal = self.favored.as_ref().is_none_or(|set| set.count() == 0);
        let behind = self.behind.take();
        if let Some(entry) = behind.filter(|entry| equal || self.is_favored(*entry)) {
            return Some(entry);
        }
        while self.next_favored < self.rows.len() {
            let entry = self.next_favored;
            self.next_favored = entry.saturating_add(1);
            if self.is_favored(entry) {
                return Some(entry);
            }
        }
        // Every favored entry had its turn. An entry that was there before never
        // starts to be favored, so the ones that this goes through next were not
        // missed above.
        while let Some(row) = self.rows.get_mut(self.next_other) {
            let entry = self.next_other;
            self.next_other = entry.saturating_add(1);
            if row.last_cycle == self.cycle {
                continue;
            }
            let one_in = if row.chosen == 0 {
                Self::NEW_ONE_IN
            } else {
                Self::OLD_ONE_IN
            };
            if equal || row.skipped >= Self::MAX_SKIPPED || rng.chance(1, one_in) {
                return Some(entry);
            }
            row.skipped = row.skipped.saturating_add(1);
        }
        None
    }

    /// @brief Computes the energy of an entry.
    ///
    /// @param row The entry, before this turn is counted.
    ///
    /// @return The energy, within its bounds.
    fn energy(&self, row: &Row) -> NonZeroU32 {
        let entries = u64::try_from(self.rows.len()).unwrap_or(u64::MAX).max(1);
        let mut energy = Self::BASE_ENERGY;

        // The average times the number of entries, so that nothing is rounded.
        let effort = row.effort.saturating_mul(entries);
        if effort.saturating_mul(4) <= self.effort {
            energy = energy.saturating_mul(4);
        } else if effort.saturating_mul(2) <= self.effort {
            energy = energy.saturating_mul(2);
        } else if effort >= self.effort.saturating_mul(4) {
            energy /= 4;
        } else if effort >= self.effort.saturating_mul(2) {
            energy /= 2;
        }

        let reached = row.reached.saturating_mul(entries);
        if self.reached > 0 {
            if reached >= self.reached.saturating_mul(2) {
                energy = energy.saturating_mul(2);
            } else if reached.saturating_mul(2) <= self.reached {
                energy /= 2;
            }
        }

        let depth = u64::from(row.depth.min(12) / 4).saturating_add(1);
        energy = energy.saturating_mul(depth);
        if row.chosen == 0 {
            energy = energy.saturating_mul(2);
        }

        if let Some(paths) = &self.paths {
            let doublings = row.chosen.min(Self::MAX_DOUBLINGS);
            let seen = u64::from(paths.count(row.path)).max(1);
            energy = energy.saturating_mul(1_u64.wrapping_shl(doublings));
            energy = energy.checked_div(seen).unwrap_or(energy);
        }

        u32::try_from(energy)
            .unwrap_or(Self::MAX_ENERGY)
            .clamp(Self::MIN_ENERGY, Self::MAX_ENERGY)
            .try_into()
            .unwrap_or(NonZeroU32::MIN)
    }
}

impl Scheduler for Cycles {
    /// @brief Forgets every entry.
    ///
    /// @param map_len The positions of a trace.
    fn begin(&mut self, map_len: usize) {
        *self = Self {
            favored: self.favored.as_ref().map(|_| Favored::new(map_len)),
            paths: (self.power == Power::Fast).then(PathCounts::new),
            ..Self::new(self.power, false)
        };
    }

    /// @brief Adds an entry at the end of the queue.
    ///
    /// @param candidate What is known about it.
    ///
    /// @param trace What it reaches.
    ///
    /// @param unstable The positions that do not count.
    ///
    /// @return Nothing.
    fn add(
        &mut self,
        candidate: &Candidate,
        trace: &Trace<Classified>,
        unstable: &Positions,
    ) -> Result<(), LengthMismatch> {
        let path = trace.path(unstable)?;
        if let Some(favored) = &mut self.favored {
            favored.add(candidate.cost(), trace, unstable)?;
        }
        let row = Row {
            effort: candidate.effort.max(1),
            reached: u64::try_from(candidate.reached).unwrap_or(u64::MAX),
            depth: candidate.depth,
            chosen: 0,
            last_cycle: 0,
            skipped: 0,
            path,
        };
        self.effort = self.effort.saturating_add(row.effort);
        self.reached = self.reached.saturating_add(row.reached);
        self.rows.push(row);
        Ok(())
    }

    /// @brief Takes the best entry away from positions.
    ///
    /// @param positions The positions.
    ///
    /// @return Nothing.
    fn mark_unstable(&mut self, positions: &Positions) -> Result<(), LengthMismatch> {
        match &mut self.favored {
            Some(favored) => favored.forget(positions),
            None => Ok(()),
        }
    }

    /// @brief Counts the path of an input, if the energy depends on it.
    ///
    /// @param trace What it reached.
    ///
    /// @param unstable The positions that do not count.
    ///
    /// @return Nothing.
    fn observe(
        &mut self,
        trace: &Trace<Classified>,
        unstable: &Positions,
    ) -> Result<(), LengthMismatch> {
        if let Some(paths) = &mut self.paths {
            paths.see(trace.path(unstable)?);
        }
        Ok(())
    }

    /// @brief Gives the next entry its turn.
    ///
    /// @param _parents How many there are, which is known here.
    ///
    /// @param rng The generator.
    ///
    /// @return The entry and its energy.
    fn choose(&mut self, _parents: NonZeroUsize, rng: &mut Rng) -> Choice {
        let mut chosen = None;
        if self.cycle > 0 {
            chosen = self.advance(rng);
        }
        if chosen.is_none() {
            self.cycle = self.cycle.saturating_add(1);
            self.next_favored = 0;
            self.next_other = 0;
            // A cycle gives at least one turn: to a favored entry, or to every
            // entry if none is favored. Without entries the answer is one that
            // the campaign refuses.
            chosen = self.advance(rng);
        }
        let position = chosen.unwrap_or(usize::MAX);
        let mut energy = NonZeroU32::MIN;
        if let Some(row) = self.rows.get(position) {
            energy = self.energy(row);
        }
        if let Some(row) = self.rows.get_mut(position) {
            row.chosen = row.chosen.saturating_add(1);
            row.last_cycle = self.cycle;
            row.skipped = 0;
            let is_behind = u64::from(row.chosen) < self.cycle && energy.get() < Self::MAX_ENERGY;
            self.behind = (self.power == Power::Fast && is_behind).then_some(position);
        }
        Choice { position, energy }
    }

    /// @brief Says which cycle it is.
    ///
    /// @return The cycle, and how many entries are favored.
    fn state(&self) -> CycleState {
        CycleState {
            cycle: self.cycle,
            favored: self.favored.as_ref().map_or(0, Favored::count),
        }
    }
}

impl Resumable for Cycles {
    /// @brief Writes the entries and where the cycle is. The two sums follow from the
    /// entries.
    ///
    /// @param to Where it goes.
    fn save(&self, to: &mut Writer) {
        for row in &self.rows {
            to.number(row.effort);
            to.number(row.reached);
            to.number(row.depth.into());
            to.number(row.chosen.into());
            to.number(row.last_cycle);
            to.number(row.skipped.into());
            to.number(row.path.number());
        }
        to.number(self.cycle);
        to.size(self.next_favored);
        to.size(self.next_other);
        to.option(self.behind.and_then(|entry| u64::try_from(entry).ok()));
        if let Some(favored) = &self.favored {
            favored.save(to);
        }
        if let Some(paths) = &self.paths {
            paths.save(to);
        }
    }

    /// @brief Takes the entries and the place in the cycle.
    ///
    /// @param from Where they are.
    ///
    /// @param expected How many entries there have to be, and the length of the map.
    ///
    /// @return Nothing.
    fn restore(&mut self, from: &mut Reader<'_>, expected: &Expected) -> Result<(), MementoError> {
        self.begin(expected.map_len);
        for _ in 0..expected.parents {
            let row = Row {
                effort: from.number()?,
                reached: from.number()?,
                depth: from.small()?,
                chosen: from.small()?,
                last_cycle: from.number()?,
                skipped: from.small()?,
                path: PathId::from_number(from.number()?),
            };
            self.effort = self.effort.saturating_add(row.effort);
            self.reached = self.reached.saturating_add(row.reached);
            self.rows.push(row);
        }
        self.cycle = from.number()?;
        self.next_favored = from.at_most(expected.parents)?;
        self.next_other = from.at_most(expected.parents)?;
        let behind = from.option()?.map(usize::try_from).transpose();
        self.behind = behind.map_err(|_| from.invalid())?;
        from.require(self.behind.is_none_or(|entry| entry < expected.parents))?;
        if let Some(favored) = &mut self.favored {
            favored.restore(from, expected)?;
        }
        if let Some(paths) = &mut self.paths {
            paths.restore(from, expected)?;
        }
        Ok(())
    }
}
