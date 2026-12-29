/*
 * @file scheduler.rs
 * @brief The port that chooses what is mutated next and how often, and the uniform choice.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

//! @brief The port that chooses what is mutated next and how often, and the
//! uniform choice.

mod cycles;
mod favored;
mod paths;

use core::num::{NonZeroU32, NonZeroUsize};

use splicefuzz_core::coverage::{Classified, LengthMismatch, Positions, Trace};
use splicefuzz_core::rng::Rng;

use crate::memento::{Expected, MementoError, Reader, Resumable, Writer};
use crate::{CampaignConfig, Schedule};

pub use cycles::{Cycles, Power};
pub use favored::Favored;
pub use paths::PathCounts;

/// @brief What a scheduler is told about an entry that can be mutated from now
/// on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Candidate {
    /// @brief Its length in bytes.
    pub len: usize,
    /// @brief What one execution of it takes, in the unit of
    /// [`CampaignConfig::cost`]: nanoseconds, or passes through positions of the
    /// map. Only a comparison with other entries means something.
    pub effort: u64,
    /// @brief Positions that it reaches, without the unstable ones.
    pub reached: usize,
    /// @brief How many entries there are between it and a seed: 0 for a seed, and
    /// one more than its parent for any other. Trimming does not count.
    pub depth: u32,
}

impl Candidate {
    /// @brief Says how expensive it is to work with the entry.
    ///
    /// @return The effort multiplied by the length. An empty entry counts as one
    /// byte. It stays at the largest number if it does not fit.
    #[must_use]
    pub fn cost(&self) -> u64 {
        let len = u64::try_from(self.len).unwrap_or(u64::MAX);
        self.effort.max(1).saturating_mul(len.max(1))
    }
}

/// @brief What a scheduler decides.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Choice {
    /// @brief The position of the parent, in the order in which
    /// [`Scheduler::add`] was called.
    pub position: usize,
    /// @brief How many inputs the random stages make from it.
    pub energy: NonZeroU32,
}

/// @brief Where a scheduler is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CycleState {
    /// @brief The cycle through the queue, from 1. It is 0 before the first choice,
    /// and always for a scheduler that has no cycles.
    pub cycle: u64,
    /// @brief Entries that are favored now. It is 0 if the scheduler has no such
    /// set.
    pub favored: usize,
}

/// @brief Chooses the parent of the next inputs, and how many are made from it.
///
/// The calls have an order: [`Scheduler::begin`] once, then
/// [`Scheduler::add`] for each entry that can be mutated, at any moment, and
/// [`Scheduler::choose`] when there is at least one.
///
/// @post What it decides depends on nothing but these calls and the state of the
/// generator.
pub trait Scheduler {
    /// @brief Is told that a campaign begins. It forgets everything before.
    ///
    /// @param _map_len How many positions the traces have. Zero in a blind
    /// campaign.
    fn begin(&mut self, _map_len: usize) {}

    /// @brief Is told about an entry that can be chosen from now on.
    ///
    /// @param _candidate What is known about it.
    ///
    /// @param _trace What it reaches.
    ///
    /// @param _unstable The positions that say nothing about it.
    ///
    /// @return Nothing.
    ///
    /// @retval `Err(LengthMismatch)` The trace is not of the map of the campaign.
    /// The campaign ends.
    fn add(
        &mut self,
        _candidate: &Candidate,
        _trace: &Trace<Classified>,
        _unstable: &Positions,
    ) -> Result<(), LengthMismatch> {
        Ok(())
    }

    /// @brief Is told that positions say nothing about an entry from now on.
    ///
    /// @param _positions The positions.
    ///
    /// @return Nothing.
    ///
    /// @retval `Err(LengthMismatch)` They are not of the map of the campaign.
    fn mark_unstable(&mut self, _positions: &Positions) -> Result<(), LengthMismatch> {
        Ok(())
    }

    /// @brief Is told what a mutated input that completed reached.
    ///
    /// It is called for each such execution, so it has to be quick.
    ///
    /// @param _trace What it reached.
    ///
    /// @param _unstable The positions that say nothing.
    ///
    /// @return Nothing.
    ///
    /// @retval `Err(LengthMismatch)` The trace is not of the map of the campaign.
    fn observe(
        &mut self,
        _trace: &Trace<Classified>,
        _unstable: &Positions,
    ) -> Result<(), LengthMismatch> {
        Ok(())
    }

    /// @brief Chooses one of the possible parents.
    ///
    /// @param parents How many there are: as many as calls to [`Scheduler::add`]
    /// since [`Scheduler::begin`].
    ///
    /// @param rng Every random decision comes from here. The generator is used
    /// for nothing else.
    ///
    /// @return The position of the chosen one, below `parents`, and its energy. The
    /// campaign ends with an error if the position is not.
    fn choose(&mut self, parents: NonZeroUsize, rng: &mut Rng) -> Choice;

    /// @brief Says where it is, for the reports.
    ///
    /// @return The state.
    fn state(&self) -> CycleState {
        CycleState::default()
    }
}

/// @brief Chooses every parent with the same probability, and makes one input
/// from it.
///
/// It is what every campaign did up to version 0.4.0.
///
/// @example
///
/// ```
/// use core::num::NonZeroUsize;
///
/// use splicefuzz_core::rng::Streams;
/// use splicefuzz_engine::{Scheduler as _, Uniform};
///
/// let mut rng = Streams::from_seed(1).selection;
/// let three = NonZeroUsize::new(3).unwrap();
/// let choice = Uniform.choose(three, &mut rng);
/// assert!(choice.position < 3);
/// assert_eq!(choice.energy.get(), 1);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Uniform;

impl Scheduler for Uniform {
    /// @brief Draws a position.
    ///
    /// @param parents How many there are.
    ///
    /// @param rng The generator. One index is drawn, also if there is a single
    /// parent.
    ///
    /// @return The position, with an energy of 1.
    fn choose(&mut self, parents: NonZeroUsize, rng: &mut Rng) -> Choice {
        Choice {
            position: rng.index(parents),
            energy: NonZeroU32::MIN,
        }
    }
}

/// @brief The scheduler that a configuration names.
#[derive(Debug, Clone)]
pub enum Configured {
    /// @brief The one of [`Schedule::Uniform`].
    Uniform(Uniform),
    /// @brief The one of the others.
    Cycles(Cycles),
}

impl Configured {
    /// @brief Creates the scheduler of a campaign.
    ///
    /// @param config The configuration. Its `schedule` and `favored` decide.
    ///
    /// @return The scheduler.
    #[must_use]
    pub fn new(config: &CampaignConfig) -> Self {
        let power = match config.schedule {
            Schedule::Uniform => return Self::Uniform(Uniform),
            Schedule::Explore => Power::Explore,
            Schedule::Fast => Power::Fast,
        };
        Self::Cycles(Cycles::new(power, config.favored))
    }
}

impl Scheduler for Configured {
    /// @brief Tells the scheduler.
    ///
    /// @param map_len The positions of a trace.
    fn begin(&mut self, map_len: usize) {
        match self {
            Self::Uniform(uniform) => uniform.begin(map_len),
            Self::Cycles(cycles) => cycles.begin(map_len),
        }
    }

    /// @brief Tells the scheduler.
    ///
    /// @param candidate The entry.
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
        match self {
            Self::Uniform(uniform) => uniform.add(candidate, trace, unstable),
            Self::Cycles(cycles) => cycles.add(candidate, trace, unstable),
        }
    }

    /// @brief Tells the scheduler.
    ///
    /// @param positions The positions.
    ///
    /// @return Nothing.
    fn mark_unstable(&mut self, positions: &Positions) -> Result<(), LengthMismatch> {
        match self {
            Self::Uniform(uniform) => uniform.mark_unstable(positions),
            Self::Cycles(cycles) => cycles.mark_unstable(positions),
        }
    }

    /// @brief Tells the scheduler.
    ///
    /// @param trace What an input reached.
    ///
    /// @param unstable The positions that do not count.
    ///
    /// @return Nothing.
    fn observe(
        &mut self,
        trace: &Trace<Classified>,
        unstable: &Positions,
    ) -> Result<(), LengthMismatch> {
        match self {
            Self::Uniform(uniform) => uniform.observe(trace, unstable),
            Self::Cycles(cycles) => cycles.observe(trace, unstable),
        }
    }

    /// @brief Asks the scheduler.
    ///
    /// @param parents How many there are.
    ///
    /// @param rng The generator.
    ///
    /// @return Its choice.
    fn choose(&mut self, parents: NonZeroUsize, rng: &mut Rng) -> Choice {
        match self {
            Self::Uniform(uniform) => uniform.choose(parents, rng),
            Self::Cycles(cycles) => cycles.choose(parents, rng),
        }
    }

    /// @brief Asks the scheduler.
    ///
    /// @return Its state.
    fn state(&self) -> CycleState {
        match self {
            Self::Uniform(uniform) => uniform.state(),
            Self::Cycles(cycles) => cycles.state(),
        }
    }
}

impl Resumable for Uniform {
    /// @brief Writes nothing: it has no state.
    ///
    /// @param _to Not used.
    fn save(&self, _to: &mut Writer) {}

    /// @brief Takes nothing.
    ///
    /// @param _from Not used.
    ///
    /// @param _expected Not used.
    ///
    /// @return Nothing.
    fn restore(
        &mut self,
        _from: &mut Reader<'_>,
        _expected: &Expected,
    ) -> Result<(), MementoError> {
        Ok(())
    }
}

impl Resumable for Configured {
    /// @brief Writes the state of the scheduler. The configuration says which one it is.
    ///
    /// @param to Where it goes.
    fn save(&self, to: &mut Writer) {
        match self {
            Self::Uniform(uniform) => uniform.save(to),
            Self::Cycles(cycles) => cycles.save(to),
        }
    }

    /// @brief Restores the scheduler.
    ///
    /// @param from Where it is.
    ///
    /// @param expected What it has to agree with.
    ///
    /// @return Nothing.
    fn restore(&mut self, from: &mut Reader<'_>, expected: &Expected) -> Result<(), MementoError> {
        match self {
            Self::Uniform(uniform) => uniform.restore(from, expected),
            Self::Cycles(cycles) => cycles.restore(from, expected),
        }
    }
}
