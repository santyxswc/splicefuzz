/*
 * @file scheduler.rs
 * @brief The port that chooses what is mutated next, and the uniform choice.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

//! @brief The port that chooses what is mutated next, and the uniform choice.

use core::num::NonZeroUsize;

use splicefuzz_core::rng::Rng;

/// @brief Chooses the parent of the next input.
pub trait Scheduler {
    /// @brief Chooses one of the possible parents.
    ///
    /// @param parents How many there are. They are the entries that can be
    /// mutated, in the order of their identifiers.
    ///
    /// @param rng Every random decision comes from here. The generator is used
    /// for nothing else.
    ///
    /// @return The position of the chosen one, below `parents`. The campaign ends
    /// with an error if it is not.
    ///
    /// @post The result depends on nothing but the scheduler, `parents` and the
    /// state of the generator.
    fn choose(&mut self, parents: NonZeroUsize, rng: &mut Rng) -> usize;
}

/// @brief Chooses every parent with the same probability.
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
/// assert!(Uniform.choose(three, &mut rng) < 3);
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
    /// @return The position.
    fn choose(&mut self, parents: NonZeroUsize, rng: &mut Rng) -> usize {
        rng.index(parents)
    }
}
