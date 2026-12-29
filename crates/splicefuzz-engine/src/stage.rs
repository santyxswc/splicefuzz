/*
 * @file stage.rs
 * @brief The port that makes the inputs of a turn, and the stage of the random mutator.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.5.0
 * @copyright Apache-2.0
 */

//! @brief The port that makes the inputs of a turn, and the stage of the random
//! mutator.

use alloc::vec::Vec;
use core::num::NonZeroU32;

use splicefuzz_core::lineage::EntryId;
use splicefuzz_core::mutation::MutationOp;
use splicefuzz_core::rng::Rng;

use crate::memento::{Expected, MementoError, Reader, Resumable, Writer};
use crate::{ComparisonLog, Corpus, Mutator};

/// @brief One turn of an entry: the scheduler chose it, and the stages make
/// inputs from it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Turn {
    /// @brief The entry.
    pub entry: EntryId,
    /// @brief How many turns it had before. A stage that is run once in the life of
    /// an entry looks whether it is 0.
    pub earlier: u64,
    /// @brief How many inputs a random stage makes.
    pub energy: NonZeroU32,
    /// @brief Whether the scheduler went through the whole queue before this cycle
    /// and no input became an entry. It is always `false` with a scheduler that has
    /// no cycles.
    pub stale: bool,
}

/// @brief What a stage can use to make an input.
#[derive(Debug)]
pub struct Material<'a, C> {
    /// @brief Where the entries are.
    corpus: &'a mut C,
    /// @brief The entries that can be chosen.
    parents: &'a [EntryId],
    /// @brief Every random decision of a stage comes from here.
    pub rng: &'a mut Rng,
}

impl<'a, C: Corpus> Material<'a, C> {
    /// @brief Puts the material together.
    ///
    /// @param corpus Where the entries are.
    ///
    /// @param parents Those that can be mutated, in the order in which the
    /// scheduler was told about them.
    ///
    /// @param rng The generator of the stages.
    ///
    /// @return The material.
    pub const fn new(corpus: &'a mut C, parents: &'a [EntryId], rng: &'a mut Rng) -> Self {
        Self {
            corpus,
            parents,
            rng,
        }
    }

    /// @brief Lists the entries that another one can be combined with.
    ///
    /// @return The entries that can be mutated, with the one that has its turn. A
    /// seed that crashed is not there, and neither is one that has a trimmed form.
    #[must_use]
    pub const fn parents(&self) -> &'a [EntryId] {
        self.parents
    }

    /// @brief Reads an entry.
    ///
    /// @param entry One of [`Material::parents`].
    ///
    /// @param\[out\] bytes Receives its bytes. What it had is lost.
    ///
    /// @return Nothing.
    ///
    /// @retval `Err(Unreadable { .. })` The corpus cannot give it. A stage passes
    /// the error on, and the campaign ends.
    pub fn read(
        &mut self,
        entry: EntryId,
        bytes: &mut Vec<u8>,
    ) -> Result<(), Unreadable<C::Error>> {
        bytes.clear();
        self.corpus
            .read(entry, bytes)
            .map_err(|source| Unreadable { entry, source })
    }
}

/// @brief An entry that could not be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unreadable<E> {
    /// @brief The entry.
    pub entry: EntryId,
    /// @brief The error of the corpus.
    pub source: E,
}

/// @brief Makes inputs from an entry that has its turn.
///
/// A campaign has one value for all its stages. A pair of stages is a stage: the
/// second one begins when the first has nothing more. So a new kind of stage
/// needs no change in the loop of the campaign: it is one more element.
///
/// **Every input is its parent plus operations.** That is what is stored with
/// what is saved, and what rebuilds it.
///
/// **Some stage has to have an input for some entry.** A turn without any is not an
/// error, and the scheduler is asked again. If no turn ever has one, nothing is
/// executed, and only the clock or a request to stop ends the campaign. [`Random`]
/// always has at least one.
///
/// Finding out what changes between runs of an entry, and trimming it, are not
/// behind this port. They happen when an entry enters, before its first turn,
/// and what they do next depends on the trace of what they ran.
///
/// @example
///
/// A stage that inverts each byte of an entry, one at a time, the first time that
/// the entry has a turn:
///
/// ```
/// use splicefuzz_core::mutation::{MutationOp, apply};
/// use splicefuzz_engine::{Corpus, Material, Stage, Turn, Unreadable};
///
/// #[derive(Default)]
/// struct InvertEach {
///     next: u32,
///     end: u32,
/// }
///
/// impl Stage for InvertEach {
///     fn begin(&mut self, turn: &Turn, parent: &[u8]) {
///         self.next = 0;
///         self.end = if turn.earlier == 0 { parent.len().try_into().unwrap_or(0) } else { 0 };
///     }
///
///     fn next<C: Corpus>(
///         &mut self,
///         _: &mut Material<'_, C>,
///         input: &mut Vec<u8>,
///         applied: &mut Vec<MutationOp>,
///     ) -> Result<bool, Unreadable<C::Error>> {
///         let op = MutationOp::XorByte { offset: self.next, mask: 0xff.try_into().unwrap() };
///         if self.next >= self.end || apply(input, &op, u32::MAX).is_err() {
///             return Ok(false);
///         }
///         self.next += 1;
///         applied.push(op);
///         Ok(true)
///     }
/// }
/// ```
pub trait Stage {
    /// @brief Is told that an entry has its turn. What was left of the turn before
    /// is forgotten.
    ///
    /// @param turn The turn.
    ///
    /// @param parent The bytes of the entry.
    fn begin(&mut self, turn: &Turn, parent: &[u8]);

    /// @brief Makes the next input of the turn.
    ///
    /// @param material The other entries, and the generator.
    ///
    /// @param\[in,out\] input The bytes of the parent. They are replaced by the new
    /// input.
    ///
    /// @param applied Empty. Receives the operations that were performed, in order.
    ///
    /// @return Whether there is an input. After a `false`, the stage gives `false`
    /// until the next turn, and draws no random number.
    ///
    /// @retval `Err(Unreadable { .. })` Another entry was needed and could not be
    /// read.
    ///
    /// @post After a `true`, the operations applied to the parent with
    /// [`apply_all`](splicefuzz_core::mutation::apply_all) give exactly the bytes
    /// in `input`. After a `false`, neither buffer is used.
    ///
    /// @post The result depends on nothing but the turns, the entries and the state
    /// of the generator.
    fn next<C: Corpus>(
        &mut self,
        material: &mut Material<'_, C>,
        input: &mut Vec<u8>,
        applied: &mut Vec<MutationOp>,
    ) -> Result<bool, Unreadable<C::Error>>;

    /// @brief Tells whether the stage has to know what the target compares when it
    /// runs the parent.
    ///
    /// It is asked once in a turn, after [`Stage::begin`]. If it is so, and the
    /// executor can tell, the campaign runs the parent once more before the first
    /// input of the turn. That execution counts as any other.
    ///
    /// @return Whether it does. `false` by default.
    fn wants_comparisons(&self) -> bool {
        false
    }

    /// @brief Is told what the target compared. By default it is ignored.
    ///
    /// It is not called if the parent did not complete this time.
    ///
    /// @param parent The bytes of the entry.
    ///
    /// @param log What the executor says about them.
    ///
    /// @warning All of it is the word of the target.
    fn compared(&mut self, parent: &[u8], log: &ComparisonLog) {
        let _ = (parent, log);
    }
}

impl<A: Stage, B: Stage> Stage for (A, B) {
    /// @brief Tells both.
    ///
    /// @param turn The turn.
    ///
    /// @param parent The bytes of the entry.
    fn begin(&mut self, turn: &Turn, parent: &[u8]) {
        self.0.begin(turn, parent);
        self.1.begin(turn, parent);
    }

    /// @brief Asks the first one, and the second one if it has nothing more.
    ///
    /// @param material The other entries, and the generator.
    ///
    /// @param\[in,out\] input The parent, and then the new input.
    ///
    /// @param applied Receives the operations.
    ///
    /// @return Whether one of them had an input.
    fn next<C: Corpus>(
        &mut self,
        material: &mut Material<'_, C>,
        input: &mut Vec<u8>,
        applied: &mut Vec<MutationOp>,
    ) -> Result<bool, Unreadable<C::Error>> {
        Ok(self.0.next(material, input, applied)? || self.1.next(material, input, applied)?)
    }

    /// @brief Asks both.
    ///
    /// @return Whether one of them has to know the comparisons.
    fn wants_comparisons(&self) -> bool {
        self.0.wants_comparisons() || self.1.wants_comparisons()
    }

    /// @brief Tells the ones that asked.
    ///
    /// @param parent The bytes of the entry.
    ///
    /// @param log What the executor says.
    fn compared(&mut self, parent: &[u8], log: &ComparisonLog) {
        if self.0.wants_comparisons() {
            self.0.compared(parent, log);
        }
        if self.1.wants_comparisons() {
            self.1.compared(parent, log);
        }
    }
}

/// @brief A stage that can be left out.
impl<S: Stage> Stage for Option<S> {
    /// @brief Tells the stage, if there is one.
    ///
    /// @param turn The turn.
    ///
    /// @param parent The bytes of the entry.
    fn begin(&mut self, turn: &Turn, parent: &[u8]) {
        if let Some(stage) = self {
            stage.begin(turn, parent);
        }
    }

    /// @brief Asks the stage, if there is one.
    ///
    /// @param material The other entries, and the generator.
    ///
    /// @param\[in,out\] input The parent, and then the new input.
    ///
    /// @param applied Receives the operations.
    ///
    /// @return Whether there was one and it had an input.
    fn next<C: Corpus>(
        &mut self,
        material: &mut Material<'_, C>,
        input: &mut Vec<u8>,
        applied: &mut Vec<MutationOp>,
    ) -> Result<bool, Unreadable<C::Error>> {
        match self {
            Some(stage) => stage.next(material, input, applied),
            None => Ok(false),
        }
    }

    /// @brief Asks the stage, if there is one.
    ///
    /// @return Whether there is one that has to know the comparisons.
    fn wants_comparisons(&self) -> bool {
        self.as_ref().is_some_and(Stage::wants_comparisons)
    }

    /// @brief Tells the stage, if there is one.
    ///
    /// @param parent The bytes of the entry.
    ///
    /// @param log What the executor says.
    fn compared(&mut self, parent: &[u8], log: &ComparisonLog) {
        if let Some(stage) = self {
            stage.compared(parent, log);
        }
    }
}

/// @brief The stage of a random mutator: as many inputs as the energy of the
/// turn says, each one from the parent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Random<M> {
    /// @brief The mutator.
    mutator: M,
    /// @brief Inputs that are left in this turn.
    left: u32,
}

impl<M: Mutator> Random<M> {
    /// @brief Creates the stage.
    ///
    /// @param mutator The mutator.
    ///
    /// @return The stage, which waits for a turn.
    pub const fn new(mutator: M) -> Self {
        Self { mutator, left: 0 }
    }

    /// @brief Gives the mutator, to change what it knows.
    ///
    /// @return The mutator.
    pub const fn mutator_mut(&mut self) -> &mut M {
        &mut self.mutator
    }
}

impl<M: Mutator> Stage for Random<M> {
    /// @brief Takes the energy of the turn.
    ///
    /// @param turn The turn.
    ///
    /// @param _parent The bytes of the entry.
    fn begin(&mut self, turn: &Turn, _parent: &[u8]) {
        self.left = turn.energy.get();
    }

    /// @brief Mutates the parent once.
    ///
    /// @param material The generator is taken from it.
    ///
    /// @param\[in,out\] input The parent, and then the new input. It is the parent
    /// again if the mutator can do nothing with it.
    ///
    /// @param applied Receives the operations.
    ///
    /// @return Whether there was energy left.
    fn next<C: Corpus>(
        &mut self,
        material: &mut Material<'_, C>,
        input: &mut Vec<u8>,
        applied: &mut Vec<MutationOp>,
    ) -> Result<bool, Unreadable<C::Error>> {
        let Some(left) = self.left.checked_sub(1) else {
            return Ok(false);
        };
        self.left = left;
        self.mutator.mutate(input, material.rng, applied);
        Ok(true)
    }
}

/// @brief What is left of the turn. A mutator changes only when somebody else changes it,
/// so it is not part of the state: whoever does that puts it back.
impl<M> Resumable for Random<M> {
    /// @brief Writes how many inputs are left.
    ///
    /// @param to Where it goes.
    fn save(&self, to: &mut Writer) {
        to.number(self.left.into());
    }

    /// @brief Takes the number.
    ///
    /// @param from Where it is.
    ///
    /// @param _expected Not needed.
    ///
    /// @return Nothing.
    fn restore(&mut self, from: &mut Reader<'_>, _expected: &Expected) -> Result<(), MementoError> {
        self.left = from.small()?;
        Ok(())
    }
}

/// @brief The configuration says whether the stage is there.
impl<S: Resumable> Resumable for Option<S> {
    /// @brief Writes the stage, if there is one.
    ///
    /// @param to Where it goes.
    fn save(&self, to: &mut Writer) {
        if let Some(stage) = self {
            stage.save(to);
        }
    }

    /// @brief Restores the stage, if there is one.
    ///
    /// @param from Where it is.
    ///
    /// @param expected What it has to agree with.
    ///
    /// @return Nothing.
    fn restore(&mut self, from: &mut Reader<'_>, expected: &Expected) -> Result<(), MementoError> {
        match self {
            Some(stage) => stage.restore(from, expected),
            None => Ok(()),
        }
    }
}
