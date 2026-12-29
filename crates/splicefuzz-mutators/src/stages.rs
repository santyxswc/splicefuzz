/*
 * @file stages.rs
 * @brief The stages of a campaign that need more than a mutator.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.5.0
 * @copyright Apache-2.0
 */

//! @brief The stages of a campaign that need more than a mutator.
//!
//! [`stages()`] puts together what an entry gets in its turn: the first time, the
//! inputs that come from its comparisons, and the walks; then havoc, as often as the energy says; and then, if the queue gives
//! nothing new any more, joins with other entries.

use alloc::vec::Vec;

use splicefuzz_core::dictionary::Dictionary;
use splicefuzz_core::lineage::EntryId;
use splicefuzz_core::mutation::{CarriedBytes, MutationOp, apply};
use splicefuzz_engine::{
    ComparisonLog, Corpus, Expected, Material, MementoError, Mutations, Mutator, Random, Reader,
    Resumable, Stage, Turn, Unreadable, Writer,
};

use crate::walk::{self, Cursor, Repeats, Walk, WalkConfig};
use crate::{ComparisonLimits, Havoc, HavocConfig, InputToState, splice};

/// @brief The stages that do not use the comparisons, in their order.
type Others = (Option<Walking>, (Random<Havoc>, Option<Splicing<Havoc>>));

/// @brief All the stages of a campaign, in their order.
///
/// 1. [`InputToState`], in the first turn of an entry.
/// 2. [`Walking`], in the same turn.
/// 3. The random stage, with [`Havoc`].
/// 4. [`Splicing`], once the queue gives nothing new.
///
/// The ones that can be turned off are not there if they are.
#[derive(Debug, Clone)]
pub struct Stages {
    /// @brief The words of the user.
    words: Dictionary,
    /// @brief What the comparisons are for.
    comparing: Option<InputToState>,
    /// @brief The other ones.
    others: Others,
}

/// @brief Makes the stages of a campaign.
///
/// @param mutations Which ones there are. Its `tokens` is not looked at.
///
/// @param config The bounds of havoc. Its `blocks` is replaced by the one of
/// `mutations`.
///
/// @param dictionary The words, for havoc and for the walks. There can be none.
///
/// @return The stages, which wait for a turn. With nothing but havoc and
/// [`BlockSizes::Even`](splicefuzz_engine::BlockSizes::Even), they make the same
/// inputs as version 0.4.0.
///
/// @example
///
/// ```
/// use splicefuzz_core::dictionary::Dictionary;
/// use splicefuzz_engine::Mutations;
/// use splicefuzz_mutators::{HavocConfig, stages};
///
/// let mutations = Mutations { comparisons: true, ..Mutations::new() };
/// let nothing = Dictionary::new(Vec::new());
/// let stages = stages(&mutations, HavocConfig::default(), &nothing);
/// assert!(stages.comparing().is_some());
/// ```
#[must_use]
pub fn stages(mutations: &Mutations, config: HavocConfig, dictionary: &Dictionary) -> Stages {
    let config = HavocConfig {
        blocks: mutations.blocks,
        ..config
    };
    let havoc = Havoc::with_dictionary(config, dictionary.clone());
    let Mutations {
        comparisons,
        auto_dictionary: learns,
        ..
    } = *mutations;
    let comparing = (comparisons || learns)
        .then(|| InputToState::new(ComparisonLimits::default(), comparisons, learns, dictionary));
    let walking = mutations
        .walk
        .map(|inputs| Walking::new(inputs.get(), config.max_len, dictionary.clone()));
    let splicing = mutations
        .splice
        .then(|| Splicing::new(havoc.clone(), config.max_len));
    Stages {
        words: dictionary.clone(),
        comparing,
        others: (walking, (Random::new(havoc), splicing)),
    }
}

impl Stages {
    /// @brief Gives the stage that uses the comparisons.
    ///
    /// @return It, with what it learned and did, or `None` if there is none.
    #[must_use]
    pub const fn comparing(&self) -> Option<&InputToState> {
        self.comparing.as_ref()
    }

    /// @brief Gives the random mutations the words of the user and those of the target.
    ///
    /// @param learned Those of the target.
    fn teach(&mut self, learned: &[CarriedBytes]) {
        let words = Dictionary::new([self.words.tokens(), learned].concat());
        let (_, (random, splicing)) = &mut self.others;
        if let Some(splicing) = splicing {
            splicing.mutator.set_dictionary(words.clone());
        }
        random.mutator_mut().set_dictionary(words);
    }
}

impl Resumable for Stages {
    /// @brief Writes each stage that is there.
    ///
    /// @param to Where they go.
    fn save(&self, to: &mut Writer) {
        self.comparing.save(to);
        self.others.save(to);
    }

    /// @brief Restores each stage, and the words of the random mutations.
    ///
    /// @param from Where they are.
    ///
    /// @param expected What they have to agree with.
    ///
    /// @return Nothing.
    fn restore(&mut self, from: &mut Reader<'_>, expected: &Expected) -> Result<(), MementoError> {
        self.comparing.restore(from, expected)?;
        self.others.restore(from, expected)?;
        let learned = self.comparing.as_ref().map(InputToState::learned);
        let learned = learned.unwrap_or_default().to_vec();
        if !learned.is_empty() {
            self.teach(&learned);
        }
        Ok(())
    }
}

impl Stage for Stages {
    /// @brief Tells all of them.
    ///
    /// @param turn The turn.
    ///
    /// @param parent The bytes of the entry.
    fn begin(&mut self, turn: &Turn, parent: &[u8]) {
        self.comparing.begin(turn, parent);
        self.others.begin(turn, parent);
    }

    /// @brief Asks one after the other.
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
        Ok(self.comparing.next(material, input, applied)?
            || self.others.next(material, input, applied)?)
    }

    /// @brief Asks the one that uses them.
    ///
    /// @return Whether it is there and has to know the comparisons.
    fn wants_comparisons(&self) -> bool {
        self.comparing.wants_comparisons()
    }

    /// @brief Tells the one that uses them, and gives the words that it learns to
    /// the random mutations. The walks keep those of the user: each word more is an
    /// input for every byte of every entry there.
    ///
    /// @param parent The bytes of the entry.
    ///
    /// @param log What the executor says.
    fn compared(&mut self, parent: &[u8], log: &ComparisonLog) {
        let Some(comparing) = &mut self.comparing else {
            return;
        };
        let before = comparing.learned().len();
        comparing.compared(parent, log);
        if comparing.learned().len() != before {
            let learned = comparing.learned().to_vec();
            self.teach(&learned);
        }
    }
}

/// @brief Joins the entry that has its turn with others, and mutates each result.
///
/// It does nothing until a whole cycle of the queue gave no new entry
/// ([`Turn::stale`]). That is the rule of `afl-fuzz` (M. Zalewski, "Technical
/// 'whitepaper' for afl-fuzz"): while small changes still find something, they are
/// the cheaper way. Then it makes as many inputs as the energy of the turn says,
/// which is as many as the random stage makes.
///
/// Each input has a donor of its own, drawn among the other entries, all with the
/// same probability. If the two are too similar to be joined, another one is drawn,
/// up to [`Splicing::DONORS`] times. If none of them can be, the stage has nothing
/// more for this turn.
///
/// The operations carry the bytes of the donor. So the input has one parent, and
/// is rebuilt from it alone.
#[derive(Debug, Clone)]
pub struct Splicing<M> {
    /// @brief What mutates the result.
    mutator: M,
    /// @brief Longest result.
    max_len: u32,
    /// @brief Inputs that are left in this turn.
    left: u32,
    /// @brief The entry that has its turn.
    entry: EntryId,
    /// @brief Its position among the ones that can be chosen, once it was looked
    /// for.
    position: Option<usize>,
    /// @brief The bytes of the donor.
    donor: Vec<u8>,
}

impl<M: Mutator> Splicing<M> {
    /// @brief Most donors that are tried for one input.
    pub const DONORS: u32 = 8;

    /// @brief Creates the stage.
    ///
    /// @param mutator What mutates each joined input.
    ///
    /// @param max_len Longest joined input. A longer donor is not used.
    ///
    /// @return The stage, which waits for a turn.
    #[must_use]
    pub const fn new(mutator: M, max_len: u32) -> Self {
        Self {
            mutator,
            max_len,
            left: 0,
            entry: EntryId::new(0),
            position: None,
            donor: Vec::new(),
        }
    }

    /// @brief Draws another entry and joins the input with it.
    ///
    /// @param material The entries and the generator.
    ///
    /// @param\[in,out\] input The parent, and then the joined input.
    ///
    /// @param applied Receives the two operations.
    ///
    /// @return Whether they could be joined. If not, nothing was changed.
    ///
    /// @retval `Err(Unreadable { .. })` The donor could not be read.
    fn join<C: Corpus>(
        &mut self,
        material: &mut Material<'_, C>,
        input: &mut Vec<u8>,
        applied: &mut Vec<MutationOp>,
    ) -> Result<bool, Unreadable<C::Error>> {
        let parents = material.parents();
        let Some(Ok(others)) = parents.len().checked_sub(1).map(TryInto::try_into) else {
            return Ok(false);
        };
        // New entries go to the end, so the position stays during the turn.
        let position = *self.position.get_or_insert_with(|| {
            let found = parents.iter().position(|parent| *parent == self.entry);
            found.unwrap_or(parents.len())
        });
        let drawn = material.rng.index(others);
        let chosen = drawn.saturating_add(usize::from(drawn >= position));
        let Some(donor) = parents.get(chosen) else {
            return Ok(false);
        };
        material.read(*donor, &mut self.donor)?;
        let Some(ops) = splice(input, &self.donor, self.max_len, material.rng) else {
            return Ok(false);
        };
        for op in ops {
            let accepted = apply(input, &op, self.max_len.max(length(input))).is_ok();
            debug_assert!(accepted, "a splice has an impossible operation");
            if accepted {
                applied.push(op);
            }
        }
        Ok(true)
    }
}

/// @brief Gives the length of an input.
///
/// @param input The input.
///
/// @return Its length, or the largest number if it does not fit.
fn length(input: &[u8]) -> u32 {
    u32::try_from(input.len()).unwrap_or(u32::MAX)
}

impl<M: Mutator> Stage for Splicing<M> {
    /// @brief Takes the energy of the turn, if the queue gives nothing new.
    ///
    /// @param turn The turn.
    ///
    /// @param _parent The bytes of the entry.
    fn begin(&mut self, turn: &Turn, _parent: &[u8]) {
        self.left = if turn.stale { turn.energy.get() } else { 0 };
        self.entry = turn.entry;
        self.position = None;
    }

    /// @brief Joins the parent with another entry, and mutates the result.
    ///
    /// @param material The other entries, and the generator.
    ///
    /// @param\[in,out\] input The parent, and then the new input.
    ///
    /// @param applied Receives the operations.
    ///
    /// @return Whether there was energy left, and an entry to join with.
    ///
    /// @retval `Err(Unreadable { .. })` The other entry could not be read.
    fn next<C: Corpus>(
        &mut self,
        material: &mut Material<'_, C>,
        input: &mut Vec<u8>,
        applied: &mut Vec<MutationOp>,
    ) -> Result<bool, Unreadable<C::Error>> {
        let Some(left) = self.left.checked_sub(1) else {
            return Ok(false);
        };
        for _ in 0..Self::DONORS {
            if self.join(material, input, applied)? {
                self.left = left;
                self.mutator.mutate(input, material.rng, applied);
                return Ok(true);
            }
        }
        self.left = 0;
        Ok(false)
    }
}

/// @brief Gives every small change of an entry once in its life: in its first turn.
///
/// The changes are those of [`walk`], in the order of [`walk::Stage::ALL`]. Nothing
/// about them is random, and that is all that "deterministic stages", their name in
/// AFL, means. Whether a campaign can be repeated does not depend on them.
///
/// **How many there are is bounded.** An entry of more than [`Walking::MAX_LEN`]
/// bytes gets none. For the others there is a budget of inputs. Each kind of change
/// that fits in what is left of it is done whole, and one that does not is left out
/// whole, so a later one that is smaller can still fit. The number is
/// [`walk::Stage::count`], which is known beforehand.
///
/// A change that an earlier kind made is not made again, as long as no kind was
/// left out.
#[derive(Debug, Clone)]
pub struct Walking {
    /// @brief The words of the last two kinds.
    dictionary: Dictionary,
    /// @brief The bounds of each walk.
    config: WalkConfig,
    /// @brief Most inputs for an entry.
    inputs: u32,
    /// @brief What is left of them.
    left: u64,
    /// @brief The kinds that were not looked at yet.
    waiting: core::slice::Iter<'static, walk::Stage>,
    /// @brief The kind that is being done, and where it is.
    current: Option<(walk::Stage, Cursor)>,
}

impl Walking {
    /// @brief Longest entry that is walked.
    ///
    /// With 65536 inputs, one of this length gets the flips, the values of one
    /// byte, and a few words.
    pub const MAX_LEN: usize = 1024;

    /// @brief Creates the stage.
    ///
    /// @param inputs Most inputs for one entry.
    ///
    /// @param max_len Longest input. No word is inserted beyond it.
    ///
    /// @param dictionary The words. There can be none.
    ///
    /// @return The stage, which waits for a turn.
    #[must_use]
    pub fn new(inputs: u32, max_len: u32, dictionary: Dictionary) -> Self {
        Self {
            dictionary,
            config: WalkConfig {
                max_len,
                ..WalkConfig::default()
            },
            inputs,
            left: 0,
            waiting: [].iter(),
            current: None,
        }
    }
}

impl Stage for Walking {
    /// @brief Starts with the first kind, if it is the first turn of the entry and
    /// it is not too long.
    ///
    /// @param turn The turn.
    ///
    /// @param parent The bytes of the entry.
    fn begin(&mut self, turn: &Turn, parent: &[u8]) {
        let walks = turn.earlier == 0 && parent.len() <= Self::MAX_LEN;
        self.waiting = if walks {
            walk::Stage::ALL.iter()
        } else {
            [].iter()
        };
        self.left = self.inputs.into();
        self.config.repeats = Repeats::Skip;
        self.current = None;
    }

    /// @brief Makes the next change.
    ///
    /// @param _material Not used: nothing is drawn.
    ///
    /// @param\[in,out\] input The parent, and then the new input.
    ///
    /// @param applied Receives the operations.
    ///
    /// @return Whether there was a change left.
    fn next<C: Corpus>(
        &mut self,
        _material: &mut Material<'_, C>,
        input: &mut Vec<u8>,
        applied: &mut Vec<MutationOp>,
    ) -> Result<bool, Unreadable<C::Error>> {
        loop {
            if let Some((stage, cursor)) = &mut self.current {
                let mut walk =
                    Walk::new(*stage, input, &self.dictionary, self.config).resumed_at(*cursor);
                let change = walk.next();
                *cursor = walk.cursor();
                if let Some(change) = change {
                    for op in change.ops() {
                        let limit = self.config.max_len.max(length(input));
                        let accepted = apply(input, op, limit).is_ok();
                        debug_assert!(accepted, "a walk has an impossible operation");
                        if accepted {
                            applied.push(op.clone());
                        }
                    }
                    return Ok(true);
                }
            }
            self.current = None;
            let Some(stage) = self.waiting.next() else {
                return Ok(false);
            };
            let count = stage.count(length(input), &self.dictionary, self.config);
            match self.left.checked_sub(count) {
                Some(left) => {
                    self.left = left;
                    self.current = Some((*stage, Cursor::default()));
                }
                // The later ones cannot suppose any more that all were done.
                None => self.config.repeats = Repeats::Keep,
            }
        }
    }
}

/// @brief The mutator is not part of the state, as in [`Random`].
impl<M> Resumable for Splicing<M> {
    /// @brief Writes how many inputs are left, and the entry that has its turn. Where that
    /// entry is among the others is looked for again.
    ///
    /// @param to Where it goes.
    fn save(&self, to: &mut Writer) {
        to.number(self.left.into());
        to.number(self.entry.number().into());
    }

    /// @brief Takes both.
    ///
    /// @param from Where they are.
    ///
    /// @param _expected Not needed: an entry that cannot be chosen is like none.
    ///
    /// @return Nothing.
    fn restore(&mut self, from: &mut Reader<'_>, _expected: &Expected) -> Result<(), MementoError> {
        self.left = from.small()?;
        self.entry = EntryId::new(from.small()?);
        self.position = None;
        Ok(())
    }
}

impl Resumable for Walking {
    /// @brief Writes what is left for the entry, and where the walk is.
    ///
    /// @param to Where it goes.
    fn save(&self, to: &mut Writer) {
        to.number(self.left);
        to.flag(self.config.repeats == Repeats::Skip);
        to.size(self.waiting.len());
        to.flag(self.current.is_some());
        if let Some((stage, Cursor { place, choice })) = &self.current {
            let index = walk::Stage::ALL.iter().position(|one| one == stage);
            to.size(index.unwrap_or(usize::MAX));
            to.number(*place);
            to.number(*choice);
        }
    }

    /// @brief Takes it.
    ///
    /// @param from Where it is.
    ///
    /// @param _expected Not needed.
    ///
    /// @return Nothing.
    fn restore(&mut self, from: &mut Reader<'_>, _expected: &Expected) -> Result<(), MementoError> {
        let all = &walk::Stage::ALL;
        self.left = from.number()?;
        self.config.repeats = if from.flag()? {
            Repeats::Skip
        } else {
            Repeats::Keep
        };
        let done = all.len().checked_sub(from.small()?);
        let waiting = done.and_then(|done| all.get(done..));
        self.waiting = waiting.ok_or_else(|| from.invalid())?.iter();
        self.current = if from.flag()? {
            let stage = all.get(from.small::<usize>()?);
            let stage = stage.ok_or_else(|| from.invalid())?;
            let cursor = Cursor {
                place: from.number()?,
                choice: from.number()?,
            };
            Some((*stage, cursor))
        } else {
            None
        };
        Ok(())
    }
}
