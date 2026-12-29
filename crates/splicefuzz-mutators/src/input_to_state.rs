/*
 * @file input_to_state.rs
 * @brief The stage that writes in the input what the target compares it with.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.6.0
 * @copyright Apache-2.0
 */

//! @brief The stage that writes in the input what the target compares it with.
//!
//! Many comparisons have an operand that is a piece of the input, unchanged. If the
//! value that the program compared is found in the input, writing the other operand
//! there makes the comparison come out the other way. The idea, and the name
//! "input-to-state correspondence", are of REDQUEEN (C. Aschermann, S. Schumilo,
//! T. Blazytko, R. Gawlik and T. Holz, "REDQUEEN: Fuzzing with Input-to-State
//! Correspondence", NDSS 2019). This was written from the paper.
//!
//! Two parts of the paper are not here. A value that was changed before it was
//! compared is not found: there are no transformations. And a value that is in the
//! input by chance is tried too: the input is not made random first to tell them
//! apart ("colorization").
//!
//! **The log is the word of the target.** What a false one can do is bounded by
//! [`ComparisonLimits`]: it wastes the inputs of the stage, and it fills the words.

use alloc::collections::BTreeSet;
use alloc::vec::Vec;

use splicefuzz_core::comparison::{Comparison, Comparisons, Kind};
use splicefuzz_core::dictionary::Dictionary;
use splicefuzz_core::mutation::{CarriedBytes, MutationOp, apply};
use splicefuzz_engine::{
    ComparisonLog, Corpus, Expected, Material, MementoError, Reader, Resumable, Stage, Turn,
    Unreadable, Writer,
};

/// @brief How much of the comparisons of an entry is used.
///
/// All of it is decided before the first input of the stage is run.
///
/// @example
///
/// ```
/// use splicefuzz_mutators::ComparisonLimits;
///
/// let limits = ComparisonLimits { inputs: 8, ..ComparisonLimits::default() };
/// assert_eq!(limits.words, 256);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ComparisonLimits {
    /// @brief Longest entry whose comparisons are asked for. 8192 bytes by default.
    pub entry_len: usize,
    /// @brief Comparisons of a log that are used: the first ones whose operands
    /// differ. 1024 by default.
    pub comparisons: usize,
    /// @brief Places of the input where one value is replaced by another one. 4 by
    /// default: the first two, and the last two.
    pub places: usize,
    /// @brief Inputs of the stage for an entry. 128 by default.
    pub inputs: usize,
    /// @brief How many of those can come from values that are everywhere: one byte,
    /// or bytes that are all 0 or 255. 16 by default.
    pub trivial_inputs: usize,
    /// @brief Words that are learned in a campaign, the first ones. 256 by default.
    pub words: usize,
}

impl Default for ComparisonLimits {
    /// @brief The limits of a campaign.
    ///
    /// @return The values given for each field.
    fn default() -> Self {
        Self {
            entry_len: 8192,
            comparisons: 1024,
            places: 4,
            inputs: 128,
            trivial_inputs: 16,
            words: 256,
        }
    }
}

/// @brief What the comparisons of a campaign were used for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ComparisonWork {
    /// @brief Entries whose comparisons were read.
    pub entries: u64,
    /// @brief Entries whose log was not a log.
    pub refused: u64,
    /// @brief Inputs in which a value was replaced.
    pub inputs: u64,
}

/// @brief How likely it is that a value was found by chance. The first ones are
/// tried first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Rank {
    /// @brief At least two bytes that are neither 0 nor 255.
    Telling,
    /// @brief A number of more than one byte with only one of those.
    Small,
    /// @brief The rest. It is also what the program compares with, if the compiler
    /// says that it is a constant: the other operand comes from the input then.
    Trivial,
}

/// @brief What is written after a value, so that it ends there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum End {
    /// @brief Nothing.
    None,
    /// @brief The byte that came after the old value in the input. A line or a word
    /// ends because of it.
    AsBefore,
    /// @brief A zero. A field with a fixed size has one if the text is shorter.
    Zero,
}

/// @brief A value to look for, and what is written there.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Exchange {
    /// @brief The value that may be in the input. It is not empty.
    found: Vec<u8>,
    /// @brief What is written over it, and over what comes next if it is longer.
    written: Vec<u8>,
    /// @brief What comes after `written`.
    end: End,
    /// @brief When it is tried.
    rank: Rank,
}

/// @brief One input of the stage.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Change {
    /// @brief The first byte that is written.
    offset: u32,
    /// @brief The bytes.
    bytes: Vec<u8>,
}

/// @brief Replaces the values that the target compared, once in the life of an
/// entry: in its first turn. It also collects the words of the target.
///
/// The campaign runs the entry once more with the log of the target on. For each
/// comparison whose operands differ, each place where one operand is found gives an
/// input with the other one written over it.
///
/// * A number is looked for with its size, in both byte orders.
/// * A block of memory is looked for as it is, up to the bytes that the log has.
/// * A string is too, and gives two inputs, because the new one has to end as well.
///   In one, the byte that ended the old string in the input comes after it, or 0 if
///   the input ended there. In the other one it is always 0.
///
/// **The order.** First the values that are not found by chance, then the numbers
/// that are small, and then the ones that are everywhere, which have a limit of
/// their own. In each group every value gets its first place before any gets the
/// second one. So a value that is in many places does not push out the others.
///
/// **What becomes a word.** The constants that the compiler knew, in both byte
/// orders, and the blocks and strings that are not in the input. Most bytes of a word
/// are neither 0 nor 255, and it has at least two of those. The others are sizes and
/// limits more often than words.
///
/// Every input is one [`MutationOp::OverwriteBytes`].
#[derive(Debug, Clone)]
pub struct InputToState {
    /// @brief The bounds.
    limits: ComparisonLimits,
    /// @brief Whether values are replaced.
    replaces: bool,
    /// @brief Whether words are collected.
    learns: bool,
    /// @brief The words that are known, from the user and from the target.
    known: BTreeSet<Vec<u8>>,
    /// @brief Those of the target, in the order in which they came.
    learned: Vec<CarriedBytes>,
    /// @brief Whether the entry of this turn is to be looked at.
    waits: bool,
    /// @brief The inputs of this turn that are left, the last one first.
    plan: Vec<Change>,
    /// @brief What was done.
    work: ComparisonWork,
}

impl InputToState {
    /// @brief Creates the stage.
    ///
    /// @param limits The bounds.
    ///
    /// @param replaces Whether values are replaced.
    ///
    /// @param learns Whether words are collected.
    ///
    /// @param dictionary The words that need not be learned.
    ///
    /// @return The stage, which waits for a turn.
    #[must_use]
    pub fn new(
        limits: ComparisonLimits,
        replaces: bool,
        learns: bool,
        dictionary: &Dictionary,
    ) -> Self {
        let known = dictionary.tokens().iter();
        Self {
            limits,
            replaces,
            learns,
            known: known.map(|word| word.as_slice().to_vec()).collect(),
            learned: Vec::new(),
            waits: false,
            plan: Vec::new(),
            work: ComparisonWork::default(),
        }
    }

    /// @brief Gives the words of the target.
    ///
    /// @return They, in the order in which they came.
    ///
    /// @warning The target chose them. Escape them before they are shown.
    #[must_use]
    pub fn learned(&self) -> &[CarriedBytes] {
        &self.learned
    }

    /// @brief Says what was done so far.
    ///
    /// @return The counts.
    #[must_use]
    pub const fn work(&self) -> ComparisonWork {
        self.work
    }

    /// @brief Tells whether a word more would be kept.
    ///
    /// @return Whether words are collected and there is room.
    const fn can_learn(&self) -> bool {
        self.learns && self.learned.len() < self.limits.words
    }

    /// @brief Takes the words of a log.
    ///
    /// @param parent The input that was run.
    ///
    /// @param log What the target compared.
    fn learn(&mut self, parent: &[u8], log: &Comparisons) {
        if !self.can_learn() {
            return;
        }
        for comparison in &log.list {
            for word in words(parent, comparison) {
                if !self.can_learn() {
                    return;
                }
                if is_word(&word) && !self.known.contains(&word) {
                    self.learned.extend(CarriedBytes::new(word.as_slice()));
                    self.known.insert(word);
                }
            }
        }
    }

    /// @brief Decides every input of the turn.
    ///
    /// @param parent The input that was run.
    ///
    /// @param log What the target compared.
    fn decide(&mut self, parent: &[u8], log: &Comparisons) {
        let differ = log.list.iter().filter(|one| one.first != one.second);
        let mut exchanges = Vec::new();
        for comparison in differ.take(self.limits.comparisons) {
            exchanges_of(comparison, &mut exchanges);
        }
        let mut made = BTreeSet::new();
        let mut trivial = self.limits.trivial_inputs;
        for rank in [Rank::Telling, Rank::Small, Rank::Trivial] {
            // Every place of every value. There are not many, so all are kept.
            let changes: Vec<Vec<Change>> = exchanges
                .iter()
                .filter(|exchange| exchange.rank == rank)
                .map(|exchange| exchange.changes(parent, self.limits.places))
                .collect();
            for turn in 0..self.limits.places {
                for change in changes.iter().filter_map(|places| places.get(turn)) {
                    if self.plan.len() >= self.limits.inputs
                        || (rank == Rank::Trivial && trivial == 0)
                    {
                        break;
                    }
                    if made.insert(change.clone()) {
                        self.plan.push(change.clone());
                        trivial = trivial.saturating_sub(usize::from(rank == Rank::Trivial));
                    }
                }
            }
        }
        self.plan.reverse();
    }
}

impl Exchange {
    /// @brief Finds the places of the value.
    ///
    /// If there are too many, half of them are the first ones and half the last ones,
    /// because a format has its header at one end and its checksum at the other.
    ///
    /// @param input The input.
    ///
    /// @param most Most places.
    ///
    /// @return What is to be written in each one: the first place, the last one, the
    /// second one, and so on. A place where it does not fit is left out.
    fn changes(&self, input: &[u8], most: usize) -> Vec<Change> {
        let places = input.windows(self.found.len().max(1)).enumerate();
        let places = places.filter(|(_, bytes)| *bytes == self.found);
        let change = |(offset, _): (usize, &[u8])| {
            let mut bytes = self.written.clone();
            let room = input.get(offset..)?;
            let end = match self.end {
                End::None => None,
                End::AsBefore => Some(room.get(self.found.len()).copied().unwrap_or(0)),
                End::Zero => Some(0),
            };
            // Where the input ends, the string does.
            bytes.extend(end.filter(|_| bytes.len() < room.len()));
            let fits = room.get(..bytes.len()).is_some_and(|old| old != bytes);
            let offset = u32::try_from(offset).ok()?;
            fits.then_some(Change { offset, bytes })
        };
        let mut changes = places.filter_map(change);
        let mut found = Vec::new();
        while found.len() < most {
            let next = if found.len().is_multiple_of(2) {
                changes.next()
            } else {
                changes.next_back()
            };
            let Some(next) = next else {
                break;
            };
            found.push(next);
        }
        found
    }
}

/// @brief Counts the bytes that say something about where a value comes from.
///
/// @param bytes The value.
///
/// @return How many are neither 0 nor 255.
fn telling(bytes: &[u8]) -> usize {
    bytes.iter().filter(|byte| !matches!(byte, 0 | 255)).count()
}

/// @brief Tells whether a value is worth writing as a word.
///
/// Every word that says nothing takes the place of one that does. A number with
/// many zeros is a size or a limit of the program more often than a part of a file,
/// and the random mutations change numbers anyway.
///
/// @param bytes The value.
///
/// @return Whether more than half of its bytes are neither 0 nor 255, and at least
/// two.
fn is_word(bytes: &[u8]) -> bool {
    let telling = telling(bytes);
    telling >= 2 && telling > bytes.len() / 2
}

/// @brief Tells whether a number may be an address of the target.
///
/// Addresses are other ones in each run, and a campaign that wrote them would not
/// repeat. These are the ones where Linux puts programs, libraries, stacks and the
/// heap, on a machine of 64 bits.
///
/// @param number The number, in the order of the machine.
///
/// @return Whether it has 8 bytes and is in that range.
fn is_address(number: &[u8]) -> bool {
    let number = <[u8; 8]>::try_from(number).map(u64::from_ne_bytes);
    number.is_ok_and(|number| (0x5000_0000_0000..0x8000_0000_0000).contains(&number))
}

/// @brief Lists what a comparison says to replace.
///
/// @param comparison The comparison.
///
/// @param\[in,out\] exchanges Receives the values, those of both directions.
fn exchanges_of(comparison: &Comparison, exchanges: &mut Vec<Exchange>) {
    let (first, second) = (&comparison.first, &comparison.second);
    // Whether the operand of each direction is what the program compares with.
    let is_first_constant = match comparison.kind {
        Kind::Case { .. } => true,
        Kind::Integer {
            is_first_constant, ..
        } => is_first_constant,
        Kind::Memory { .. } | Kind::Text { .. } => false,
    };
    for (found, written, is_constant) in
        [(second, first, false), (first, second, is_first_constant)]
    {
        if found.bytes().is_empty() {
            continue;
        }
        let rank = match (is_constant, telling(found.bytes()), found.bytes().len()) {
            (true, ..) | (_, 0, _) | (_, _, 1) => Rank::Trivial,
            (_, 1, _) => Rank::Small,
            _ => Rank::Telling,
        };
        let exchange = Exchange {
            found: found.bytes().to_vec(),
            written: written.bytes().to_vec(),
            end: End::None,
            rank,
        };
        match comparison.kind {
            Kind::Integer { .. } | Kind::Case { .. } => {
                // What the compiler knew is no address, whatever it looks like.
                // The other operand can be one also then.
                let is_written_constant = is_first_constant && !is_constant;
                if is_address(written.bytes()) && !is_written_constant {
                    continue;
                }
                let mut swapped = exchange.clone();
                swapped.found.reverse();
                swapped.written.reverse();
                let is_other = swapped != exchange;
                exchanges.push(exchange);
                exchanges.extend(is_other.then_some(swapped));
            }
            Kind::Memory { .. } => exchanges.push(exchange),
            Kind::Text { limit, .. } => {
                let len = u64::try_from(written.bytes().len()).unwrap_or(u64::MAX);
                if written.is_cut() || limit.is_some_and(|limit| len >= limit) {
                    exchanges.push(exchange);
                    continue;
                }
                for end in [End::AsBefore, End::Zero] {
                    exchanges.push(Exchange {
                        end,
                        ..exchange.clone()
                    });
                }
            }
        }
    }
}

/// @brief Lists what a comparison gives as words.
///
/// @param parent The input that was run.
///
/// @param comparison The comparison.
///
/// @return They, also if they say little or are known.
fn words(parent: &[u8], comparison: &Comparison) -> Vec<Vec<u8>> {
    let mut found = Vec::new();
    match comparison.kind {
        Kind::Case { .. }
        | Kind::Integer {
            is_first_constant: true,
            ..
        } => {
            let word = comparison.first.bytes().to_vec();
            found.push(word.iter().rev().copied().collect());
            found.push(word);
        }
        Kind::Integer { .. } => {}
        Kind::Memory { .. } | Kind::Text { .. } => {
            for operand in [&comparison.first, &comparison.second] {
                let word = operand.bytes();
                let is_input = parent.windows(word.len().max(1)).any(|bytes| bytes == word);
                if !operand.is_cut() && !is_input {
                    found.push(word.to_vec());
                }
            }
        }
    }
    found
}

impl Stage for InputToState {
    /// @brief Waits for the comparisons, if it is the first turn of the entry and it
    /// is not too long.
    ///
    /// @param turn The turn.
    ///
    /// @param parent The bytes of the entry.
    fn begin(&mut self, turn: &Turn, parent: &[u8]) {
        self.plan.clear();
        self.waits = turn.earlier == 0
            && !parent.is_empty()
            && parent.len() <= self.limits.entry_len
            && (self.replaces || self.can_learn());
    }

    /// @brief Makes the next input that was decided.
    ///
    /// @param _material Not used: nothing is drawn.
    ///
    /// @param\[in,out\] input The parent, and then the new input.
    ///
    /// @param applied Receives the operation.
    ///
    /// @return Whether there was one left.
    fn next<C: Corpus>(
        &mut self,
        _material: &mut Material<'_, C>,
        input: &mut Vec<u8>,
        applied: &mut Vec<MutationOp>,
    ) -> Result<bool, Unreadable<C::Error>> {
        while let Some(Change { offset, bytes }) = self.plan.pop() {
            let Some(bytes) = CarriedBytes::new(bytes) else {
                continue;
            };
            let op = MutationOp::OverwriteBytes { offset, bytes };
            // Nothing is inserted, so the length cannot be too much.
            if apply(input, &op, u32::MAX).is_ok() {
                applied.push(op);
                self.work.inputs = self.work.inputs.saturating_add(1);
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// @brief Tells whether the entry of this turn is to be looked at.
    ///
    /// @return Whether it is, and was not yet.
    fn wants_comparisons(&self) -> bool {
        self.waits
    }

    /// @brief Decides the inputs of the turn, and takes the words.
    ///
    /// @param parent The bytes of the entry.
    ///
    /// @param log What the target compared.
    fn compared(&mut self, parent: &[u8], log: &ComparisonLog) {
        self.waits = false;
        match log {
            ComparisonLog::Read(log) => {
                self.work.entries = self.work.entries.saturating_add(1);
                self.learn(parent, log);
                if self.replaces {
                    self.decide(parent, log);
                }
            }
            ComparisonLog::Refused(_) => {
                self.work.refused = self.work.refused.saturating_add(1);
            }
            // There will be none for the next entry either.
            ComparisonLog::Unsupported | ComparisonLog::NotAsked => {
                self.replaces = false;
                self.learns = false;
            }
        }
    }
}

impl Resumable for InputToState {
    /// @brief Writes the words, the inputs that are left, and what was done.
    ///
    /// Whether the entry waits for its comparisons is not written: nothing happens between
    /// the beginning of a turn and that question.
    ///
    /// @param to Where it goes.
    fn save(&self, to: &mut Writer) {
        to.flag(self.replaces);
        to.flag(self.learns);
        to.size(self.learned.len());
        for word in &self.learned {
            to.bytes(word.as_slice());
        }
        to.size(self.plan.len());
        for change in &self.plan {
            to.number(change.offset.into());
            to.bytes(&change.bytes);
        }
        to.number(self.work.entries);
        to.number(self.work.refused);
        to.number(self.work.inputs);
    }

    /// @brief Takes them.
    ///
    /// @param from Where they are.
    ///
    /// @param _expected Not needed: the limits of the stage are enough.
    ///
    /// @return Nothing.
    fn restore(&mut self, from: &mut Reader<'_>, _expected: &Expected) -> Result<(), MementoError> {
        let (replaces, learns) = (from.flag()?, from.flag()?);
        // A target without comparisons turns them off. Nothing turns them on.
        from.require((self.replaces || !replaces) && (self.learns || !learns))?;
        (self.replaces, self.learns) = (replaces, learns);
        for _ in 0..from.at_most(self.limits.words)? {
            let word = from.bytes()?;
            let carried = CarriedBytes::new(word).ok_or_else(|| from.invalid())?;
            self.learned.push(carried);
            self.known.insert(word.to_vec());
        }
        for _ in 0..from.at_most(self.limits.inputs)? {
            self.plan.push(Change {
                offset: from.small()?,
                bytes: from.bytes()?.to_vec(),
            });
        }
        self.work = ComparisonWork {
            entries: from.number()?,
            refused: from.number()?,
            inputs: from.number()?,
        };
        Ok(())
    }
}
