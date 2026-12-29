/*
 * @file walk.rs
 * @brief Every small change of a kind, one at a time and none at random.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.5.0
 * @copyright Apache-2.0
 */

//! @brief Every small change of a kind, one at a time and none at random.
//!
//! A [`Walk`] goes over an input once and gives each change of one [`Stage`]. The
//! stages are the deterministic ones of `afl-fuzz` (M. Zalewski, "Technical
//! 'whitepaper' for afl-fuzz"): flipped bits and bytes, small sums, chosen values,
//! and the tokens of a dictionary. The values are of this project.
//!
//! A walk is lazy. It borrows the input, allocates nothing for a change, and ends.
//! [`Stage::count`] says how many changes a stage has for a length, without the
//! input and without walking, so that a caller can leave out one that is too long.
//!
//! **Repeated changes.** Many changes of a stage give an input that an earlier
//! stage already gave: adding 1 to a number of 16 bits is adding 1 to its last
//! byte, most of the time. With [`Repeats::Skip`] a walk leaves out the ones that
//! can be known from the bytes that change, supposing that all the stages of
//! [`Stage::ALL`] before it ran on the same input with the same configuration:
//!
//! * for [`Stage::Add`], [`Stage::Set`] and [`Stage::OverwriteTokens`] with a token
//!   of at most 4 bytes, what a stage of flips gives, and what a narrower or equal
//!   [`Stage::Add`] gives at a place inside the bytes that change;
//! * for the last two, also what a [`Stage::Set`] gives inside of them;
//! * for the same ones, whatever leaves the input as it is.
//!
//! These are not left out: a longer token that gives what a narrow stage gave, a
//! token that is inserted next to an equal one, and two changes at different places
//! that agree by chance. Between two stages of flips nothing is repeated.
//!
//! @example
//!
//! ```
//! use splicefuzz_core::dictionary::Dictionary;
//! use splicefuzz_core::mutation::apply_all;
//! use splicefuzz_mutators::walk::{Span, Stage, Walk, WalkConfig};
//!
//! let words = Dictionary::new(Vec::new());
//! let config = WalkConfig { max_len: 64, ..WalkConfig::default() };
//! let stage = Stage::FlipBits(Span::One);
//! assert_eq!(stage.count(2, &words, config), 16);
//!
//! let mut changed = Vec::new();
//! for change in Walk::new(stage, b"ab", &words, config) {
//!     let mut input = b"ab".to_vec();
//!     apply_all(&mut input, change.ops(), 64)?;
//!     changed.push(input);
//! }
//! assert_eq!(changed.len(), 16);
//! assert_eq!(changed[0], [b'a' ^ 0x80, b'b']);
//! # Ok::<(), splicefuzz_core::mutation::ApplyAllError>(())
//! ```

mod repeats;
mod values;

use core::iter::FusedIterator;
use core::num::{NonZeroI8, NonZeroU8};

use splicefuzz_core::dictionary::Dictionary;
use splicefuzz_core::mutation::{Bit, IntegerLayout, IntegerValue, MutationOp};

use repeats::Earlier;

/// @brief How wide a change is, in bits or in bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Span {
    /// @brief One.
    One,
    /// @brief Two.
    Two,
    /// @brief Four.
    Four,
}

impl Span {
    /// @brief Gives the number.
    ///
    /// @return 1, 2 or 4.
    #[must_use]
    pub const fn get(self) -> u8 {
        match self {
            Self::One => 1,
            Self::Two => 2,
            Self::Four => 4,
        }
    }
}

/// @brief A kind of change, and how wide it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Stage {
    /// @brief Inverts so many bits in a row, from each bit on. The most significant
    /// bit of a byte is its first one, and the last ones are followed by those of
    /// the next byte.
    FlipBits(Span),
    /// @brief Inverts so many whole bytes in a row, from each byte on.
    FlipBytes(Span),
    /// @brief Adds to an integer of so many bytes, and subtracts from it, every
    /// number up to [`WalkConfig::max_delta`]. In both orders of its bytes, if it
    /// has more than one.
    Add(Span),
    /// @brief Writes chosen values of so many bytes: the ends of the types, sizes
    /// that are powers of two, limits that are powers of ten, and what is one step
    /// from the ends of a narrower type. In both orders of their bytes. A value that
    /// is the same as another one in the other order is there once.
    Set(Span),
    /// @brief Writes each token over each place in which it fits.
    OverwriteTokens,
    /// @brief Inserts each token at each place, also at the end, if the input can
    /// grow as much.
    InsertTokens,
}

impl Stage {
    /// @brief Every stage, in the order that [`Repeats::Skip`] supposes.
    pub const ALL: [Self; 14] = [
        Self::FlipBits(Span::One),
        Self::FlipBits(Span::Two),
        Self::FlipBits(Span::Four),
        Self::FlipBytes(Span::One),
        Self::FlipBytes(Span::Two),
        Self::FlipBytes(Span::Four),
        Self::Add(Span::One),
        Self::Add(Span::Two),
        Self::Add(Span::Four),
        Self::Set(Span::One),
        Self::Set(Span::Two),
        Self::Set(Span::Four),
        Self::OverwriteTokens,
        Self::InsertTokens,
    ];

    /// @brief Counts the changes of the stage.
    ///
    /// @param len Length of the input.
    ///
    /// @param dictionary The tokens. Only the last two stages look at it.
    ///
    /// @param config The bounds.
    ///
    /// @return How many changes a [`Walk`] gives with [`Repeats::Keep`]. With
    /// [`Repeats::Skip`] it is how many it gives and leaves out together, so it
    /// never gives more. A number that does not fit is the largest one.
    #[must_use]
    pub fn count(self, len: u32, dictionary: &Dictionary, config: WalkConfig) -> u64 {
        if matches!(self, Self::OverwriteTokens) {
            let places = |token: u32| u64::from(len.saturating_sub(token)).saturating_add(1);
            return dictionary
                .fitting(len)
                .iter()
                .map(|token| places(token.len().get()))
                .fold(0, u64::saturating_add);
        }
        // Every place has the same number of changes.
        self.places(len)
            .saturating_mul(self.choices(0, len, dictionary, config))
    }

    /// @brief Counts the places at which a change can start.
    ///
    /// @param len Length of the input.
    ///
    /// @return How many there are.
    fn places(self, len: u32) -> u64 {
        let len = u64::from(len);
        let starts = |units: u64, span: Span| {
            let last = units.checked_sub(span.get().into());
            last.map_or(0, |last| last.saturating_add(1))
        };
        match self {
            Self::FlipBits(span) => starts(len.saturating_mul(8), span),
            Self::FlipBytes(span) | Self::Add(span) | Self::Set(span) => starts(len, span),
            Self::OverwriteTokens => len,
            Self::InsertTokens => len.saturating_add(1),
        }
    }

    /// @brief Counts the changes that start at a place.
    ///
    /// @param place The place.
    ///
    /// @param len Length of the input.
    ///
    /// @param dictionary The tokens.
    ///
    /// @param config The bounds.
    ///
    /// @return How many there are.
    fn choices(self, place: u64, len: u32, dictionary: &Dictionary, config: WalkConfig) -> u64 {
        let tokens = |room| u64::try_from(dictionary.fitting(room).len()).unwrap_or(u64::MAX);
        match self {
            Self::FlipBits(_) | Self::FlipBytes(_) => 1,
            Self::Add(span) => {
                let orders = if matches!(span, Span::One) { 2 } else { 4 };
                u64::from(config.delta()).saturating_mul(orders)
            }
            Self::Set(span) => values::count(span),
            Self::OverwriteTokens => {
                let place = u32::try_from(place).unwrap_or(u32::MAX);
                tokens(len.saturating_sub(place))
            }
            Self::InsertTokens => tokens(config.max_len.saturating_sub(len)),
        }
    }
}

/// @brief What a walk does with a change that an earlier stage already gave.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Repeats {
    /// @brief Leaves it out, if it can be known from the bytes that change. The
    /// documentation of the [module](self) says which ones can.
    #[default]
    Skip,
    /// @brief Gives it like any other. It is for whoever does not run the earlier
    /// stages.
    Keep,
}

/// @brief Bounds of a walk.
///
/// @example
///
/// ```
/// use splicefuzz_mutators::walk::{Repeats, WalkConfig};
///
/// let config = WalkConfig { repeats: Repeats::Keep, ..WalkConfig::default() };
/// assert_eq!(config.max_delta.get(), 35);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WalkConfig {
    /// @brief Longest input that an insertion gives. 1 MiB by default.
    pub max_len: u32,
    /// @brief Largest number that [`Stage::Add`] adds or subtracts. 35 by default,
    /// as in AFL. More than 127 counts as 127.
    pub max_delta: NonZeroU8,
    /// @brief What is done with repeated changes. They are skipped by default.
    pub repeats: Repeats,
}

impl WalkConfig {
    /// @brief Gives the largest number that is added.
    ///
    /// @return A number from 1 to 127.
    fn delta(self) -> u8 {
        self.max_delta.get().min(i8::MAX.unsigned_abs())
    }
}

impl Default for WalkConfig {
    /// @brief The bounds of the stages of AFL.
    ///
    /// @return The values given for each field.
    fn default() -> Self {
        Self {
            max_len: 1 << 20,
            max_delta: NonZeroU8::MIN.saturating_add(34),
            repeats: Repeats::default(),
        }
    }
}

/// @brief One change, as operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    /// @brief The operations, and copies of the first one after them.
    ops: [MutationOp; 4],
    /// @brief How many of them are part of the change.
    len: usize,
}

impl Change {
    /// @brief Makes a change of one operation.
    ///
    /// @param op The operation.
    ///
    /// @return The change.
    fn one(op: &MutationOp) -> Self {
        Self {
            ops: core::array::from_fn(|_| op.clone()),
            len: 1,
        }
    }

    /// @brief Makes a change that inverts bits of up to four bytes in a row.
    ///
    /// @param offset The first byte.
    ///
    /// @param masks The bits of each one. Those after the first zero are not used.
    ///
    /// @return The change, or `None` if there is no bit or a byte has an offset of
    /// more than 32 bits.
    fn flips(offset: u32, masks: [u8; 4]) -> Option<Self> {
        let mut ops = offset..=u32::MAX;
        let mut ops = masks
            .into_iter()
            .map_while(NonZeroU8::new)
            .map_while(|mask| {
                Some(MutationOp::XorByte {
                    offset: ops.next()?,
                    mask,
                })
            });
        let mut change = Self::one(&ops.next()?);
        for (to, op) in change.ops.iter_mut().skip(1).zip(ops) {
            *to = op;
            change.len = change.len.saturating_add(1);
        }
        Some(change)
    }

    /// @brief Gives the operations.
    ///
    /// @return From one to four, to be applied in order.
    #[must_use]
    pub fn ops(&self) -> &[MutationOp] {
        self.ops.get(..self.len).unwrap_or_default()
    }
}

/// @brief Where a walk is, for whoever cannot keep the [`Walk`] because it borrows
/// the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct Cursor {
    /// @brief Where the next change starts.
    pub(crate) place: u64,
    /// @brief The number of the next change among those of its place.
    pub(crate) choice: u64,
}

/// @brief Gives every change of a stage to an input, from its start to its end.
///
/// Each change is for the input as it was given, and not for what the one before it
/// left. Bytes past an offset of 32 bits are not reached.
#[derive(Debug, Clone)]
pub struct Walk<'a> {
    /// @brief What is done.
    stage: Stage,
    /// @brief The input.
    input: &'a [u8],
    /// @brief Its length.
    len: u32,
    /// @brief The tokens.
    dictionary: &'a Dictionary,
    /// @brief The bounds.
    config: WalkConfig,
    /// @brief The next change.
    at: Cursor,
    /// @brief How many changes were left out.
    skipped: u64,
}

impl<'a> Walk<'a> {
    /// @brief Starts a walk.
    ///
    /// @param stage What is done.
    ///
    /// @param input The input.
    ///
    /// @param dictionary The tokens. Only the last two stages look at it.
    ///
    /// @param config The bounds.
    ///
    /// @return The changes. Nothing was computed yet.
    #[must_use]
    pub fn new(
        stage: Stage,
        input: &'a [u8],
        dictionary: &'a Dictionary,
        config: WalkConfig,
    ) -> Self {
        Self {
            stage,
            input,
            len: u32::try_from(input.len()).unwrap_or(u32::MAX),
            dictionary,
            config,
            at: Cursor::default(),
            skipped: 0,
        }
    }

    /// @brief Goes to where another walk was, with the same input and parameters.
    ///
    /// @param cursor What [`Walk::cursor`] gave there.
    ///
    /// @return The walk. What it left out is counted from here on.
    pub(crate) const fn resumed_at(self, cursor: Cursor) -> Self {
        Self { at: cursor, ..self }
    }

    /// @brief Says where the walk is.
    ///
    /// @return The place, for [`Walk::resumed_at`].
    pub(crate) const fn cursor(&self) -> Cursor {
        self.at
    }

    /// @brief Counts the changes that were left out so far.
    ///
    /// @return How many there were. It is 0 with [`Repeats::Keep`].
    #[must_use]
    pub const fn skipped(&self) -> u64 {
        self.skipped
    }

    /// @brief Moves to the next change.
    ///
    /// @return Its place and its number there, or `None` after the last one.
    fn step(&mut self) -> Option<(u64, u64)> {
        while self.at.place < self.stage.places(self.len) {
            let choices = self
                .stage
                .choices(self.at.place, self.len, self.dictionary, self.config);
            if self.at.choice < choices {
                let step = (self.at.place, self.at.choice);
                self.at.choice = self.at.choice.saturating_add(1);
                return Some(step);
            }
            if choices == 0 {
                // A later place has no more room, so there is none there either.
                self.at.place = u64::MAX;
                return None;
            }
            self.at.place = self.at.place.saturating_add(1);
            self.at.choice = 0;
        }
        None
    }

    /// @brief Makes a change.
    ///
    /// @param place Its place.
    ///
    /// @param choice Its number there.
    ///
    /// @return The change. It is never `None` for what [`Walk::step`] gives.
    fn change(&self, place: u64, choice: u64) -> Option<Change> {
        if let Stage::FlipBits(span) = self.stage {
            return flipped_bits(place, span);
        }
        let offset = u32::try_from(place).ok()?;
        let token = |tokens: &[_]| tokens.get(usize::try_from(choice).ok()?).cloned();
        Some(Change::one(&match self.stage {
            Stage::FlipBits(_) => return None,
            Stage::FlipBytes(span) => {
                let mask = |at: u8| if at < span.get() { u8::MAX } else { 0 };
                return Change::flips(offset, [0, 1, 2, 3].map(mask));
            }
            Stage::Add(span) => {
                let (layout, delta) = self.sum(span, choice)?;
                MutationOp::AddInteger {
                    offset,
                    layout,
                    delta,
                }
            }
            Stage::Set(span) => MutationOp::SetInteger {
                offset,
                value: values::nth(span, choice)?,
            },
            Stage::OverwriteTokens => MutationOp::OverwriteBytes {
                offset,
                bytes: token(self.dictionary.fitting(self.len.checked_sub(offset)?))?,
            },
            Stage::InsertTokens => MutationOp::InsertBytes {
                offset,
                bytes: token(self.dictionary.tokens())?,
            },
        }))
    }

    /// @brief Gives the parameters of a sum.
    ///
    /// @param span The width of the integer.
    ///
    /// @param choice The number of the sum.
    ///
    /// @return The layout and what is added: 1, -1, 2, -2 and so on, first with the
    /// least significant byte first.
    fn sum(&self, span: Span, choice: u64) -> Option<(IntegerLayout, NonZeroI8)> {
        let sums = u64::from(self.config.delta()).checked_mul(2)?;
        let (swapped, sum) = (choice >= sums, choice.checked_rem(sums)?);
        let layout = match (span, swapped) {
            (Span::One, _) => IntegerLayout::U8,
            (Span::Two, false) => IntegerLayout::U16Le,
            (Span::Two, true) => IntegerLayout::U16Be,
            (Span::Four, false) => IntegerLayout::U32Le,
            (Span::Four, true) => IntegerLayout::U32Be,
        };
        let magnitude = i8::try_from(sum >> 1).ok()?.checked_add(1)?;
        let delta = if sum & 1 == 0 {
            magnitude
        } else {
            magnitude.checked_neg()?
        };
        Some((layout, NonZeroI8::new(delta)?))
    }

    /// @brief Tells whether an earlier stage already gave what a change gives.
    ///
    /// @param change The change.
    ///
    /// @return Whether it is known that it did.
    fn is_repeated(&self, change: &Change) -> bool {
        let earlier = Earlier {
            max_delta: self.config.delta(),
        };
        match change.ops() {
            [
                MutationOp::AddInteger {
                    offset,
                    layout,
                    delta,
                },
            ] => earlier.gave_sum(self.input, *offset, *layout, *delta),
            [MutationOp::SetInteger { offset, value }] => match *value {
                IntegerValue::U8(value) => {
                    earlier.gave(self.input, *offset, &value.to_le_bytes(), Some(Span::One))
                }
                IntegerValue::U16Le(value) => {
                    earlier.gave(self.input, *offset, &value.to_le_bytes(), Some(Span::Two))
                }
                IntegerValue::U16Be(value) => {
                    earlier.gave(self.input, *offset, &value.to_be_bytes(), Some(Span::Two))
                }
                IntegerValue::U32Le(value) => {
                    earlier.gave(self.input, *offset, &value.to_le_bytes(), Some(Span::Four))
                }
                IntegerValue::U32Be(value) => {
                    earlier.gave(self.input, *offset, &value.to_be_bytes(), Some(Span::Four))
                }
            },
            [MutationOp::OverwriteBytes { offset, bytes }] => {
                earlier.gave(self.input, *offset, bytes.as_slice(), None)
            }
            _ => false,
        }
    }
}

impl Iterator for Walk<'_> {
    type Item = Change;

    /// @brief Gives the next change.
    ///
    /// @return The change, or `None` after the last one.
    fn next(&mut self) -> Option<Change> {
        loop {
            let (place, choice) = self.step()?;
            let change = self.change(place, choice);
            debug_assert!(
                change.is_some(),
                "a walk counted a change that is not there"
            );
            let change = change?;
            if self.config.repeats == Repeats::Keep || !self.is_repeated(&change) {
                return Some(change);
            }
            self.skipped = self.skipped.saturating_add(1);
        }
    }
}

impl FusedIterator for Walk<'_> {}

/// @brief Makes the change that inverts bits in a row.
///
/// @param place The first bit, counted from the most significant one of the first
/// byte.
///
/// @param span How many.
///
/// @return The change, or `None` if the byte has an offset of more than 32 bits.
fn flipped_bits(place: u64, span: Span) -> Option<Change> {
    let offset = u32::try_from(place >> 3).ok()?;
    let first = u32::try_from(place & 7).ok()?;
    if span == Span::One {
        let bit = Bit::new(u8::try_from(7_u32.checked_sub(first)?).ok()?)?;
        return Some(Change::one(&MutationOp::FlipBit { offset, bit }));
    }
    // The run at the start of two bytes, moved to its place. It can lie in the
    // first one, in both, but never only in the second one.
    let run = u16::MAX.checked_shl(16_u32.checked_sub(span.get().into())?)?;
    let [one, other] = run.checked_shr(first)?.to_be_bytes();
    Change::flips(offset, [one, other, 0, 0])
}
