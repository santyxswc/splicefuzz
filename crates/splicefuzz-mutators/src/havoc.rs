/*
 * @file havoc.rs
 * @brief The mutator that stacks random operations.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

//! @brief The mutator that stacks random operations.
//!
//! The idea of stacking a random power of two of simple changes, and the name,
//! come from `afl-fuzz` (M. Zalewski, "Technical 'whitepaper' for afl-fuzz").
//! The operations, their weights and the values are of this project.

use alloc::vec::Vec;
use core::num::{NonZeroI8, NonZeroU8, NonZeroU32};

use splicefuzz_core::dictionary::Dictionary;
use splicefuzz_core::mutation::{
    Bit, CarriedBytes, IntegerLayout, IntegerValue, MutationOp, apply,
};
use splicefuzz_core::rng::Rng;
use splicefuzz_engine::{BlockSizes, Mutator};

use crate::{boundary, number};

/// @brief Bounds of what [`Havoc`] does.
///
/// @example
///
/// ```
/// use splicefuzz_mutators::HavocConfig;
///
/// let config = HavocConfig { max_len: 4096, ..HavocConfig::default() };
/// assert_eq!(config.max_stack.get(), 64);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HavocConfig {
    /// @brief Longest input that is produced. 1 MiB by default.
    ///
    /// With 0 no operation is performed. An input that is already longer is
    /// mutated and does not grow.
    pub max_len: u32,
    /// @brief Largest block that one operation removes, inserts or overwrites.
    /// 4096 bytes by default.
    pub max_block: NonZeroU32,
    /// @brief Most operations of one call. 64 by default. One that is not a
    /// power of two counts as the power below it.
    pub max_stack: NonZeroU32,
    /// @brief How long the blocks are, up to `max_block`. [`BlockSizes::Small`] by
    /// default.
    pub blocks: BlockSizes,
}

impl Default for HavocConfig {
    /// @brief Bounds for targets that read files of ordinary size.
    ///
    /// @return The values given for each field.
    fn default() -> Self {
        Self {
            max_len: 1 << 20,
            max_block: number(4096),
            max_stack: number(64),
            blocks: BlockSizes::default(),
        }
    }
}

/// @brief Performs a random number of random operations, one after another.
///
/// The number is a power of two up to [`HavocConfig::max_stack`], all with the
/// same probability. So half of the calls stay close to the original input and
/// the other half go far from it.
///
/// Each operation is chosen among those that are possible for the input as it
/// is at that moment. An empty input can only grow, one at the maximum length
/// cannot grow, and none becomes empty.
///
/// With a dictionary two more operations are possible: writing a random token
/// over a random place, and inserting one. Without it, or with one that has no
/// token, every draw is the same as before there were dictionaries.
///
/// @note The same generator and input give the same result in one version of
/// the crate. Another version can have other operations or weights. What it
/// produced can still be rebuilt, from the operations and not from the seed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Havoc {
    /// @brief The bounds.
    config: HavocConfig,
    /// @brief The words that it can write, if there are some.
    dictionary: Option<Dictionary>,
}

/// @brief What an operation does, before its parameters are drawn.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// @brief [`MutationOp::FlipBit`].
    FlipBit,
    /// @brief [`MutationOp::XorByte`].
    XorByte,
    /// @brief [`MutationOp::SetByte`].
    SetByte,
    /// @brief [`MutationOp::AddInteger`].
    AddInteger,
    /// @brief [`MutationOp::SetInteger`].
    SetInteger,
    /// @brief [`MutationOp::Delete`].
    Delete,
    /// @brief [`MutationOp::InsertCopy`].
    InsertCopy,
    /// @brief [`MutationOp::InsertRun`].
    InsertRun,
    /// @brief [`MutationOp::OverwriteCopy`].
    OverwriteCopy,
    /// @brief [`MutationOp::OverwriteRun`].
    OverwriteRun,
    /// @brief [`MutationOp::OverwriteBytes`] with a token.
    OverwriteToken,
    /// @brief [`MutationOp::InsertBytes`] with a token.
    InsertToken,
}

/// @brief How often each operation is chosen, relative to the others that are
/// possible.
///
/// * Changes of one byte or one integer have 14 of 20. They keep the structure
///   of the input, and most of what a parser checks is that small. Among them,
///   integers get more because they carry lengths and counts.
/// * Removing weighs as much as the two ways of inserting together, so a stack
///   makes an input neither longer nor shorter on average, away from the limits.
/// * Runs of one byte get the least: they erase what was there.
/// * The two of a dictionary have 4 more together, one operation of six. They are
///   the last ones and are not possible without tokens, so they change nothing
///   for who has none.
///
/// No measurement stands behind the numbers yet.
const WEIGHTS: [(Kind, u32); 12] = [
    (Kind::FlipBit, 3),
    (Kind::XorByte, 2),
    (Kind::SetByte, 1),
    (Kind::AddInteger, 4),
    (Kind::SetInteger, 4),
    (Kind::Delete, 2),
    (Kind::InsertCopy, 1),
    (Kind::InsertRun, 1),
    (Kind::OverwriteCopy, 1),
    (Kind::OverwriteRun, 1),
    (Kind::OverwriteToken, 2),
    (Kind::InsertToken, 2),
];

/// @brief The longest block of each tier of [`BlockSizes::Small`], and how often the
/// tier is chosen. The last tier goes up to [`HavocConfig::max_block`].
///
/// The idea of tiers with ends near 32 and 128 bytes, and that small blocks come
/// first, is of `afl-fuzz` (M. Zalewski, the limits that its `config.h` documents).
/// The weights are of this project. One block of 16 can have any length, so that
/// a target that needs a long input still gets one.
///
/// With the default largest block, the mean of a block is 61 bytes. It is 787 with
/// [`BlockSizes::Even`].
const TIERS: [(u32, u32); 3] = [(31, 12), (127, 3), (u32::MAX, 1)];

/// @brief Largest number that is added to an integer or subtracted from it.
///
/// Mistakes at a limit are a few units wide. Larger distances are reached by the
/// boundary values, and by several operations on the same place.
const MAX_DELTA: NonZeroU32 = number(32);

/// @brief The layouts that a boundary value can be written in.
const WRITTEN_LAYOUTS: usize = 5;

impl Havoc {
    /// @brief Creates the mutator.
    ///
    /// @param config Its bounds.
    ///
    /// @return The mutator. It keeps nothing from one call to the next.
    #[must_use]
    pub const fn new(config: HavocConfig) -> Self {
        Self {
            config,
            dictionary: None,
        }
    }

    /// @brief Creates the mutator with words to write.
    ///
    /// @param config Its bounds.
    ///
    /// @param dictionary The words.
    ///
    /// @return The mutator.
    ///
    /// @example
    ///
    /// ```
    /// use splicefuzz_core::dictionary::{DictionaryLimits, parse};
    /// use splicefuzz_core::rng::Rng;
    /// use splicefuzz_engine::Mutator as _;
    /// use splicefuzz_mutators::{Havoc, HavocConfig};
    ///
    /// let dictionary = parse(b"\"Content-Length\"", 0, &DictionaryLimits::default())?;
    /// let mut havoc = Havoc::with_dictionary(HavocConfig::default(), dictionary);
    /// let mut rng = Rng::from_seed(1);
    /// let found = (0..100).any(|_| {
    ///     let mut input = b"GET /".to_vec();
    ///     havoc.mutate(&mut input, &mut rng, &mut Vec::new());
    ///     input.windows(14).any(|bytes| bytes == b"Content-Length")
    /// });
    /// assert!(found);
    /// # Ok::<(), splicefuzz_core::dictionary::DictionaryError>(())
    /// ```
    #[must_use]
    pub const fn with_dictionary(config: HavocConfig, dictionary: Dictionary) -> Self {
        Self {
            config,
            dictionary: Some(dictionary),
        }
    }

    /// @brief Changes the words, from the next call on.
    ///
    /// @param dictionary All of them.
    pub fn set_dictionary(&mut self, dictionary: Dictionary) {
        self.dictionary = Some(dictionary);
    }

    /// @brief Gives the tokens that fit somewhere.
    ///
    /// @param len How many bytes there are for one.
    ///
    /// @return The tokens. There are none without a dictionary.
    fn tokens(&self, len: u32) -> &[CarriedBytes] {
        let dictionary = self.dictionary.as_ref();
        dictionary.map_or(&[], |dictionary| dictionary.fitting(len))
    }

    /// @brief Tells whether an operation is possible.
    ///
    /// @param kind The operation.
    ///
    /// @param len Length of the input.
    ///
    /// @return Whether there are parameters with which it is accepted.
    fn is_possible(&self, kind: Kind, len: u32) -> bool {
        match kind {
            Kind::FlipBit
            | Kind::XorByte
            | Kind::SetByte
            | Kind::AddInteger
            | Kind::SetInteger
            | Kind::OverwriteRun => len > 0,
            // One byte stays, and a copy needs another place to come from.
            Kind::Delete | Kind::OverwriteCopy => len > 1,
            Kind::InsertCopy => len > 0 && len < self.config.max_len,
            Kind::InsertRun => len < self.config.max_len,
            Kind::OverwriteToken => !self.tokens(len).is_empty(),
            Kind::InsertToken => !self
                .tokens(self.config.max_len.saturating_sub(len))
                .is_empty(),
        }
    }

    /// @brief Chooses an operation by its weight.
    ///
    /// @param rng The generator.
    ///
    /// @param len Length of the input.
    ///
    /// @return The operation, or `None` if none is possible.
    fn choose(&self, rng: &mut Rng, len: u32) -> Option<Kind> {
        let possible = || {
            WEIGHTS
                .into_iter()
                .filter(|(kind, _)| self.is_possible(*kind, len))
        };
        let total = possible().map(|(_, weight)| weight).sum();
        let mut left = rng.below_u32(NonZeroU32::new(total)?);
        possible()
            .find(|(_, weight)| match left.checked_sub(*weight) {
                Some(rest) => {
                    left = rest;
                    false
                }
                None => true,
            })
            .map(|(kind, _)| kind)
    }

    /// @brief Draws an operation with its parameters.
    ///
    /// @param rng The generator.
    ///
    /// @param input The input. Bytes past an offset of 32 bits are not reached.
    ///
    /// @return An operation that `apply` accepts for this input, or `None` if
    /// none is possible.
    fn draw(&self, rng: &mut Rng, input: &[u8]) -> Option<MutationOp> {
        let len = u32::try_from(input.len()).unwrap_or(u32::MAX);
        let kind = self.choose(rng, len)?;
        Some(match kind {
            Kind::FlipBit => MutationOp::FlipBit {
                offset: position(rng, len, 1)?,
                bit: Bit::new(low_byte(rng.below_u32(number(8))))?,
            },
            Kind::XorByte => MutationOp::XorByte {
                offset: position(rng, len, 1)?,
                mask: NonZeroU8::MIN.saturating_add(low_byte(rng.below_u32(number(255)))),
            },
            Kind::SetByte => MutationOp::SetByte {
                offset: position(rng, len, 1)?,
                value: byte(rng),
            },
            Kind::AddInteger => {
                let layout = layout(rng, len, IntegerLayout::ALL.len())?;
                MutationOp::AddInteger {
                    offset: position(rng, len, layout.width())?,
                    layout,
                    delta: delta(rng)?,
                }
            }
            Kind::SetInteger => {
                let layout = layout(rng, len, WRITTEN_LAYOUTS)?;
                MutationOp::SetInteger {
                    offset: position(rng, len, layout.width())?,
                    value: boundary_value(rng, layout)?,
                }
            }
            Kind::Delete => {
                let block = self.block(rng, len.checked_sub(1)?)?;
                MutationOp::Delete {
                    offset: position(rng, len, block.get())?,
                    len: block,
                }
            }
            Kind::InsertCopy => {
                let room = self.config.max_len.checked_sub(len)?;
                let block = self.block(rng, room.min(len))?;
                MutationOp::InsertCopy {
                    offset: position(rng, len, 0)?,
                    source: position(rng, len, block.get())?,
                    len: block,
                }
            }
            Kind::InsertRun => MutationOp::InsertRun {
                offset: position(rng, len, 0)?,
                len: self.block(rng, self.config.max_len.checked_sub(len)?)?,
                value: filler(rng, input),
            },
            Kind::OverwriteCopy => {
                let block = self.block(rng, len.checked_sub(1)?)?;
                let offset = position(rng, len, block.get())?;
                // One place fewer, and those from the target on move up by one:
                // copying a range over itself would do nothing.
                let source = position(rng, len.checked_sub(1)?, block.get())?;
                MutationOp::OverwriteCopy {
                    offset,
                    source: source.checked_add(u32::from(source >= offset))?,
                    len: block,
                }
            }
            Kind::OverwriteRun => {
                let block = self.block(rng, len)?;
                MutationOp::OverwriteRun {
                    offset: position(rng, len, block.get())?,
                    len: block,
                    value: filler(rng, input),
                }
            }
            Kind::OverwriteToken => {
                let bytes = token(rng, self.tokens(len))?;
                MutationOp::OverwriteBytes {
                    offset: position(rng, len, bytes.len().get())?,
                    bytes,
                }
            }
            Kind::InsertToken => MutationOp::InsertBytes {
                bytes: token(rng, self.tokens(self.config.max_len.checked_sub(len)?))?,
                offset: position(rng, len, 0)?,
            },
        })
    }

    /// @brief Draws the length of a block.
    ///
    /// First its number of bits is drawn, and then the length among those of so
    /// many bits. Short blocks are as frequent as long ones, whatever the limit
    /// is. Drawn uniformly, almost every block would be long, and it would
    /// replace most of a small input.
    ///
    /// With [`BlockSizes::Small`] a tier is drawn before, which lowers the limit. If
    /// the limit is in the first tier already, nothing more is drawn, and both
    /// sizes are the same.
    ///
    /// @param rng The generator.
    ///
    /// @param limit Longest block that is possible here.
    ///
    /// @return The length, or `None` if the limit is 0.
    fn block(&self, rng: &mut Rng, limit: u32) -> Option<NonZeroU32> {
        let mut limit = NonZeroU32::new(limit)?.min(self.config.max_block);
        if self.config.blocks == BlockSizes::Small && limit.get() > TIERS[0].0 {
            limit = limit.min(tier(rng));
        }
        let shortest = power_of_two(rng, limit);
        let above = limit.get().checked_sub(shortest.get())?;
        let choices = NonZeroU32::MIN.saturating_add(above).min(shortest);
        Some(shortest.saturating_add(rng.below_u32(choices)))
    }
}

impl Mutator for Havoc {
    /// @brief Performs the operations.
    ///
    /// @param input The input. It is replaced by the new one.
    ///
    /// @param rng Every random decision comes from here. Nothing is drawn if no
    /// operation is possible.
    ///
    /// @param applied Receives the operations.
    ///
    /// @post The number of operations is a power of two, or 0 if the maximum
    /// length is 0.
    fn mutate(&mut self, input: &mut Vec<u8>, rng: &mut Rng, applied: &mut Vec<MutationOp>) {
        if self.config.max_len == 0 {
            return;
        }
        for _ in 0..power_of_two(rng, self.config.max_stack).get() {
            // An operation is always possible here, and `apply` accepts every one
            // that is drawn. If it did not, that would be a bug in this file: a
            // debug build stops, and a release build loses one operation and
            // keeps the promise that the list gives the input.
            let accepted = self
                .draw(rng, input)
                .filter(|op| apply(input, op, self.config.max_len).is_ok());
            debug_assert!(accepted.is_some(), "havoc drew an impossible operation");
            applied.extend(accepted);
        }
    }
}

/// @brief Draws a tier of the lengths of blocks, by its weight.
///
/// @param rng The generator.
///
/// @return The longest block of the tier.
fn tier(rng: &mut Rng) -> NonZeroU32 {
    let total = TIERS.into_iter().map(|(_, weight)| weight).sum();
    let mut left = rng.below_u32(number(total));
    for (longest, weight) in TIERS {
        match left.checked_sub(weight) {
            Some(rest) => left = rest,
            None => return number(longest),
        }
    }
    // The number was below the sum of the weights.
    NonZeroU32::MAX
}

/// @brief Draws a power of two, each with the same probability.
///
/// @param rng The generator.
///
/// @param limit Largest one that is possible.
///
/// @return The power.
fn power_of_two(rng: &mut Rng, limit: NonZeroU32) -> NonZeroU32 {
    let exponents = NonZeroU32::MIN.saturating_add(limit.ilog2());
    number(1_u32.wrapping_shl(rng.below_u32(exponents)))
}

/// @brief Draws where a range starts.
///
/// @param rng The generator.
///
/// @param len Length of the input.
///
/// @param width Length of the range. With 0 it can also start at the end.
///
/// @return The offset, or `None` if the range is longer than the input.
fn position(rng: &mut Rng, len: u32, width: u32) -> Option<u32> {
    let last = len.checked_sub(width)?;
    Some(rng.below_u32(NonZeroU32::MIN.saturating_add(last)))
}

/// @brief Draws a token, each with the same probability.
///
/// @param rng The generator.
///
/// @param tokens The ones that fit.
///
/// @return The token, or `None` if there are none.
fn token(rng: &mut Rng, tokens: &[CarriedBytes]) -> Option<CarriedBytes> {
    let count = tokens.len().try_into().ok()?;
    tokens.get(rng.index(count)).cloned()
}

/// @brief Draws a layout among those that fit in the input.
///
/// @param rng The generator.
///
/// @param len Length of the input.
///
/// @param count How many layouts are considered, from the narrowest on.
///
/// @return The layout, or `None` if the input is empty.
fn layout(rng: &mut Rng, len: u32, count: usize) -> Option<IntegerLayout> {
    let fitting = IntegerLayout::ALL
        .into_iter()
        .take(count)
        .filter(|layout| layout.width() <= len);
    let choices = fitting.clone().count().try_into().ok()?;
    { fitting }.nth(rng.index(choices))
}

/// @brief Draws what is added to an integer.
///
/// @param rng The generator.
///
/// @return A number from -32 to 32 that is not 0. It is never `None`.
fn delta(rng: &mut Rng) -> Option<NonZeroI8> {
    let magnitude = i8::try_from(rng.below_u32(MAX_DELTA))
        .ok()?
        .checked_add(1)?;
    NonZeroI8::new(if rng.below_u32(number(2)) == 0 {
        magnitude
    } else {
        magnitude.wrapping_neg()
    })
}

/// @brief Draws a boundary value in a layout.
///
/// @param rng The generator.
///
/// @param layout The layout.
///
/// @return The value, or `None` if the layout has eight bytes.
fn boundary_value(rng: &mut Rng, layout: IntegerLayout) -> Option<IntegerValue> {
    let mut narrow = || u16::try_from(boundary::draw(rng, number(u16::MAX.into()))).ok();
    Some(match layout {
        IntegerLayout::U8 => {
            IntegerValue::U8(low_byte(boundary::draw(rng, number(u8::MAX.into()))))
        }
        IntegerLayout::U16Le => IntegerValue::U16Le(narrow()?),
        IntegerLayout::U16Be => IntegerValue::U16Be(narrow()?),
        IntegerLayout::U32Le => IntegerValue::U32Le(boundary::draw(rng, NonZeroU32::MAX)),
        IntegerLayout::U32Be => IntegerValue::U32Be(boundary::draw(rng, NonZeroU32::MAX)),
        IntegerLayout::U64Le | IntegerLayout::U64Be => return None,
    })
}

/// @brief Draws the byte of a run.
///
/// Half of the time it is one that the input already has. In a format made of
/// text, that is more likely to be read as part of a token than any other byte.
///
/// @param rng The generator.
///
/// @param input The input.
///
/// @return The byte.
fn filler(rng: &mut Rng, input: &[u8]) -> u8 {
    let existing = input
        .len()
        .try_into()
        .ok()
        .filter(|_| rng.below_u32(number(2)) == 0)
        .and_then(|len| input.get(rng.index(len)));
    match existing {
        Some(byte) => *byte,
        None => byte(rng),
    }
}

/// @brief Draws any byte.
///
/// @param rng The generator.
///
/// @return The byte.
fn byte(rng: &mut Rng) -> u8 {
    low_byte(rng.below_u32(number(256)))
}

/// @brief Takes the least significant byte of a number.
///
/// @param number The number. The callers have it below 256.
///
/// @return The byte.
fn low_byte(number: u32) -> u8 {
    let [byte, ..] = number.to_le_bytes();
    byte
}
