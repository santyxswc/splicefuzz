/*
 * @file repeats.rs
 * @brief Tells whether an earlier stage of a walk already gave a change.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.5.0
 * @copyright Apache-2.0
 */

//! @brief Tells whether an earlier stage of a walk already gave a change.
//!
//! Only the bytes that change are looked at, at most four, so the answer costs far
//! less than an execution.

use core::num::NonZeroI8;

use splicefuzz_core::mutation::IntegerLayout;

use super::{Span, values};

/// @brief What the stages before one gave. The ones of flips always come before.
pub struct Earlier {
    /// @brief The largest number that was added.
    pub max_delta: u8,
}

impl Earlier {
    /// @brief Judges a sum.
    ///
    /// @param input The input.
    ///
    /// @param offset First byte of the integer.
    ///
    /// @param layout How it is read.
    ///
    /// @param delta What is added.
    ///
    /// @return Whether the result was given before.
    pub fn gave_sum(
        &self,
        input: &[u8],
        offset: u32,
        layout: IntegerLayout,
        delta: NonZeroI8,
    ) -> bool {
        let Some(old) = window(input, offset, layout.width()) else {
            return false;
        };
        let swapped = matches!(layout, IntegerLayout::U16Be | IntegerLayout::U32Be);
        let mut new = [0; 4];
        let to = new.iter_mut();
        let sum = |number: u32| number.wrapping_add_signed(delta.get().into());
        if swapped {
            let unused = 4_usize.saturating_sub(old.len());
            copy(
                to,
                sum(number(old.iter())).to_be_bytes().iter().skip(unused),
            );
        } else {
            copy(to, sum(number(old.iter().rev())).to_le_bytes().iter());
        }
        let new = new.get(..old.len()).unwrap_or_default();
        // Of the sums of its own width, only the ones in the other order were
        // given before those with the most significant byte first.
        let whole = old.len();
        is_flip(old, new)
            || inside(old, new, |width, old, new| {
                let own = width == whole;
                let little = !own || swapped;
                (little && self.is_sum(old.iter().rev(), new.iter().rev()))
                    || (!own && self.is_sum(old.iter(), new.iter()))
            })
    }

    /// @brief Judges bytes that are written over the input.
    ///
    /// @param input The input.
    ///
    /// @param offset First byte that is replaced.
    ///
    /// @param new The bytes.
    ///
    /// @param own The width of the values of the stage itself, or `None` if it comes
    /// after all of them. No value of the stage itself is a repeated one.
    ///
    /// @return Whether the result was given before, or is the input.
    pub fn gave(&self, input: &[u8], offset: u32, new: &[u8], own: Option<Span>) -> bool {
        let width = u32::try_from(new.len()).unwrap_or(u32::MAX);
        let Some(old) = window(input, offset, width) else {
            return false;
        };
        old == new
            || is_flip(old, new)
            || inside(old, new, |width, old, new| {
                self.is_sum(old.iter().rev(), new.iter().rev())
                    || self.is_sum(old.iter(), new.iter())
                    || (own.is_none_or(|own| width < own.get().into()) && values::has(new))
            })
    }

    /// @brief Tells whether an integer is another one after a small sum.
    ///
    /// @param old Its bytes, the most significant first.
    ///
    /// @param new The ones of the other one.
    ///
    /// @return Whether the difference, in that width, is not larger than the
    /// largest number that is added.
    fn is_sum<'a>(
        &self,
        old: impl ExactSizeIterator<Item = &'a u8>,
        new: impl Iterator<Item = &'a u8>,
    ) -> bool {
        let unused = 4_usize.saturating_sub(old.len()).saturating_mul(8);
        let mask = u32::MAX.wrapping_shr(unused.try_into().unwrap_or(0));
        let (old, new) = (number(old), number(new));
        let up = new.wrapping_sub(old) & mask;
        let down = old.wrapping_sub(new) & mask;
        up.min(down) <= self.max_delta.into()
    }
}

/// @brief Reads an integer of at most four bytes.
///
/// @param bytes Its bytes, the most significant first.
///
/// @return The integer.
fn number<'a>(bytes: impl Iterator<Item = &'a u8>) -> u32 {
    bytes.fold(0, |number, byte| number.wrapping_shl(8) | u32::from(*byte))
}

/// @brief Copies bytes until one of the two ends.
///
/// @param to Where they go.
///
/// @param from Where they are.
fn copy<'a>(to: impl Iterator<Item = &'a mut u8>, from: impl Iterator<Item = &'a u8>) {
    for (to, from) in to.zip(from) {
        *to = *from;
    }
}

/// @brief Borrows the bytes that a change replaces.
///
/// @param input The input.
///
/// @param offset The first one.
///
/// @param width How many.
///
/// @return The bytes, or `None` if they are not in the input.
fn window(input: &[u8], offset: u32, width: u32) -> Option<&[u8]> {
    let from = input.get(usize::try_from(offset).ok()?..)?;
    from.get(..usize::try_from(width).ok()?)
}

/// @brief Tells whether a stage of flips gives a change.
///
/// @param old The bytes before it.
///
/// @param new The bytes after it, as many.
///
/// @return Whether one, two or four bits in a row change, or as many whole bytes.
/// It is `false` for more than four bytes.
fn is_flip(old: &[u8], new: &[u8]) -> bool {
    if old.len() > 4 {
        return false;
    }
    let changed = number(old.iter()) ^ number(new.iter());
    let after = changed.trailing_zeros();
    match changed.wrapping_shr(after) {
        0b1 | 0b11 | 0b1111 => true,
        0xff | 0xffff | 0xffff_ffff => after.is_multiple_of(8),
        _ => false,
    }
}

/// @brief Looks at every place of one, two or four bytes that has all of a change.
///
/// @param old The bytes before it.
///
/// @param new The bytes after it, as many.
///
/// @param is_given Is asked for each place, with its width and its bytes before and
/// after the change.
///
/// @return Whether it said yes for one. It is not asked about more than four bytes.
fn inside(old: &[u8], new: &[u8], is_given: impl Fn(usize, &[u8], &[u8]) -> bool) -> bool {
    if old.len() > 4 {
        return false;
    }
    [1_usize, 2, 4].into_iter().any(|width| {
        let places = old.windows(width).zip(new.windows(width));
        places.enumerate().any(|(start, (part, changed))| {
            let end = start.saturating_add(width);
            let same =
                |range: core::ops::RangeFrom<usize>| old.get(range.clone()) == new.get(range);
            old.get(..start) == new.get(..start) && same(end..) && is_given(width, part, changed)
        })
    })
}
