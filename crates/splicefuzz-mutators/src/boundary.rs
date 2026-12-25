/*
 * @file boundary.rs
 * @brief Draws integers at which programs tend to change their behavior.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

//! @brief Draws integers at which programs tend to change their behavior.
//!
//! A uniform number of 32 bits almost never is one where a check goes the other
//! way. These do more often, and each group has its reason:
//!
//! * **Ends of the types.** Zero is an empty length and a divisor. One is the
//!   smallest length that is not empty. Minus one is the usual mark of an error
//!   and the largest unsigned number. The largest and the smallest signed
//!   numbers are where a sum or a change of sign overflows.
//! * **Powers of two and their neighbors.** Sizes of buffers, pages and fields
//!   are powers of two, and the mistakes are one below and one above: `<` for
//!   `<=`, or no room for a terminator. The ends of every narrower type are among
//!   them, and with the sign changed so are the negative ones.
//! * **Powers of ten.** Limits that a person wrote are round in decimal, and so
//!   are the places where a number needs one more digit.
//!
//! They are computed and not listed, so the groups are complete for each width.

use core::num::NonZeroU32;

use splicefuzz_core::rng::Rng;

use crate::number;

/// @brief How many groups of values there are.
const GROUPS: NonZeroU32 = number(4);

/// @brief How many values the first group has.
const ENDS: NonZeroU32 = number(5);

/// @brief A number, the one below and the one above.
const NEIGHBORS: NonZeroU32 = number(3);

/// @brief A number and its negative.
const SIGNS: NonZeroU32 = number(2);

/// @brief Draws a boundary value.
///
/// Powers of two get half of the draws, because their group is the largest.
///
/// @param rng The generator.
///
/// @param max The largest unsigned number of the width: 2^8 - 1, 2^16 - 1 or
/// 2^32 - 1.
///
/// @return A number up to `max`. A negative one is its two's complement in that
/// width.
pub fn draw(rng: &mut Rng, max: NonZeroU32) -> u32 {
    let signed_max = max.get() >> 1;
    let value = match rng.below_u32(GROUPS) {
        0 => match rng.below_u32(ENDS) {
            0 => 0,
            1 => 1,
            2 => max.get(),
            3 => signed_max,
            _ => signed_max.wrapping_add(1),
        },
        1 => {
            // From ten to the largest that fits: 100, 10^4 or 10^9.
            let exponents = NonZeroU32::new(max.ilog10()).unwrap_or(NonZeroU32::MIN);
            10_u32.wrapping_pow(rng.below_u32(exponents).wrapping_add(1))
        }
        _ => {
            let exponents = NonZeroU32::MIN.saturating_add(max.ilog2());
            let power = 1_u32.wrapping_shl(rng.below_u32(exponents));
            let value = power.wrapping_add(rng.below_u32(NEIGHBORS)).wrapping_sub(1);
            if rng.below_u32(SIGNS) == 0 {
                value
            } else {
                value.wrapping_neg()
            }
        }
    };
    value & max.get()
}
