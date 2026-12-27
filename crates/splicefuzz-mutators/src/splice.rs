/*
 * @file splice.rs
 * @brief Joins the start of an input and the end of another one.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.5.0
 * @copyright Apache-2.0
 */

//! @brief Joins the start of an input and the end of another one.
//!
//! The idea and the rule for the place of the cut come from `afl-fuzz` (M.
//! Zalewski, "Technical 'whitepaper' for afl-fuzz").

use core::num::NonZeroU32;

use splicefuzz_core::mutation::{CarriedBytes, MutationOp};
use splicefuzz_core::rng::Rng;

/// @brief Joins the start of an input and the end of a donor.
///
/// Both are cut at the same place, after the first byte in which they differ and
/// not after the last one. So the result has a byte of each that the other does
/// not have, and is equal to neither. Only the length that both have is compared.
///
/// @param input The input, which the operations are for.
///
/// @param donor The other input.
///
/// @param max_len Longest result. It is as long as the donor.
///
/// @param rng Draws the place, each possible one with the same probability.
///
/// @return The operations: removing the end of the input, and inserting the end
/// of the donor. They carry its bytes, so the donor is not needed to do them
/// again. `None` if the two differ in fewer than two places, or the donor is
/// longer than `max_len`. Nothing is drawn then.
///
/// @example
///
/// ```
/// use splicefuzz_core::mutation::apply_all;
/// use splicefuzz_core::rng::Rng;
/// use splicefuzz_mutators::splice;
///
/// let (input, donor) = (b"id=1;kind=a", b"id=2;name=bob");
/// let mut rng = Rng::from_seed(5);
/// let ops = splice(input, donor, 64, &mut rng).ok_or("they are too similar")?;
/// let mut joined = input.to_vec();
/// apply_all(&mut joined, &ops, 64)?;
/// assert!(joined.starts_with(b"id=1") && joined.ends_with(b"=bob"));
/// # Ok::<(), Box<dyn core::error::Error>>(())
/// ```
#[must_use]
pub fn splice(input: &[u8], donor: &[u8], max_len: u32, rng: &mut Rng) -> Option<[MutationOp; 2]> {
    if u32::try_from(donor.len()).ok()? > max_len {
        return None;
    }
    let mut different = input
        .iter()
        .zip(donor)
        .enumerate()
        .filter(|(_, (one, other))| one != other)
        .map(|(at, _)| at);
    let first = different.next()?;
    let last = different.next_back()?;
    let places = u32::try_from(last.checked_sub(first)?).ok()?;
    let after = rng.below_u32(NonZeroU32::new(places)?);

    let offset = u32::try_from(first)
        .ok()?
        .checked_add(1)?
        .checked_add(after)?;
    let cut = usize::try_from(offset).ok()?;
    let removed = u32::try_from(input.get(cut..)?.len()).ok()?;
    Some([
        MutationOp::Delete {
            offset,
            len: NonZeroU32::new(removed)?,
        },
        MutationOp::InsertBytes {
            offset,
            bytes: CarriedBytes::new(donor.get(cut..)?)?,
        },
    ])
}
