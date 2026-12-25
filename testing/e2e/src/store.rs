/*
 * @file store.rs
 * @brief The findings that the kill test writes and checks.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

//! @brief The findings that the kill test writes and checks.

//!
//! The process that is killed and the test that looks at what it left build the
//! same contents from the number of each finding.

use splicefuzz_core::Signal;
use splicefuzz_core::lineage::{EntryId, Lineage};
use splicefuzz_core::mutation::{ApplyAllError, IntegerValue, MutationOp, apply_all};
use splicefuzz_store::{FileName, NameError, Seed};

/// @brief Number of the seeds that findings are made from. There can be more.
pub const SEEDS: u32 = 4;

/// @brief Bytes that are added to the longest input. It takes several writes,
/// so that a kill can fall between them.
const LONGEST: u32 = 200_000;

/// @brief Builds a seed.
///
/// @param number Its number. From [`SEEDS`] on they are short.
///
/// @return The seed.
///
/// @retval `Err(_)` Never: the name is valid.
pub fn seed(number: u32) -> Result<Seed, NameError> {
    let times = if number < SEEDS { 1000 } else { 1 };
    Ok(Seed {
        name: FileName::new(format!("seed-{number:06}").as_bytes())?,
        bytes: format!("seed number {number}").repeat(times).into_bytes(),
    })
}

/// @brief The signal of every crash.
///
/// @return SIGABRT.
#[must_use]
pub fn signal() -> Option<Signal> {
    Signal::new(6)
}

/// @brief Describes where a finding comes from.
///
/// @param number Its number.
///
/// @return A seed, the number over its first bytes, and a run whose length
/// depends on the number.
#[must_use]
pub fn lineage(number: u32) -> Lineage {
    Lineage::Derived {
        parent: EntryId::new(number % SEEDS),
        ops: vec![
            MutationOp::SetInteger {
                offset: 0,
                value: IntegerValue::U32Le(number),
            },
            MutationOp::InsertRun {
                offset: 4,
                len: std::num::NonZeroU32::MIN.saturating_add(number.wrapping_mul(7919) % LONGEST),
                value: number.to_le_bytes()[0],
            },
        ],
    }
}

/// @brief Builds the bytes of a finding.
///
/// @param number Its number.
///
/// @param seeds The seeds.
///
/// @return The bytes.
///
/// @retval `Err(_)` There are fewer seeds than [`SEEDS`].
pub fn input(number: u32, seeds: &[Seed]) -> Result<Vec<u8>, ApplyAllError> {
    let Lineage::Derived { parent, ops } = lineage(number) else {
        return Ok(Vec::new());
    };
    let seed = seeds.iter().zip(0..).find(|(_, id)| *id == parent.number());
    let mut bytes = seed.map_or_else(Vec::new, |(seed, _)| seed.bytes.clone());
    apply_all(&mut bytes, &ops, u32::MAX)?;
    Ok(bytes)
}

/// @brief Builds what the target would have written with a finding.
///
/// @param number Its number.
///
/// @return The bytes.
#[must_use]
pub fn diagnostics(number: u32) -> Vec<u8> {
    format!("diagnostics of {number}\n")
        .repeat(500)
        .into_bytes()
}
