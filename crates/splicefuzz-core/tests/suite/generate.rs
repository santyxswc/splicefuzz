/*
 * @file generate.rs
 * @brief Draws operations and lineages for the tests.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

//! @brief Draws operations and lineages for the tests.

use std::num::{NonZeroI8, NonZeroU8, NonZeroU32};

use splicefuzz_core::lineage::{EntryId, Lineage};
use splicefuzz_core::mutation::{Bit, CarriedBytes, IntegerLayout, IntegerValue, MutationOp};
use splicefuzz_core::rng::Rng;

/// @brief Draws a number. Half of them are small, and the others can be any,
/// so that both a few digits and the largest number appear.
///
/// @param rng The generator.
///
/// @return The number.
fn number(rng: &mut Rng) -> u32 {
    let any = u32::try_from(rng.next_u64() >> 32).unwrap();
    match rng.next_u64() % 4 {
        0 | 1 => any % 12,
        2 => any,
        _ => u32::MAX - any % 2,
    }
}

/// @brief Draws an operation of any kind, which need not fit any input.
///
/// @param rng The generator.
///
/// @return The operation.
pub fn operation(rng: &mut Rng) -> MutationOp {
    let offset = number(rng);
    let source = number(rng);
    let len = NonZeroU32::new(number(rng)).unwrap_or(NonZeroU32::MIN);
    let [value, high, choice, ..] = rng.next_u64().to_le_bytes();
    let wide = number(rng);
    let narrow = u16::from_le_bytes([value, high]);
    match rng.next_u64() % 12 {
        0 => MutationOp::FlipBit {
            offset,
            bit: Bit::new(value % 8).unwrap(),
        },
        1 => MutationOp::XorByte {
            offset,
            mask: NonZeroU8::new(value).unwrap_or(NonZeroU8::MAX),
        },
        2 => MutationOp::SetByte { offset, value },
        3 => MutationOp::AddInteger {
            offset,
            layout: IntegerLayout::ALL[usize::from(choice % 7)],
            delta: NonZeroI8::new(value.cast_signed()).unwrap_or(NonZeroI8::MIN),
        },
        4 => MutationOp::SetInteger {
            offset,
            value: match choice % 5 {
                0 => IntegerValue::U8(value),
                1 => IntegerValue::U16Le(narrow),
                2 => IntegerValue::U16Be(narrow),
                3 => IntegerValue::U32Le(wide),
                _ => IntegerValue::U32Be(wide),
            },
        },
        5 => MutationOp::Delete { offset, len },
        6 => MutationOp::InsertCopy {
            offset,
            source,
            len,
        },
        7 => MutationOp::InsertRun { offset, len, value },
        8 => MutationOp::OverwriteCopy {
            offset,
            source,
            len,
        },
        9 => MutationOp::OverwriteRun { offset, len, value },
        kind => {
            // At most what fits in a line with the default limits.
            let mut bytes = vec![value; 1 + usize::from(choice % 50)];
            rng.fill(&mut bytes);
            let bytes = CarriedBytes::new(bytes).unwrap();
            if kind == 10 {
                MutationOp::InsertBytes { offset, bytes }
            } else {
                MutationOp::OverwriteBytes { offset, bytes }
            }
        }
    }
}

/// @brief Draws a lineage.
///
/// @param rng The generator.
///
/// @return The lineage. One of eight is a seed.
pub fn lineage(rng: &mut Rng) -> Lineage {
    if rng.next_u64().is_multiple_of(8) {
        return Lineage::Seed;
    }
    let count = rng.next_u64() % 12;
    Lineage::Derived {
        parent: EntryId::new(number(rng)),
        ops: (0..count).map(|_| operation(rng)).collect(),
    }
}
