/*
 * @file mutation_replay.rs
 * @brief Fuzzes the operations on an input, and the mutator that draws them.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

//! @brief Fuzzes the operations on an input, and the mutator that draws them.
//!
//! Any operation is applied to any input. Besides the absence of panics, it
//! asserts that no insertion exceeds the maximum length, that an operation that
//! is refused changes nothing, and that a list does the same as its operations
//! one by one. Then havoc mutates the result, and what it says that it did has
//! to rebuild what it left.

#![no_main]

use std::num::{NonZeroI8, NonZeroU8, NonZeroU32};

use libfuzzer_sys::arbitrary::{Result, Unstructured};
use libfuzzer_sys::fuzz_target;
use splicefuzz_core::mutation::{
    ApplyAllError, Bit, IntegerLayout, IntegerValue, MutationOp, apply, apply_all,
};
use splicefuzz_core::rng::Rng;
use splicefuzz_engine::Mutator as _;
use splicefuzz_mutators::{Havoc, HavocConfig};

/// @brief Longest input that is allowed to grow. Small, so that the limit is
/// reached often.
const LARGEST_MAX_LEN: u32 = 300;

/// @brief Most operations of a list.
const MAX_OPERATIONS: usize = 32;

/// @brief Takes an offset or a length. Most are small enough to be valid.
///
/// @param bytes Where it comes from.
///
/// @return The number.
///
/// @retval `Err(_)` There are no bytes left.
fn number(bytes: &mut Unstructured) -> Result<u32> {
    if bytes.ratio(1, 16)? {
        bytes.arbitrary()
    } else {
        bytes.arbitrary::<u8>().map(u32::from)
    }
}

/// @brief Takes an operation with any parameters that its type admits.
///
/// @param bytes Where it comes from.
///
/// @return The operation.
///
/// @retval `Err(_)` There are no bytes left.
fn operation(bytes: &mut Unstructured) -> Result<MutationOp> {
    let offset = number(bytes)?;
    Ok(match bytes.int_in_range(0..=9)? {
        0 => MutationOp::FlipBit {
            offset,
            bit: Bit::new(bytes.int_in_range(0..=7)?).expect("a bit is below 8"),
        },
        1 => MutationOp::XorByte {
            offset,
            mask: bytes.arbitrary::<NonZeroU8>()?,
        },
        2 => MutationOp::SetByte {
            offset,
            value: bytes.arbitrary()?,
        },
        3 => MutationOp::AddInteger {
            offset,
            layout: *bytes.choose(&IntegerLayout::ALL)?,
            delta: bytes.arbitrary::<NonZeroI8>()?,
        },
        4 => MutationOp::SetInteger {
            offset,
            value: match bytes.int_in_range(0..=4)? {
                0 => IntegerValue::U8(bytes.arbitrary()?),
                1 => IntegerValue::U16Le(bytes.arbitrary()?),
                2 => IntegerValue::U16Be(bytes.arbitrary()?),
                3 => IntegerValue::U32Le(bytes.arbitrary()?),
                _ => IntegerValue::U32Be(bytes.arbitrary()?),
            },
        },
        kind => {
            let len = NonZeroU32::new(number(bytes)?).unwrap_or(NonZeroU32::MIN);
            match kind {
                5 => MutationOp::Delete { offset, len },
                6 => MutationOp::InsertCopy {
                    offset,
                    source: number(bytes)?,
                    len,
                },
                7 => MutationOp::InsertRun {
                    offset,
                    len,
                    value: bytes.arbitrary()?,
                },
                8 => MutationOp::OverwriteCopy {
                    offset,
                    source: number(bytes)?,
                    len,
                },
                _ => MutationOp::OverwriteRun {
                    offset,
                    len,
                    value: bytes.arbitrary()?,
                },
            }
        }
    })
}

/// @brief Applies operations one by one, passing over the ones that are
/// refused, and compares with applying them as a list.
///
/// @param original The input.
///
/// @param ops The operations.
///
/// @param max_len The maximum length.
///
/// @return What the accepted ones leave.
fn check_apply(original: &[u8], ops: &[MutationOp], max_len: u32) -> Vec<u8> {
    let longest = original.len().max(max_len as usize);
    let mut input = original.to_vec();
    let mut first_refusal = None;
    for (index, op) in ops.iter().enumerate() {
        let before = input.clone();
        if let Err(error) = apply(&mut input, op, max_len) {
            assert_eq!(input, before, "{op:?}");
            first_refusal.get_or_insert((ApplyAllError { index, error }, before));
        }
        assert!(input.len() <= longest, "{op:?}");
    }

    let mut listed = original.to_vec();
    match (apply_all(&mut listed, ops, max_len), first_refusal) {
        (Ok(()), None) => assert_eq!(listed, input),
        (Err(error), Some((expected, before))) => {
            assert_eq!(error, expected);
            assert_eq!(listed, before);
        }
        (result, expected) => panic!("{result:?} instead of {expected:?}"),
    }
    input
}

/// @brief Mutates an input with havoc and rebuilds the result.
///
/// @param original The input.
///
/// @param seed Seed of the generator.
///
/// @param config The bounds.
fn check_havoc(original: &[u8], seed: u64, config: HavocConfig) {
    let mut input = original.to_vec();
    let mut applied = Vec::new();
    Havoc::new(config).mutate(&mut input, &mut Rng::from_seed(seed), &mut applied);
    assert!(input.len() <= original.len().max(config.max_len as usize));
    assert_eq!(applied.is_empty(), config.max_len == 0);

    let mut rebuilt = original.to_vec();
    assert_eq!(apply_all(&mut rebuilt, &applied, config.max_len), Ok(()));
    assert_eq!(rebuilt, input);
}

/// @brief Reads a case from the bytes of the fuzzer and checks it.
///
/// @param bytes The bytes.
///
/// @return Nothing.
///
/// @retval `Err(_)` There are too few bytes for a case.
fn check(mut bytes: Unstructured) -> Result<()> {
    let max_len = bytes.int_in_range(0..=LARGEST_MAX_LEN)?;
    let seed = bytes.arbitrary()?;
    let config = HavocConfig {
        max_len,
        max_block: bytes.arbitrary()?,
        max_stack: NonZeroU32::MIN.saturating_add(bytes.int_in_range(0..=63)?),
    };
    let mut ops = Vec::new();
    for _ in 0..bytes.int_in_range(0..=MAX_OPERATIONS)? {
        ops.push(operation(&mut bytes)?);
    }
    let original = bytes.take_rest();
    let input = check_apply(original, &ops, max_len);
    check_havoc(original, seed, config);
    check_havoc(&input, seed, config);
    Ok(())
}

fuzz_target!(|bytes: &[u8]| {
    // Too few bytes are not a case, and not a failure either.
    let _ = check(Unstructured::new(bytes));
});
