/*
 * @file mutation_replay.rs
 * @brief Fuzzes the operations on an input, and what draws or lists them.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

//! @brief Fuzzes the operations on an input, and what draws or lists them.
//!
//! Any operation is applied to any input. Besides the absence of panics, it
//! asserts that no insertion exceeds the maximum length, that an operation that
//! is refused changes nothing, and that a list does the same as its operations
//! one by one. Then havoc mutates the result, without a dictionary and with one, and
//! what it says that it did has to rebuild what it left. The same holds for a splice.
//! A walk gives as many changes as it said that it would, and every one can be applied.

#![no_main]

use std::num::{NonZeroI8, NonZeroU8, NonZeroU32};

use libfuzzer_sys::arbitrary::{Result, Unstructured};
use libfuzzer_sys::fuzz_target;
use splicefuzz_core::dictionary::Dictionary;
use splicefuzz_core::mutation::{
    ApplyAllError, Bit, CarriedBytes, IntegerLayout, IntegerValue, MutationOp, apply, apply_all,
};
use splicefuzz_core::rng::Rng;
use splicefuzz_engine::{BlockSizes, Mutator as _};
use splicefuzz_mutators::walk::{Repeats, Stage, Walk, WalkConfig};
use splicefuzz_mutators::{Havoc, HavocConfig, splice};

/// @brief Longest input that is allowed to grow. Small, so that the limit is
/// reached often.
const LARGEST_MAX_LEN: u32 = 300;

/// @brief Most operations of a list.
const MAX_OPERATIONS: usize = 32;

/// @brief Most bytes that an operation or a token carries.
const MAX_CARRIED: usize = 40;

/// @brief Longest input that is walked. A walk has hundreds of changes for each byte.
const MAX_WALKED: usize = 24;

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

/// @brief Takes bytes for an operation or a token.
///
/// @param bytes Where they come from.
///
/// @return At least one byte.
///
/// @retval `Err(_)` There are too few left.
fn carried(bytes: &mut Unstructured) -> Result<CarriedBytes> {
    let len = bytes.int_in_range(1..=MAX_CARRIED)?;
    Ok(CarriedBytes::new(bytes.bytes(len)?).expect("it has from 1 to 40 bytes"))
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
    Ok(match bytes.int_in_range(0..=11)? {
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
        5 => MutationOp::InsertBytes {
            offset,
            bytes: carried(bytes)?,
        },
        6 => MutationOp::OverwriteBytes {
            offset,
            bytes: carried(bytes)?,
        },
        kind => {
            let len = NonZeroU32::new(number(bytes)?).unwrap_or(NonZeroU32::MIN);
            match kind {
                7 => MutationOp::Delete { offset, len },
                8 => MutationOp::InsertCopy {
                    offset,
                    source: number(bytes)?,
                    len,
                },
                9 => MutationOp::InsertRun {
                    offset,
                    len,
                    value: bytes.arbitrary()?,
                },
                10 => MutationOp::OverwriteCopy {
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
///
/// @param havoc The mutator, with those bounds.
fn check_havoc(original: &[u8], seed: u64, config: HavocConfig, mut havoc: Havoc) {
    let mut input = original.to_vec();
    let mut applied = Vec::new();
    havoc.mutate(&mut input, &mut Rng::from_seed(seed), &mut applied);
    assert!(input.len() <= original.len().max(config.max_len as usize));
    assert_eq!(applied.is_empty(), config.max_len == 0);

    let mut rebuilt = original.to_vec();
    assert_eq!(apply_all(&mut rebuilt, &applied, config.max_len), Ok(()));
    assert_eq!(rebuilt, input);
}

/// @brief Splices two inputs and rebuilds the result.
///
/// @param input The input.
///
/// @param donor The one that gives its end.
///
/// @param seed Seed of the generator.
///
/// @param max_len The maximum length.
fn check_splice(input: &[u8], donor: &[u8], seed: u64, max_len: u32) {
    let Some(ops) = splice(input, donor, max_len, &mut Rng::from_seed(seed)) else {
        return;
    };
    let mut child = input.to_vec();
    assert_eq!(apply_all(&mut child, &ops, max_len), Ok(()));
    assert_eq!(child.len(), donor.len());
    assert!(child != input && child != donor);
    let is_cut = |at: usize| child[..at] == input[..at] && child[at..] == donor[at..];
    assert!((1..donor.len().min(input.len())).any(is_cut));
}

/// @brief Applies every change of a stage to an input.
///
/// @param stage The stage.
///
/// @param input The input.
///
/// @param dictionary The tokens.
///
/// @param config The bounds.
fn check_walk(stage: Stage, input: &[u8], dictionary: &Dictionary, config: WalkConfig) {
    let len = u32::try_from(input.len()).expect("it is short");
    let mut walk = Walk::new(stage, input, dictionary, config);
    let mut given = 0;
    for change in walk.by_ref() {
        given += 1;
        let mut child = input.to_vec();
        assert_eq!(apply_all(&mut child, change.ops(), config.max_len), Ok(()));
        assert!(
            child != input || config.repeats == Repeats::Keep,
            "{change:?}"
        );
    }
    let count = stage.count(len, dictionary, config);
    assert_eq!(given + walk.skipped(), count);
    assert!(config.repeats == Repeats::Skip || given == count);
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
        blocks: *bytes.choose(&[BlockSizes::Small, BlockSizes::Even])?,
    };
    let stage = *bytes.choose(&Stage::ALL)?;
    let walk = WalkConfig {
        max_len,
        max_delta: bytes.arbitrary()?,
        repeats: *bytes.choose(&[Repeats::Skip, Repeats::Keep])?,
    };
    let mut ops = Vec::new();
    for _ in 0..bytes.int_in_range(0..=MAX_OPERATIONS)? {
        ops.push(operation(&mut bytes)?);
    }
    let mut tokens = Vec::new();
    for _ in 0..bytes.int_in_range(0..=4)? {
        tokens.push(carried(&mut bytes)?);
    }
    let dictionary = Dictionary::new(tokens);
    let original = bytes.take_rest();
    let input = check_apply(original, &ops, max_len);
    for input in [original, &input] {
        check_havoc(input, seed, config, Havoc::new(config));
        let havoc = Havoc::with_dictionary(config, dictionary.clone());
        check_havoc(input, seed, config, havoc);
    }
    check_walk(
        stage,
        &input[..input.len().min(MAX_WALKED)],
        &dictionary,
        walk,
    );
    check_splice(original, &input, seed, max_len);
    check_splice(&input, original, seed, max_len);
    Ok(())
}

fuzz_target!(|bytes: &[u8]| {
    // Too few bytes are not a case, and not a failure either.
    let _ = check(Unstructured::new(bytes));
});
