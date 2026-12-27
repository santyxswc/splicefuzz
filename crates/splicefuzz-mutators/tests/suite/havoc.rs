/*
 * @file havoc.rs
 * @brief What havoc promises for every input, and what it produces.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

//! @brief What havoc promises for every input, and what it produces.

use std::collections::BTreeMap;
use std::num::NonZeroU32;

use splicefuzz_core::dictionary::Dictionary;
use splicefuzz_core::lineage::{EntryId, Lineage, encode};
use splicefuzz_core::mutation::{CarriedBytes, IntegerLayout, IntegerValue, MutationOp, apply_all};
use splicefuzz_core::rng::Rng;
use splicefuzz_engine::{BlockSizes, Mutator as _};
use splicefuzz_mutators::{Havoc, HavocConfig};

/// @brief Mutates an input without a dictionary, and checks everything that holds
/// for any input.
///
/// @param config The bounds.
///
/// @param seed Seed of the generator.
///
/// @param original The input.
///
/// @return The new input and the operations.
fn mutate(config: HavocConfig, seed: u64, original: &[u8]) -> (Vec<u8>, Vec<MutationOp>) {
    check(&Havoc::new(config), config, seed, original)
}

/// @brief Mutates an input and checks everything that holds for any input.
///
/// @param havoc The mutator.
///
/// @param config Its bounds.
///
/// @param seed Seed of the generator.
///
/// @param original The input.
///
/// @return The new input and the operations.
fn check(
    havoc: &Havoc,
    config: HavocConfig,
    seed: u64,
    original: &[u8],
) -> (Vec<u8>, Vec<MutationOp>) {
    let run = || {
        let mut rng = Rng::from_seed(seed);
        let mut input = original.to_vec();
        let mut applied = Vec::new();
        havoc.clone().mutate(&mut input, &mut rng, &mut applied);
        (input, applied, rng)
    };
    let (input, applied, rng) = run();
    assert_eq!(run(), (input.clone(), applied.clone(), rng));

    let mut rebuilt = original.to_vec();
    apply_all(&mut rebuilt, &applied, config.max_len).unwrap();
    assert_eq!(rebuilt, input, "seed {seed}: {applied:?}");

    let max_len = usize::try_from(config.max_len).unwrap();
    assert!(input.len() <= max_len.max(original.len()));
    if config.max_len == 0 {
        assert_eq!(applied, []);
    } else {
        // Anything else would mean that an operation was refused.
        assert!(applied.len().is_power_of_two());
        assert!(applied.len() <= usize::try_from(config.max_stack.get()).unwrap());
        assert_ne!(input, b"");
    }
    (input, applied)
}

/// @brief Makes the bounds of a test, with small blocks.
///
/// @param max_len The longest input.
///
/// @param max_block The largest block.
///
/// @param max_stack The most operations.
///
/// @return The bounds.
fn config(max_len: u32, max_block: u32, max_stack: u32) -> HavocConfig {
    HavocConfig {
        max_len,
        max_block: NonZeroU32::new(max_block).unwrap(),
        max_stack: NonZeroU32::new(max_stack).unwrap(),
        blocks: BlockSizes::Small,
    }
}

/// @brief Draws an input.
///
/// @param rng The generator.
///
/// @param len Its length.
///
/// @return The input.
fn random_input(rng: &mut Rng, len: usize) -> Vec<u8> {
    let mut input = vec![0; len];
    rng.fill(&mut input);
    input
}

/// @brief Names an operation without its parameters.
///
/// @param op The operation.
///
/// @return The name of its variant.
fn kind(op: &MutationOp) -> &'static str {
    match op {
        MutationOp::FlipBit { .. } => "flip-bit",
        MutationOp::XorByte { .. } => "xor-byte",
        MutationOp::SetByte { .. } => "set-byte",
        MutationOp::AddInteger { .. } => "add",
        MutationOp::SetInteger { .. } => "set",
        MutationOp::Delete { .. } => "delete",
        MutationOp::InsertCopy { .. } => "insert-copy",
        MutationOp::InsertRun { .. } => "insert-run",
        MutationOp::OverwriteCopy { .. } => "overwrite-copy",
        MutationOp::OverwriteRun { .. } => "overwrite-run",
        MutationOp::InsertBytes { .. } => "insert-bytes",
        MutationOp::OverwriteBytes { .. } => "overwrite-bytes",
    }
}

#[test]
fn the_operations_rebuild_the_input() {
    let mut rng = Rng::from_seed(1);
    for len in 0..=64 {
        for seed in 0..60 {
            let input = random_input(&mut rng, len);
            let exact = u32::try_from(len).unwrap();
            for max_len in [exact, exact + 1, exact + 3, 64, 4096] {
                mutate(config(max_len, 16, 64), seed, &input);
            }
        }
    }
    for seed in 0..200 {
        let input = random_input(&mut rng, 5000);
        mutate(HavocConfig::default(), seed, &input);
        mutate(config(5000, 4096, 64), seed, &input);
    }
}

#[test]
fn the_smallest_and_the_largest_bounds() {
    let mut rng = Rng::from_seed(2);
    for seed in 0..500 {
        for len in [0, 1, 2, 9] {
            let input = random_input(&mut rng, len);
            assert_eq!(mutate(config(16, 1, 1), seed, &input).1.len(), 1);
            mutate(config(1000, u32::MAX, u32::MAX >> 20), seed, &input);
        }
    }
}

#[test]
fn nothing_is_possible_without_length() {
    let mut rng = Rng::from_seed(3);
    let mut applied = Vec::new();
    for original in [&b""[..], b"abc"] {
        let mut input = original.to_vec();
        Havoc::new(config(0, 16, 64)).mutate(&mut input, &mut rng, &mut applied);
        assert_eq!(input, original);
    }
    assert_eq!(applied, []);
    assert_eq!(rng, Rng::from_seed(3), "nothing was drawn");
}

#[test]
fn an_empty_input_grows() {
    for seed in 0..1000 {
        let (_, applied) = mutate(config(8, 8, 1), seed, b"");
        assert!(matches!(
            applied[..],
            [MutationOp::InsertRun { offset: 0, .. }]
        ));
    }
}

#[test]
fn an_input_beyond_the_maximum_does_not_grow() {
    for seed in 0..2000 {
        for len in [16, 20] {
            let (_, applied) = mutate(config(16, 8, 1), seed, &vec![b'a'; len]);
            assert!(!matches!(
                applied[..],
                [MutationOp::InsertRun { .. } | MutationOp::InsertCopy { .. }]
            ));
        }
    }
}

#[test]
fn what_was_applied_before_is_kept() {
    let earlier = MutationOp::SetByte {
        offset: 9,
        value: 9,
    };
    let mut applied = vec![earlier.clone()];
    let mut input = b"abc".to_vec();
    Havoc::new(HavocConfig::default()).mutate(&mut input, &mut Rng::from_seed(4), &mut applied);
    assert!(applied.len() > 1);
    assert_eq!(applied[0], earlier);
}

#[test]
fn every_operation_appears_as_often_as_it_weighs() {
    let mut counts = BTreeMap::new();
    let input = [b'x'; 100];
    let calls = 40_000;
    for seed in 0..calls {
        let (_, applied) = mutate(config(1000, 16, 1), seed, &input);
        *counts.entry(kind(&applied[0])).or_insert(0_u64) += 1;
    }
    for (kind, weight) in [
        ("flip-bit", 3),
        ("xor-byte", 2),
        ("set-byte", 1),
        ("add", 4),
        ("set", 4),
        ("delete", 2),
        ("insert-copy", 1),
        ("insert-run", 1),
        ("overwrite-copy", 1),
        ("overwrite-run", 1),
    ] {
        // Each weight is out of 20. The largest standard deviation of these
        // counts is 80, so 400 is five of them.
        let expected = calls * weight / 20;
        assert!(counts[kind].abs_diff(expected) < 400, "{kind}: {counts:?}");
    }
}

/// @brief Draws the lengths of many removed blocks, which are what one operation
/// draws and nothing cuts.
///
/// @param blocks Their distribution.
///
/// @param len The length of the input.
///
/// @return The lengths.
fn removed(blocks: BlockSizes, len: usize) -> Vec<u32> {
    let config = HavocConfig {
        blocks,
        ..config(1 << 20, 4096, 1)
    };
    let input = vec![b'x'; len];
    let length = |seed| match mutate(config, seed, &input).1[0] {
        MutationOp::Delete { len, .. } => Some(len.get()),
        _ => None,
    };
    (0..60_000).filter_map(length).collect()
}

#[test]
fn most_small_blocks_are_short_and_some_are_not() {
    let small = removed(BlockSizes::Small, 9000);
    let even = removed(BlockSizes::Even, 9000);
    let part = |lengths: &[u32], range: std::ops::RangeInclusive<u32>| {
        let found = lengths.iter().filter(|len| range.contains(len)).count();
        found * 1000 / lengths.len()
    };
    // The first tier has 750 of 1000. The other two also have short blocks: 5 of
    // 7 numbers of bits, and 5 of 13. The deviation of these is under 6.
    assert!((880..935).contains(&part(&small, 1..=31)), "{small:?}");
    assert!((355..415).contains(&part(&even, 1..=31)));
    // One tier of 16, and one number of bits of 13.
    assert!((1..12).contains(&part(&small, 4096..=4096)));
    assert!((60..95).contains(&part(&even, 4096..=4096)));
    let mean = |lengths: &[u32]| {
        let sum: u64 = lengths.iter().copied().map(u64::from).sum();
        sum / u64::try_from(lengths.len()).unwrap()
    };
    assert!((45..80).contains(&mean(&small)), "{}", mean(&small));
    assert!((720..860).contains(&mean(&even)), "{}", mean(&even));
}

#[test]
fn both_sizes_are_the_same_if_every_block_has_to_be_short() {
    let small = |len| removed(BlockSizes::Small, len);
    let even = |len| removed(BlockSizes::Even, len);
    assert_eq!(small(32), even(32));
    assert_ne!(small(33), even(33));
}

#[test]
fn every_layout_and_boundary_appears() {
    let mut layouts = BTreeMap::new();
    let mut narrow = BTreeMap::new();
    let mut wide = BTreeMap::new();
    for seed in 0..60_000 {
        for op in mutate(config(64, 16, 4), seed, &[0; 32]).1 {
            match op {
                MutationOp::AddInteger { layout, delta, .. } => {
                    *layouts.entry(format!("{layout:?}")).or_insert(0) += 1;
                    assert!((-32..=32).contains(&delta.get()));
                }
                MutationOp::SetInteger { value, .. } => match value {
                    IntegerValue::U8(value) => *narrow.entry(value).or_insert(0) += 1,
                    IntegerValue::U16Le(value) | IntegerValue::U16Be(value) => {
                        *wide.entry(u32::from(value)).or_insert(0) += 1;
                    }
                    IntegerValue::U32Le(value) | IntegerValue::U32Be(value) => {
                        *wide.entry(value).or_insert(0) += 1;
                    }
                },
                _ => {}
            }
        }
    }
    assert_eq!(layouts.len(), IntegerLayout::ALL.len(), "{layouts:?}");
    for value in [0, 1, 2, 10, 16, 31, 33, 100, 127, 128, 129, 254, 255] {
        assert!(narrow.contains_key(&value), "{value}: {narrow:?}");
    }
    for value in [
        0,
        1,
        255,
        256,
        1000,
        10_000,
        0x7fff,
        0x8000,
        0xff80, // The smallest number of 8 bits, in 16.
        0xffff,
        0x1_0000,
        1_000_000_000,
        0x7fff_ffff,
        0x8000_0000,
        0xffff_8000, // The smallest number of 16 bits, in 32.
        0xffff_ffff,
    ] {
        assert!(wide.contains_key(&value), "{value:#x}");
    }
    // They are chosen values and not any value.
    assert!(narrow.len() < 100, "{}", narrow.len());
    assert!(wide.len() < 400, "{}", wide.len());
}

#[test]
fn most_calls_change_the_input() {
    let mut rng = Rng::from_seed(5);
    let calls = 20_000;
    let mut changed = 0;
    for seed in 0..calls {
        let input = random_input(&mut rng, 64);
        changed += u32::from(mutate(HavocConfig::default(), seed, &input).0 != input);
    }
    println!("{changed} of {calls} calls changed the input");
    assert!(u64::from(changed) * 100 >= calls * 99, "{changed}");
}

#[test]
fn a_known_result() {
    // It changes when the operations, the weights or the order of the draws
    // change. That is allowed between versions, and it must be on purpose.
    let (input, ops) = mutate(config(32, 8, 8), 2, b"GET / HTTP/1.1");
    let parent = EntryId::new(0);
    assert_eq!(
        encode(&Lineage::Derived { parent, ops }),
        "\
splicefuzz-lineage 1
parent 0
set u32le 3 10000000
add u64le 3 -28
set u32le 9 16384
xor-byte 2 a7
set u16be 10 1
set-byte 1 5e
overwrite-run 1 7 00
insert-run 4 7 00
"
    );
    assert_eq!(input, b"G\0\0\0\0\0\0\0\0\0\0\0\0\0\0T\0\0\x01\x001");
}

/// @brief Makes a dictionary.
///
/// @param words Its tokens.
///
/// @return The dictionary.
fn dictionary(words: &[&[u8]]) -> Dictionary {
    let tokens = words.iter().map(|word| CarriedBytes::new(*word).unwrap());
    Dictionary::new(tokens.collect())
}

#[test]
fn a_dictionary_without_tokens_changes_nothing() {
    let mut rng = Rng::from_seed(6);
    let config = config(64, 16, 64);
    let empty = Havoc::with_dictionary(config, dictionary(&[]));
    // Nor does one whose tokens never fit.
    let long = Havoc::with_dictionary(config, dictionary(&[&[b'x'; 65]]));
    for seed in 0..2000 {
        let input = random_input(&mut rng, usize::try_from(seed % 65).unwrap());
        let expected = mutate(config, seed, &input);
        assert_eq!(check(&empty, config, seed, &input), expected);
        assert_eq!(check(&long, config, seed, &input), expected);
    }
}

#[test]
fn the_operations_rebuild_the_input_with_a_dictionary_too() {
    let words = dictionary(&[b"a", b"if", b"\0\0\0\0", b"Content-Length", &[7; 40]]);
    let mut rng = Rng::from_seed(7);
    for len in 0..=48 {
        for seed in 0..40 {
            let input = random_input(&mut rng, len);
            let exact = u32::try_from(len).unwrap();
            for max_len in [0, exact, exact + 1, exact + 3, 64, 4096] {
                let config = config(max_len, 16, 64);
                let havoc = Havoc::with_dictionary(config, words.clone());
                check(&havoc, config, seed, &input);
            }
        }
    }
}

#[test]
fn tokens_are_written_and_inserted_as_often_as_they_weigh() {
    let words = dictionary(&[b"IHDR", b"IDAT", b"too long for the input that is mutated"]);
    let config = config(24, 16, 1);
    let havoc = Havoc::with_dictionary(config, words.clone());
    let mut written = BTreeMap::new();
    let mut inserted = BTreeMap::new();
    let mut places = [false; 21];
    let calls = 40_000;
    for seed in 0..calls {
        match check(&havoc, config, seed, &[b'x'; 20]).1.remove(0) {
            MutationOp::OverwriteBytes { bytes, .. } => {
                *written.entry(bytes.as_slice().to_vec()).or_insert(0_u64) += 1;
            }
            MutationOp::InsertBytes { bytes, offset } => {
                *inserted.entry(bytes.as_slice().to_vec()).or_insert(0_u64) += 1;
                places[usize::try_from(offset).unwrap()] = true;
            }
            _ => {}
        }
    }
    // Two of 24 for each operation, half of it for each token that fits. The
    // standard deviation is 40, so 200 is five of them.
    for counts in [&written, &inserted] {
        assert!(counts.keys().eq([b"IDAT", b"IHDR"]), "{counts:?}");
        assert!(
            counts
                .values()
                .all(|count| count.abs_diff(calls / 24) < 200),
            "{counts:?}"
        );
    }
    assert_eq!(places, [true; 21], "also at the end");
}

#[test]
fn only_a_token_that_fits_is_drawn() {
    let words = dictionary(&[b"ab", b"abcdef"]);
    let config = config(8, 8, 1);
    let havoc = Havoc::with_dictionary(config, words);
    for seed in 0..5000 {
        for op in check(&havoc, config, seed, b"12345").1 {
            if let MutationOp::OverwriteBytes { bytes, .. }
            | MutationOp::InsertBytes { bytes, .. } = op
            {
                assert_eq!(bytes.as_slice(), b"ab");
            }
        }
    }
}
