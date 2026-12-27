/*
 * @file walk.rs
 * @brief Whole walks over every small length, compared with simple definitions.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.5.0
 * @copyright Apache-2.0
 */

//! @brief Whole walks over every small length, compared with simple definitions.

use std::collections::BTreeSet;
use std::num::NonZeroU8;

use splicefuzz_core::dictionary::Dictionary;
use splicefuzz_core::mutation::{CarriedBytes, IntegerLayout, MutationOp, apply_all};
use splicefuzz_core::rng::Rng;
use splicefuzz_mutators::walk::{Repeats, Span, Stage, Walk, WalkConfig};

/// @brief The bounds of the tests. An input of 7 bytes can grow by 3.
const CONFIG: WalkConfig = WalkConfig {
    max_len: 10,
    max_delta: NonZeroU8::new(35).unwrap(),
    repeats: Repeats::Keep,
};

/// @brief The same ones, without what was given before.
const SKIP: WalkConfig = WalkConfig {
    repeats: Repeats::Skip,
    ..CONFIG
};

/// @brief Makes a dictionary with tokens of several lengths, some of which are what
/// a narrow stage gives too.
///
/// @return The dictionary.
fn words() -> Dictionary {
    let words: [&[u8]; 8] = [
        b"\0",
        b"A",
        b"\0\x01",
        b"abc",
        b"\xff\xff\xff\xff",
        b"\0\0\x01\0",
        b"hello",
        b"too long to fit",
    ];
    let tokens = words.map(|word| CarriedBytes::new(word).unwrap());
    Dictionary::new(tokens.to_vec())
}

/// @brief Gives inputs of every length up to 7: equal bytes at the ends of the
/// types, and random ones.
///
/// @return The inputs.
fn inputs() -> Vec<Vec<u8>> {
    let mut rng = Rng::from_seed(1);
    let mut inputs = Vec::new();
    for len in 0..=7 {
        for byte in [0, 1, 0x7f, 0x80, 0xff, b'A'] {
            inputs.push(vec![byte; len]);
        }
        for _ in 0..6 {
            let mut input = vec![0; len];
            rng.fill(&mut input);
            inputs.push(input);
        }
    }
    inputs
}

/// @brief Walks to the end, applying each change to the input.
///
/// @param stage The stage.
///
/// @param input The input.
///
/// @param config The bounds.
///
/// @return What each change gives, in order. The count was compared.
fn walk(stage: Stage, input: &[u8], config: WalkConfig) -> Vec<Vec<u8>> {
    let words = words();
    let mut walk = Walk::new(stage, input, &words, config);
    let mut results = Vec::new();
    for change in walk.by_ref() {
        assert!((1..=4).contains(&change.ops().len()));
        let mut result = input.to_vec();
        apply_all(&mut result, change.ops(), config.max_len).unwrap();
        results.push(result);
    }
    assert_eq!(walk.next(), None, "it stays at its end");
    let given = u64::try_from(results.len()).unwrap();
    let len = u32::try_from(input.len()).unwrap();
    let count = stage.count(len, &words, config);
    assert_eq!(given + walk.skipped(), count, "{stage:?} {input:?}");
    if config.repeats == Repeats::Keep {
        assert_eq!(walk.skipped(), 0);
    }
    results
}

/// @brief Replaces a part of an input.
///
/// @param input The input.
///
/// @param at First byte that is replaced.
///
/// @param bytes The new ones.
///
/// @return The result.
fn with(input: &[u8], at: usize, bytes: &[u8]) -> Vec<u8> {
    let mut result = input.to_vec();
    result[at..at + bytes.len()].copy_from_slice(bytes);
    result
}

#[test]
fn flipped_bits_are_the_ones_in_a_row() {
    for input in inputs() {
        for span in [Span::One, Span::Two, Span::Four] {
            let width = usize::from(span.get());
            let expected: Vec<_> = (0..(input.len() * 8 + 1).saturating_sub(width))
                .map(|first| {
                    let mut result = input.clone();
                    for bit in first..first + width {
                        result[bit / 8] ^= 0x80 >> (bit % 8);
                    }
                    result
                })
                .take(if input.is_empty() { 0 } else { usize::MAX })
                .collect();
            assert_eq!(walk(Stage::FlipBits(span), &input, CONFIG), expected);
        }
    }
}

#[test]
fn flipped_bytes_are_the_ones_in_a_row() {
    for input in inputs() {
        for span in [Span::One, Span::Two, Span::Four] {
            let expected: Vec<Vec<u8>> = input
                .windows(span.get().into())
                .enumerate()
                .map(|(at, bytes)| {
                    let flipped: Vec<u8> = bytes.iter().map(|byte| !byte).collect();
                    with(&input, at, &flipped)
                })
                .collect();
            assert_eq!(walk(Stage::FlipBytes(span), &input, CONFIG), expected);
        }
    }
}

#[test]
fn sums_have_every_delta_in_both_orders() {
    let words = words();
    for max_delta in [1, 35, 127, 255] {
        let config = WalkConfig {
            max_delta: NonZeroU8::new(max_delta).unwrap(),
            ..CONFIG
        };
        let deltas: Vec<i8> = (1..=max_delta.min(127).cast_signed())
            .flat_map(|delta| [delta, -delta])
            .collect();
        for (span, layouts) in [
            (Span::One, &[IntegerLayout::U8][..]),
            (Span::Two, &[IntegerLayout::U16Le, IntegerLayout::U16Be]),
            (Span::Four, &[IntegerLayout::U32Le, IntegerLayout::U32Be]),
        ] {
            let mut expected = Vec::new();
            for at in 0..=5 - u32::from(span.get()) {
                for &layout in layouts {
                    expected.extend(deltas.iter().map(|&delta| (at, layout, delta)));
                }
            }
            let found: Vec<_> = Walk::new(Stage::Add(span), b"12345", &words, config)
                .map(|change| match change.ops() {
                    [
                        MutationOp::AddInteger {
                            offset,
                            layout,
                            delta,
                        },
                    ] => (*offset, *layout, delta.get()),
                    other => panic!("{other:?}"),
                })
                .collect();
            assert_eq!(found, expected);
        }
    }
}

#[test]
fn values_are_written_once_at_each_place() {
    for (span, values) in [(Span::One, 10), (Span::Two, 24), (Span::Four, 32)] {
        let width = usize::from(span.get());
        // Bytes that no value has, so that each result shows what was written.
        let input = [0x5a; 6];
        let results = walk(Stage::Set(span), &input, CONFIG);
        assert_eq!(results.len(), values * (7 - width));
        for (at, results) in results.chunks(values).enumerate() {
            let written: BTreeSet<_> = results
                .iter()
                .map(|result| &result[at..at + width])
                .collect();
            assert_eq!(written.len(), values, "one is there twice: {written:x?}");
            for result in results {
                assert_eq!(*result, with(&input, at, &result[at..at + width]));
            }
            // The other order of each one is there too.
            for value in &written {
                let mut swapped = value.to_vec();
                swapped.reverse();
                assert!(written.contains(&swapped[..]), "{value:x?}");
            }
            for end in [0, 0xff] {
                assert!(written.contains(&vec![end; width][..]));
            }
        }
    }
}

#[test]
fn tokens_go_to_each_place() {
    let words = words();
    for input in inputs() {
        let mut over = Vec::new();
        let mut into = Vec::new();
        for at in 0..=input.len() {
            for token in words.tokens() {
                let token = token.as_slice();
                if at < input.len() && at + token.len() <= input.len() {
                    over.push(with(&input, at, token));
                }
                if input.len() + token.len() <= 10 {
                    into.push([&input[..at], token, &input[at..]].concat());
                }
            }
        }
        assert_eq!(walk(Stage::OverwriteTokens, &input, CONFIG), over);
        assert_eq!(walk(Stage::InsertTokens, &input, CONFIG), into);
    }
    let none = Dictionary::new(Vec::new());
    for stage in [Stage::OverwriteTokens, Stage::InsertTokens] {
        assert_eq!(stage.count(100, &none, CONFIG), 0);
        assert_eq!(Walk::new(stage, b"abc", &none, CONFIG).count(), 0);
    }
}

#[test]
fn what_is_skipped_was_given_before_and_nothing_else_is() {
    let mut skipped = 0;
    for input in inputs() {
        // The input itself is not worth giving either.
        let mut before = BTreeSet::from([input.clone()]);
        for stage in Stage::ALL {
            let kept = walk(stage, &input, CONFIG);
            let given = walk(stage, &input, SKIP);
            // The ones that are given are in the same order.
            let mut rest = kept.iter();
            assert!(given.iter().all(|result| rest.any(|other| other == result)));
            let given: BTreeSet<_> = given.into_iter().collect();
            for result in &kept {
                assert!(
                    given.contains(result) || before.contains(result),
                    "{stage:?} never gave {result:x?} for {input:x?}"
                );
            }
            skipped += kept.len() - given.len();
            before.extend(kept);
        }
    }
    assert!(skipped > 10_000, "{skipped}");
}

#[test]
fn most_repeated_sums_and_values_are_skipped() {
    // Away from the ends of the types, a sum of two or four bytes changes one.
    let words = words();
    let input = [0x5a; 8];
    let given = |stage| Walk::new(stage, &input, &words, SKIP).count();
    assert_eq!(given(Stage::Add(Span::Two)), 0);
    assert_eq!(given(Stage::Add(Span::Four)), 0);
    // On zeros, going below them changes every byte.
    let zeros = [0; 8];
    let given = |stage| Walk::new(stage, &zeros, &words, SKIP).count();
    assert!(given(Stage::Add(Span::Two)) > 0);
    // Flips are never skipped.
    for stage in &Stage::ALL[..6] {
        let count = usize::try_from(stage.count(8, &words, SKIP)).unwrap();
        assert_eq!(given(*stage), count);
    }
}

#[test]
fn the_count_of_a_long_input_needs_no_walk() {
    let words = words();
    let count = |stage: Stage| stage.count(u32::MAX, &words, WalkConfig::default());
    let len = u64::from(u32::MAX);
    assert_eq!(count(Stage::FlipBits(Span::Four)), len * 8 - 3);
    assert_eq!(count(Stage::Add(Span::Four)), (len - 3) * 140);
    assert_eq!(count(Stage::InsertTokens), 0, "it cannot grow");
    let lengths = [1, 1, 2, 3, 4, 4, 5, 15];
    let expected: u64 = lengths.iter().map(|token| len + 1 - token).sum();
    assert_eq!(count(Stage::OverwriteTokens), expected);
}

#[test]
fn a_walk_that_was_cloned_goes_on_from_the_same_change() {
    let words = words();
    let mut one = Walk::new(Stage::Set(Span::Two), b"abcdef", &words, SKIP);
    let _ = one.nth(20);
    let other = one.clone();
    assert!(one.eq(other));
}

#[test]
fn the_defaults_are_the_documented_ones() {
    let config = WalkConfig::default();
    assert_eq!((config.max_len, config.max_delta.get()), (1 << 20, 35));
    assert_eq!(config.repeats, Repeats::Skip);
}
