/*
 * @file splice.rs
 * @brief What joining two inputs promises.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.5.0
 * @copyright Apache-2.0
 */

//! @brief What joining two inputs promises.

use std::collections::BTreeSet;

use splicefuzz_core::mutation::{MutationOp, apply_all};
use splicefuzz_core::rng::Rng;
use splicefuzz_mutators::splice;

/// @brief Joins two inputs and checks everything that holds for any two.
///
/// @param input The input.
///
/// @param donor The donor.
///
/// @param max_len The longest result.
///
/// @param seed Seed of the generator.
///
/// @return Where they were cut and the result, or `None` if nothing was done.
fn join(input: &[u8], donor: &[u8], max_len: u32, seed: u64) -> Option<(usize, Vec<u8>)> {
    let mut rng = Rng::from_seed(seed);
    let ops = splice(input, donor, max_len, &mut rng);
    assert_eq!(
        ops,
        splice(input, donor, max_len, &mut Rng::from_seed(seed))
    );
    let Some(ops) = ops else {
        assert_eq!(rng, Rng::from_seed(seed), "nothing was drawn");
        return None;
    };
    let mut result = input.to_vec();
    apply_all(&mut result, &ops, max_len).unwrap();

    let [
        MutationOp::Delete { offset, .. },
        MutationOp::InsertBytes { offset: at, bytes },
    ] = &ops
    else {
        panic!("{ops:?}");
    };
    assert_eq!(offset, at);
    let cut = usize::try_from(*offset).unwrap();
    assert_eq!(bytes.as_slice(), &donor[cut..]);
    assert_eq!(result, [&input[..cut], &donor[cut..]].concat());
    assert!(result != input && result != donor);
    assert!(result.len() <= usize::try_from(max_len).unwrap());
    Some((cut, result))
}

#[test]
fn any_two_inputs_are_joined_or_left_alone() {
    let mut rng = Rng::from_seed(1);
    let mut joined = 0;
    for seed in 0..20_000 {
        // Few different bytes, so that many places are equal.
        let mut draw = || {
            let mut bytes = vec![0; rng.index(12.try_into().unwrap())];
            rng.fill(&mut bytes);
            for byte in &mut bytes {
                *byte %= 3;
            }
            bytes
        };
        let (input, donor) = (draw(), draw());
        let different = input.iter().zip(&donor).filter(|(a, b)| a != b).count();
        let result = join(&input, &donor, 16, seed);
        assert_eq!(result.is_some(), different >= 2, "{input:?} {donor:?}");
        joined += u32::from(result.is_some());
    }
    assert!(joined > 5000, "only {joined}");
}

#[test]
fn every_place_between_the_differences_is_used_and_no_other() {
    let (input, donor) = (b"same1aaaa1same", b"same2aaaa2same, longer");
    let cuts: BTreeSet<_> = (0..500)
        .map(|seed| join(input, donor, 100, seed).unwrap().0)
        .collect();
    assert_eq!(cuts, (5..=9).collect());
}

#[test]
fn inputs_that_are_too_similar_are_left_alone() {
    for (input, donor) in [
        (&b""[..], &b""[..]),
        (b"", b"abc"),
        (b"abc", b""),
        (b"abc", b"abc"),
        (b"abc", b"abcdef"),
        (b"abcdef", b"abc"),
        (b"abc", b"abd"),
        (b"xbc", b"abc"),
    ] {
        assert_eq!(join(input, donor, 100, 1), None, "{input:?} {donor:?}");
    }
    assert_eq!(join(b"ab", b"cd", 100, 1).unwrap().1, b"ad");
}

#[test]
fn the_result_is_as_long_as_the_donor_and_not_longer_than_the_maximum() {
    assert_eq!(join(b"ab", b"cdef", 3, 1), None);
    assert_eq!(join(b"ab", b"cdef", 4, 1).unwrap().1, b"adef");
    // An input beyond the maximum can become a shorter one.
    assert_eq!(join(b"abcdef", b"xy", 2, 1).unwrap().1, b"ay");
    assert_eq!(join(b"ab", b"cd", 0, 1), None);
}
