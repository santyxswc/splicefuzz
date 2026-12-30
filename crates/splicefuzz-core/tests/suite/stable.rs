/*
 * @file stable.rs
 * @brief Tests of what a trace says without its unstable positions.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.5.0
 * @copyright Apache-2.0
 */

//! @brief Tests of what a trace says without its unstable positions.

use std::collections::BTreeSet;

use splicefuzz_core::coverage::{Buckets, Classified, LengthMismatch, Positions, Trace, Work};
use splicefuzz_core::rng::Rng;

/// @brief Builds a trace.
///
/// @param counts The counts.
///
/// @param buckets The table.
///
/// @return The trace.
fn classified(counts: &[u8], buckets: Buckets) -> Trace<Classified> {
    let mut trace = Trace::new();
    trace.reset(counts.len());
    trace.counts_mut().copy_from_slice(counts);
    trace.classify(&buckets)
}

/// @brief Builds a set of positions.
///
/// @param members For each position, whether it is in the set.
///
/// @return The set.
fn positions(members: &[bool]) -> Positions {
    let counts: Vec<u8> = members.iter().map(|member| u8::from(*member)).collect();
    let nothing = classified(&vec![0; members.len()], Buckets::Classic);
    let mut set = Positions::new(members.len());
    let members = classified(&counts, Buckets::Classic);
    set.add_differences(&nothing, &members).unwrap();
    set
}

/// @brief Draws a byte that is often zero.
///
/// @param rng The generator.
///
/// @return The byte.
fn count(rng: &mut Rng) -> u8 {
    let byte = u8::try_from(rng.index(256.try_into().unwrap())).unwrap();
    if rng.index(3.try_into().unwrap()) == 0 {
        byte
    } else {
        0
    }
}

#[test]
fn the_smallest_count_of_a_bucket_is_in_it_and_the_one_before_is_not() {
    for buckets in [Buckets::Classic, Buckets::V5] {
        assert_eq!(buckets.least(0), 0);
        for count in 1..=u8::MAX {
            let bit = buckets.bit(count);
            let least = buckets.least(bit);
            assert!((1..=count).contains(&least));
            assert_eq!(buckets.bit(least), bit);
            assert_ne!(buckets.bit(least - 1), bit);
        }
    }
}

#[test]
fn every_answer_is_the_one_of_a_walk_over_the_bytes() {
    let mut rng = Rng::from_seed(5);
    for len in [0, 1, 7, 8, 9, 16, 17, 100] {
        for buckets in [Buckets::Classic, Buckets::V5] {
            for _ in 0..50 {
                let counts: Vec<u8> = (0..len).map(|_| count(&mut rng)).collect();
                let left_out: Vec<bool> = (0..len).map(|_| count(&mut rng) > 0).collect();
                let unstable = positions(&left_out);
                let trace = classified(&counts, buckets);
                let expected: Vec<usize> = (0..len)
                    .filter(|position| counts[*position] > 0 && !left_out[*position])
                    .collect();
                let found = trace.stable_positions(&unstable).unwrap();
                assert_eq!(found.collect::<Vec<_>>(), expected);
                let passes =
                    |position: &usize| u64::from(buckets.least(buckets.bit(counts[*position])));
                let work = Work {
                    reached: expected.len(),
                    passes: expected.iter().map(passes).sum(),
                };
                assert_eq!(trace.work(&unstable, buckets).unwrap(), work);

                // Something else in one place.
                let Some(place) = (0..len).nth(usize::from(count(&mut rng))) else {
                    continue;
                };
                let mut other = counts.clone();
                other[place] = if buckets.bit(other[place]) == 1 { 2 } else { 1 };
                let other = classified(&other, buckets);
                let same = left_out[place];
                assert_eq!(trace.is_same(&other, &unstable), Ok(same));
                let paths = [&trace, &other].map(|trace| trace.path(&unstable).unwrap());
                assert_eq!(paths[0] == paths[1], same);
                assert_eq!(trace.is_same(&trace, &unstable), Ok(true));
            }
        }
    }
}

#[test]
fn paths_that_differ_a_little_have_other_names() {
    let stable = Positions::new(4000);
    let mut names = BTreeSet::new();
    let mut high = BTreeSet::new();
    let mut counts = vec![0; 4000];
    names.insert(classified(&counts, Buckets::Classic).path(&stable).unwrap());
    for position in 0..4000 {
        for count in [1, 200] {
            counts[position] = count;
            let path = classified(&counts, Buckets::Classic).path(&stable).unwrap();
            names.insert(path);
            high.insert(path.number() >> 46);
        }
        counts[position] = 0;
    }
    assert_eq!(names.len(), 8001);
    // 8000 names in 2^18 places share about 120 of them if they are spread well.
    assert!(high.len() > 7800, "{}", high.len());
}

#[test]
fn the_names_of_some_paths_are_known() {
    // The schedule `fast` counts by them, so with other names a seed gives another
    // campaign. That can happen before 1.0, and must not be an accident.
    let stable = Positions::new(20);
    let name = |reached: &[(usize, u8)]| {
        let mut counts = [0; 20];
        for (position, count) in reached {
            counts[*position] = *count;
        }
        let trace = classified(&counts, Buckets::Classic);
        trace.path(&stable).unwrap().number()
    };
    assert_eq!(name(&[]), 0);
    assert_eq!(name(&[(0, 1)]), 0x1120_a20c_a3dc_c613);
    assert_eq!(name(&[(0, 1), (9, 3), (19, 200)]), 0x036a_94f0_8c87_b77d);
}

#[test]
fn another_map_is_refused() {
    let trace = classified(&[1, 0, 1], Buckets::Classic);
    let error = LengthMismatch {
        expected: 3,
        found: 2,
    };
    let other = Positions::new(2);
    assert_eq!(trace.stable_positions(&other).err(), Some(error));
    assert_eq!(trace.work(&other, Buckets::Classic), Err(error));
    assert_eq!(trace.path(&other), Err(error));
    assert_eq!(trace.is_same(&trace, &other), Err(error));
    let short = classified(&[1, 0], Buckets::Classic);
    assert_eq!(trace.is_same(&short, &Positions::new(3)), Err(error));
}
