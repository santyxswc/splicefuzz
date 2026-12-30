/*
 * @file coverage.rs
 * @brief Tests of the traces, of their buckets and of what is new.
 * @author Santiago Caicedo
 * @date 2026-12-26
 * @since 0.3.0
 * @copyright Apache-2.0
 */

//! @brief Tests of the traces, of their buckets and of what is new.

use splicefuzz_core::coverage::{
    Buckets, Classified, LengthMismatch, Novelty, PathId, Positions, Raw, Seen, Trace,
};
use splicefuzz_core::rng::Rng;

/// @brief Lengths around the size of a word.
const LENGTHS: [usize; 9] = [0, 1, 7, 8, 9, 15, 16, 17, 100];

/// @brief Builds a trace with counts.
///
/// @param counts The counts.
///
/// @return The trace.
fn raw(counts: &[u8]) -> Trace<Raw> {
    let mut trace = Trace::new();
    trace.reset(counts.len());
    trace.counts_mut().copy_from_slice(counts);
    trace
}

/// @brief Builds a trace with the classic buckets.
///
/// @param counts The counts.
///
/// @return The trace.
fn classified(counts: &[u8]) -> Trace<Classified> {
    raw(counts).classify(&Buckets::Classic)
}

/// @brief Draws counts, most of them zero.
///
/// @param rng The generator.
///
/// @param len How many.
///
/// @return The counts.
fn sparse(rng: &mut Rng, len: usize) -> Vec<u8> {
    let four = 4.try_into().unwrap();
    let all = 256.try_into().unwrap();
    (0..len)
        .map(|_| match rng.index(four) {
            0 => u8::try_from(rng.index(all)).unwrap(),
            _ => 0,
        })
        .collect()
}

/// @brief Judges a trace byte by byte, as the words have to do.
///
/// @param seen The bits that were seen.
///
/// @param trace The trace.
///
/// @param unstable The positions that do not count.
///
/// @return How new it is.
fn slow(seen: &[u8], trace: &Trace<Classified>, unstable: &Positions) -> Novelty {
    let bytes = seen.iter().zip(trace.bits()).enumerate();
    bytes
        .filter(|(position, _)| !unstable.contains(*position))
        .map(|(_, (seen, bits))| match (*seen, *bits) {
            (_, 0) => Novelty::Nothing,
            (0, _) => Novelty::NewPosition,
            (seen, bits) if bits & !seen != 0 => Novelty::NewBucket,
            _ => Novelty::Nothing,
        })
        .max()
        .unwrap_or(Novelty::Nothing)
}

#[test]
fn each_table_has_the_ranges_of_its_definition() {
    let classic = [
        1..=1,
        2..=2,
        3..=3,
        4..=7,
        8..=15,
        16..=31,
        32..=127,
        128..=255,
    ];
    let v5 = [
        1..=1,
        2..=3,
        4..=7,
        8..=15,
        16..=31,
        32..=63,
        64..=127,
        128..=255,
    ];
    for (buckets, ranges) in [(Buckets::Classic, classic), (Buckets::V5, v5)] {
        assert_eq!(buckets.bit(0), 0);
        for count in 1..=255_u8 {
            let bit = ranges.iter().position(|range| range.contains(&count));
            assert_eq!(buckets.bit(count), 1 << bit.unwrap(), "{buckets:?} {count}");
        }
    }
    assert_eq!(Buckets::default(), Buckets::Classic);
    assert_eq!(Buckets::ALL, [Buckets::Classic, Buckets::V5]);
}

#[test]
fn every_byte_of_a_trace_is_classified() {
    let mut rng = Rng::from_seed(1);
    for buckets in Buckets::ALL {
        for len in LENGTHS {
            let counts = sparse(&mut rng, len);
            let trace = raw(&counts).classify(&buckets);
            let expected: Vec<u8> = counts.iter().map(|count| buckets.bit(*count)).collect();
            assert_eq!(trace.bits(), expected);
            let reached = counts.iter().filter(|count| **count != 0).count();
            assert_eq!((trace.len(), trace.reached()), (len, reached));
            assert_eq!(trace.is_empty(), len == 0);
        }
    }
}

#[test]
fn the_buffer_is_used_again_and_nothing_stays_in_it() {
    let mut trace = raw(&[255; 100]);
    let place = trace.counts().as_ptr();
    for _ in 0..3 {
        trace = trace.classify(&Buckets::V5).recycle();
        assert_eq!(trace, Trace::new());
        // If the buffer was given back, this gets it, or something else does.
        let other = vec![1_u8; 100];
        trace.reset(100);
        assert_eq!(other, [1; 100]);
        assert_eq!(trace.counts(), [0; 100]);
        assert_eq!(trace.counts().as_ptr(), place);
        trace.counts_mut().fill(3);
        trace.reset(100);
        assert_eq!(trace.reached(), 0, "a reset forgets the counts");
        trace.counts_mut().fill(3);
    }
}

#[test]
fn what_is_new_has_an_order() {
    assert!(Novelty::Nothing < Novelty::NewBucket);
    assert!(Novelty::NewBucket < Novelty::NewPosition);
    assert!(!Novelty::Nothing.is_new());
    assert!(Novelty::NewBucket.is_new() && Novelty::NewPosition.is_new());
}

#[test]
fn a_position_and_then_a_bucket_are_new_once() {
    let none = Positions::new(10);
    let mut seen = Seen::new(10);
    let mut merge = |position: usize, count| {
        let mut counts = [0; 10];
        counts[position] = count;
        let novelty = seen.merge(&classified(&counts), &none).unwrap();
        (novelty, seen.positions())
    };
    // The last position is in the word that is not whole.
    for (position, positions) in [(0, 1), (9, 2)] {
        assert_eq!(merge(position, 1), (Novelty::NewPosition, positions));
        assert_eq!(merge(position, 1), (Novelty::Nothing, positions));
        assert_eq!(merge(position, 40), (Novelty::NewBucket, positions));
        assert_eq!(merge(position, 100), (Novelty::Nothing, positions));
        assert_eq!(merge(position, 0), (Novelty::Nothing, positions));
    }
}

#[test]
fn a_new_position_counts_more_than_a_new_bucket() {
    let none = Positions::new(16);
    let mut seen = Seen::new(16);
    let mut counts = [0; 16];
    counts[0] = 1;
    seen.merge(&classified(&counts), &none).unwrap();
    // In either order, in one word and in two.
    for (bucket, position) in [(0, 1), (0, 15)] {
        let mut counts = [0; 16];
        counts[bucket] = 2;
        counts[position] = 1;
        let novelty = seen.judge(&classified(&counts), &none);
        assert_eq!(novelty, Ok(Novelty::NewPosition));
    }
}

#[test]
fn judging_changes_nothing_and_agrees_with_merging_and_with_bytes() {
    let mut rng = Rng::from_seed(2);
    for len in LENGTHS {
        let mut seen = Seen::new(len);
        let mut bits = vec![0; len];
        let mut unstable = Positions::new(len);
        for round in 0..60 {
            let trace = classified(&sparse(&mut rng, len));
            if round % 20 == 19 {
                let other = classified(&sparse(&mut rng, len));
                unstable.add_differences(&trace, &other).unwrap();
            }
            let expected = slow(&bits, &trace, &unstable);
            let before = seen.clone();
            assert_eq!(seen.judge(&trace, &unstable), Ok(expected));
            assert_eq!(seen, before);
            assert_eq!(seen.merge(&trace, &unstable), Ok(expected));
            for (position, bit) in trace.bits().iter().enumerate() {
                if !unstable.contains(position) {
                    bits[position] |= bit;
                }
            }
            let positions = bits.iter().filter(|bits| **bits != 0).count();
            assert_eq!(seen.positions(), positions);
            assert_eq!(seen.merge(&trace, &unstable), Ok(Novelty::Nothing));
        }
    }
}

#[test]
fn an_unstable_position_is_never_new() {
    let mut unstable = Positions::new(9);
    let quiet = classified(&[0; 9]);
    let noisy = classified(&[0, 0, 0, 7, 0, 0, 0, 0, 1]);
    unstable.add_differences(&quiet, &noisy).unwrap();
    let mut seen = Seen::new(9);
    assert_eq!(seen.merge(&noisy, &unstable), Ok(Novelty::Nothing));
    assert_eq!(seen.positions(), 0);
    let both = classified(&[0, 0, 0, 7, 1, 0, 0, 0, 1]);
    assert_eq!(seen.merge(&both, &unstable), Ok(Novelty::NewPosition));
    assert_eq!(seen.positions(), 1);
}

#[test]
fn a_set_has_each_position_once() {
    let first = classified(&[1, 0, 3, 0, 0, 0, 0, 0, 200]);
    let second = classified(&[1, 1, 4, 0, 0, 0, 0, 0, 0]);
    let mut set = Positions::new(9);
    set.add_differences(&first, &second).unwrap();
    set.add_differences(&second, &first).unwrap();
    let members = |set: &Positions| {
        (0..20)
            .filter(|position| set.contains(*position))
            .collect::<Vec<_>>()
    };
    assert_eq!((members(&set), set.count()), (vec![1, 2, 8], 3));
    // Position 0 was reached by both, and 1 only by the second.
    assert_eq!(set.count_with(&first), Ok(4));

    let mut all = Positions::new(9);
    let third = classified(&[0; 9]);
    all.add_differences(&first, &third).unwrap();
    assert_eq!(members(&all), [0, 2, 8]);
    all.add_all(&set).unwrap();
    assert_eq!((members(&all), all.count()), (vec![0, 1, 2, 8], 4));
    all.add_all(&set).unwrap();
    assert_eq!(all.count(), 4);
    all.clear();
    assert_eq!(all, Positions::new(9));
}

#[test]
fn lengths_that_do_not_agree_are_an_error_and_change_nothing() {
    let four = classified(&[1; 4]);
    for len in [0, 3, 5, 8] {
        let mismatch = |expected, found| Err(LengthMismatch { expected, found });
        let other = classified(&vec![9; len]);
        let mut seen = Seen::new(4);
        let none = Positions::new(4);
        assert_eq!(seen.judge(&other, &none), mismatch(4, len));
        assert_eq!(seen.merge(&other, &none), mismatch(4, len));
        let short = Positions::new(len);
        assert_eq!(seen.judge(&four, &short), mismatch(4, len));
        assert_eq!(seen.merge(&four, &short), mismatch(4, len));
        assert_eq!((seen.positions(), seen.map_len()), (0, 4));

        let mut set = Positions::new(4);
        for result in [
            set.add_differences(&four, &other),
            set.add_differences(&other, &four),
            set.add_all(&short),
            set.count_with(&other).map(drop),
        ] {
            assert_eq!(
                result,
                Err(LengthMismatch {
                    expected: 4,
                    found: len
                })
            );
        }
        assert_eq!((set.count(), set.map_len()), (0, 4));
    }
    let error = LengthMismatch {
        expected: 4,
        found: 3,
    };
    assert_eq!(error.to_string(), "expected 4 positions of coverage, got 3");
}

#[test]
fn what_was_reached_can_be_written_down_and_made_again() {
    let (first, second) = (classified(&[1, 0, 9, 0, 3]), classified(&[1, 1, 9, 0, 4]));
    let again = Trace::from_bits(first.bits().to_vec()).unwrap();
    assert_eq!(again, first);
    assert_eq!(Trace::from_bits(vec![1, 3]), None, "two buckets");

    let mut set = Positions::new(5);
    set.add_differences(&first, &second).unwrap();
    assert_eq!(set.count(), 2);
    assert_eq!(Positions::from_marks(set.marks().to_vec()), set);
    // A mark is a mark, whatever its number is.
    assert_eq!(Positions::from_marks(vec![0, 1, 0, 0, 7]), set);

    let mut seen = Seen::new(5);
    seen.merge(&first, &Positions::new(5)).unwrap();
    assert_eq!(Seen::from_bits(seen.bits().to_vec()), seen);

    let path = first.path(&set).unwrap();
    assert_eq!(PathId::from_number(path.number()), path);
}
