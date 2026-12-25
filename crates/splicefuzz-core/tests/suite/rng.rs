/*
 * @file rng.rs
 * @brief The generator against its references, and the values it promises.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

//! @brief The generator against its references, and the values it promises.

use std::num::{NonZeroU32, NonZeroU64, NonZeroUsize};

use rand_xoshiro::rand_core::{Rng as _, SeedableRng as _};
use rand_xoshiro::{SplitMix64, Xoshiro256PlusPlus};
use splicefuzz_core::rng::{Rng, Streams, ZeroStateError};

/// @brief Seeds with few bits, with all of them, and with a mix.
const SEEDS: [u64; 6] = [0, 1, 42, 1 << 63, 0x0123_4567_89ab_cdef, u64::MAX];

/// @brief Makes a bound.
///
/// @param value The bound, not 0.
///
/// @return The bound.
fn bound(value: u64) -> NonZeroU64 {
    NonZeroU64::new(value).unwrap()
}

/// @brief Copies a generator, which its type does not allow directly.
///
/// @param rng The generator.
///
/// @return One with the same state.
fn copy(rng: &Rng) -> Rng {
    Rng::from_state(rng.state()).unwrap()
}

/// @brief Counts how many outputs separate two states of a generator.
///
/// @param before The first state.
///
/// @param after The second one.
///
/// @return The number of outputs.
fn outputs_between(before: &Rng, after: &Rng) -> usize {
    let mut rng = copy(before);
    (0..1000)
        .find(|_| {
            let found = rng == *after;
            rng.next_u64();
            found
        })
        .expect("the second state follows the first")
}

#[test]
fn splitmix64_fills_the_state() {
    // The outputs of the reference implementation for this seed.
    assert_eq!(
        Rng::from_seed(1_234_567).state(),
        [
            6_457_827_717_110_365_317,
            3_203_168_211_198_807_973,
            9_817_491_932_198_370_423,
            4_593_380_528_125_082_431,
        ]
    );
    for seed in SEEDS {
        let mut reference = SplitMix64::from_seed(seed.to_le_bytes());
        assert_eq!(
            Rng::from_seed(seed).state(),
            [(); 4].map(|()| reference.next_u64()),
            "{seed}"
        );
    }
}

#[test]
fn reference_vector() {
    // The outputs of the reference implementation for the state 1, 2, 3, 4.
    let mut rng = Rng::from_state([1, 2, 3, 4]).unwrap();
    for expected in [
        41_943_041,
        58_720_359,
        3_588_806_011_781_223,
        3_591_011_842_654_386,
        9_228_616_714_210_784_205,
        9_973_669_472_204_895_162,
        14_011_001_112_246_962_877,
        12_406_186_145_184_390_807,
        15_849_039_046_786_891_736,
        10_450_023_813_501_588_000,
    ] {
        assert_eq!(rng.next_u64(), expected);
    }
}

#[test]
fn agrees_with_rand_xoshiro() {
    for seed in SEEDS {
        let mut rng = Rng::from_seed(seed);
        let mut reference = Xoshiro256PlusPlus::seed_from_u64(seed);
        for at in 0..10_000 {
            assert_eq!(rng.next_u64(), reference.next_u64(), "{seed}, {at}");
        }
        for jumps in 1..4 {
            rng.jump();
            reference.jump();
            for at in 0..1000 {
                assert_eq!(
                    rng.next_u64(),
                    reference.next_u64(),
                    "{seed}, {jumps}, {at}"
                );
            }
        }
    }
}

/// @brief What the functions give from the beginning of a seed.
struct Pinned {
    /// @brief The seed.
    seed: u64,
    /// @brief `next_u64`.
    next: [u64; 4],
    /// @brief `below(6)`, which takes one output each time here.
    below_6: [u64; 12],
    /// @brief `below(1000003)`, `below_u32` and `index` with the same bound.
    below_1000003: [u64; 5],
    /// @brief `below(2^63 + 1)`, which discards almost half of the outputs.
    below_half: [u64; 4],
    /// @brief How many outputs those four took.
    below_half_outputs: usize,
    /// @brief `chance(1, 3)`, the first one in the most significant bit.
    chance: u16,
    /// @brief `fill` on eleven bytes.
    fill: [u8; 11],
    /// @brief The first output of the first three streams.
    streams: [u64; 3],
}

/// @brief The values that a release never changes.
///
/// They were computed with another implementation, written in Python for this
/// purpose. If this table fails, campaigns that were recorded cannot be
/// repeated: the code is wrong, not the table.
const PINNED: [Pinned; 3] = [
    Pinned {
        seed: 0,
        next: [
            0x5317_5d61_490b_23df,
            0x61da_6f3d_c380_d507,
            0x5c0f_df91_ec9a_7bfc,
            0x02ee_bf8c_3bbe_5e1a,
        ],
        below_6: [1, 2, 2, 0, 2, 0, 5, 5, 1, 0, 1, 0],
        below_1000003: [324_576, 382_240, 359_618, 11_455, 495_271],
        below_half: [
            0x298b_aeb0_a485_91ef,
            0x30ed_379e_e1c0_6a83,
            0x6dba_4863_ad5a_8137,
            0x25be_d050_11c4_f87f,
        ],
        below_half_outputs: 9,
        chance: 0b1001_0100_1111_1110,
        fill: [
            0xdf, 0x23, 0x0b, 0x49, 0x61, 0x5d, 0x17, 0x53, 0x07, 0xd5, 0x80,
        ],
        streams: [
            0x5317_5d61_490b_23df,
            0x2107_d23f_5380_538b,
            0x5eb5_1634_dfbd_105b,
        ],
    },
    Pinned {
        seed: 1,
        next: [
            0xcfc5_d07f_6f03_c29b,
            0xbf42_4132_963f_e08d,
            0x19a3_7d57_57aa_f520,
            0xbf08_119f_05cd_56d6,
        ],
        below_6: [4, 4, 0, 4, 1, 3, 5, 3, 0, 0, 5, 2],
        below_1000003: [811_614, 747_106, 100_151, 746_219, 184_679],
        below_half: [
            0x5f84_08cf_82e6_ab6b,
            0x2bf7_d76e_cfb6_7fd9,
            0x3281_9d27_7728_2824,
            0x1403_2d54_7a14_545d,
        ],
        below_half_outputs: 16,
        chance: 0b0010_1000_1100_1011,
        fill: [
            0x9b, 0xc2, 0x03, 0x6f, 0x7f, 0xd0, 0xc5, 0xcf, 0x8d, 0xe0, 0x3f,
        ],
        streams: [
            0xcfc5_d07f_6f03_c29b,
            0xdafd_92f1_adff_c5b9,
            0xcf14_ec0c_d233_20f2,
        ],
    },
    Pinned {
        seed: u64::MAX,
        next: [
            0x56cc_f8ce_948e_27b2,
            0xe685_8843_2e5a_5b90,
            0xe3e9_b5a4_8119_ca8b,
            0x460f_1949_5532_ae73,
        ],
        below_6: [2, 5, 5, 1, 3, 2, 5, 2, 3, 5, 2, 3],
        below_1000003: [339_066, 900_477, 890_287, 273_668, 655_613],
        below_half: [
            0x7342_c421_972d_2dc8,
            0x2307_8ca4_aa99_5739,
            0x7121_da3e_f453_9fb4,
            0x3e49_fed5_a63d_9eff,
        ],
        below_half_outputs: 8,
        chance: 0b0001_0000_0000_0111,
        fill: [
            0xb2, 0x27, 0x8e, 0x94, 0xce, 0xf8, 0xcc, 0x56, 0x90, 0x5b, 0x5a,
        ],
        streams: [
            0x56cc_f8ce_948e_27b2,
            0x8ee9_026a_76b5_ebf2,
            0xf829_0904_371d_bac5,
        ],
    },
];

#[test]
fn pinned_values() {
    for pinned in PINNED {
        let start = Rng::from_seed(pinned.seed);
        let start = || copy(&start);

        let mut rng = start();
        assert_eq!(pinned.next.map(|_| rng.next_u64()), pinned.next);
        assert_eq!(outputs_between(&start(), &rng), 4);

        let mut rng = start();
        assert_eq!(pinned.below_6.map(|_| rng.below(bound(6))), pinned.below_6);
        assert_eq!(outputs_between(&start(), &rng), 12);

        let expected = pinned.below_1000003;
        let mut rng = start();
        assert_eq!(expected.map(|_| rng.below(bound(1_000_003))), expected);
        assert_eq!(outputs_between(&start(), &rng), 5);
        let mut rng = start();
        let small = NonZeroU32::new(1_000_003).unwrap();
        assert_eq!(expected.map(|_| u64::from(rng.below_u32(small))), expected);
        assert_eq!(outputs_between(&start(), &rng), 5);
        let mut rng = start();
        let len = NonZeroUsize::new(1_000_003).unwrap();
        assert_eq!(
            expected.map(|_| u64::try_from(rng.index(len)).unwrap()),
            expected
        );
        assert_eq!(outputs_between(&start(), &rng), 5);

        let mut rng = start();
        let half = bound((1 << 63) + 1);
        assert_eq!(
            pinned.below_half.map(|_| rng.below(half)),
            pinned.below_half
        );
        assert_eq!(outputs_between(&start(), &rng), pinned.below_half_outputs);

        let mut rng = start();
        let chance = (0..16).fold(0, |bits, _| {
            (bits << 1) | u16::from(rng.chance(1, bound(3)))
        });
        assert_eq!(chance, pinned.chance);
        assert_eq!(outputs_between(&start(), &rng), 16);

        let mut rng = start();
        let mut bytes = [0; 11];
        rng.fill(&mut bytes);
        assert_eq!(bytes, pinned.fill);
        assert_eq!(outputs_between(&start(), &rng), 2);

        let mut rng = start();
        for expected in pinned.streams {
            assert_eq!(copy(&rng).next_u64(), expected);
            rng.jump();
        }
        let mut streams = Streams::from_seed(pinned.seed);
        assert_eq!(streams.selection.next_u64(), pinned.streams[0]);
        assert_eq!(streams.mutation.next_u64(), pinned.streams[1]);
    }
}

#[test]
fn numbers_stay_below_their_bound() {
    let mut bounds = vec![1, 2, 3, u64::MAX - 1, u64::MAX];
    for exponent in 2..64 {
        let power = 1_u64 << exponent;
        bounds.extend([power - 1, power, power + 1]);
    }
    let mut rng = Rng::from_seed(3);
    for value in bounds {
        let mut largest = 0;
        for _ in 0..200 {
            let drawn = rng.below(bound(value));
            assert!(drawn < value, "{drawn} of {value}");
            largest = largest.max(drawn);
        }
        // All of 200 draws in the lower half has a probability of 2^-200 for an
        // even bound, and (2/3)^200 for 3.
        assert!(largest >= value / 2, "{largest} of {value}");
        if let Ok(value) = u32::try_from(value) {
            assert!(rng.below_u32(NonZeroU32::new(value).unwrap()) < value);
        }
    }
}

#[test]
fn powers_of_two_take_one_output() {
    for exponent in 0..64 {
        let start = Rng::from_seed(exponent);
        let mut rng = copy(&start);
        for _ in 0..50 {
            rng.below(bound(1 << exponent));
        }
        assert_eq!(outputs_between(&start, &rng), 50, "2^{exponent}");
    }
}

/// @brief Asserts that three counts are compatible with equal probabilities.
///
/// The statistic is the sum of (count - expected)^2 / expected. For three
/// classes it follows a chi-square distribution with two degrees of freedom,
/// where the probability of exceeding x is exp(-x / 2). At 28 that is 8.3e-7: a
/// correct generator fails for about one seed in a million. The seeds of the
/// tests are fixed, so one that passes always does.
///
/// @param counts How often each class was drawn.
fn assert_uniform(counts: [u64; 3]) {
    let expected = counts.iter().sum::<u64>() / 3;
    let squares: u64 = counts
        .iter()
        .map(|count| count.abs_diff(expected).pow(2))
        .sum();
    assert!(squares < 28 * expected, "{counts:?}");
}

#[test]
fn draws_are_uniform() {
    for seed in SEEDS {
        let mut rng = Rng::from_seed(seed);
        let mut counts = [0; 3];
        for _ in 0..30_000 {
            counts[usize::try_from(rng.below(bound(3))).unwrap()] += 1;
        }
        assert_uniform(counts);

        // With a bound of 3 the bias of a wrong method is too small to be seen.
        // With 3 * 2^62 it is not. The remainder of a division would fall in the
        // first third half of the time, and a product without rejection would
        // be a multiple of 3 half of the time.
        let mut thirds = [0; 3];
        let mut remainders = [0; 3];
        for _ in 0..30_000 {
            let drawn = rng.below(bound(3 << 62));
            thirds[usize::try_from(drawn >> 62).unwrap()] += 1;
            remainders[usize::try_from(drawn % 3).unwrap()] += 1;
        }
        assert_uniform(thirds);
        assert_uniform(remainders);

        // Two thirds of the answers are "no". Split in halves they give the
        // statistic of two classes, which exceeds 28 even less often.
        let yes = (0..30_000)
            .filter(|_| rng.chance(1, bound(3)))
            .count()
            .try_into()
            .unwrap();
        let no = 30_000 - yes;
        assert_uniform([no / 2, no - no / 2, yes]);
    }
}

#[test]
fn certain_answers() {
    let start = Rng::from_seed(5);
    let mut rng = copy(&start);
    for _ in 0..100 {
        assert!(!rng.chance(0, bound(7)));
        assert!(rng.chance(7, bound(7)));
        assert!(rng.chance(u64::MAX, bound(7)));
    }
    assert_eq!(outputs_between(&start, &rng), 300);
}

#[test]
fn filling_takes_one_output_for_eight_bytes() {
    let start = Rng::from_seed(6);
    let mut long = [0; 40];
    copy(&start).fill(&mut long);
    for len in 0..=40 {
        let mut rng = copy(&start);
        let mut bytes = vec![0; len];
        rng.fill(&mut bytes);
        assert_eq!(bytes, long[..len]);
        assert_eq!(outputs_between(&start, &rng), len.div_ceil(8));
    }
}

#[test]
fn streams_differ() {
    for seed in SEEDS {
        let mut base = Rng::from_seed(seed);
        let mut seen = std::collections::BTreeSet::new();
        for _ in 0..8 {
            let mut stream = copy(&base);
            seen.extend((0..100).map(|_| stream.next_u64()));
            base.jump();
        }
        // No output of one stream is an output of another either.
        assert_eq!(seen.len(), 800, "{seed}");
    }
}

#[test]
fn a_saved_state_continues() {
    let mut rng = Rng::from_seed(9);
    rng.fill(&mut [0; 100]);
    let mut restored = Rng::from_state(rng.state()).unwrap();
    assert_eq!(restored, rng);
    assert_eq!(restored.next_u64(), rng.next_u64());
}

#[test]
fn the_state_of_zeros_is_refused() {
    assert_eq!(Rng::from_state([0; 4]), Err(ZeroStateError));
    assert!(Rng::from_state([0, 0, 0, 1]).is_ok());
    assert_eq!(
        ZeroStateError.to_string(),
        "the state of the random generator is all zeros"
    );
}
