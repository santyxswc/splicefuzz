/*
 * @file cmin.rs
 * @brief Tests of the choice of inputs, with a target that is a table.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.5.0
 * @copyright Apache-2.0
 */

//! @brief Tests of the choice of inputs, with a target that is a table.

use std::collections::BTreeSet;
use std::fmt;
use std::time::Duration;

use splicefuzz_core::coverage::{Buckets, Raw, Trace};
use splicefuzz_core::rng::Rng;
use splicefuzz_core::{Resource, Signal, Verdict};
use splicefuzz_engine::{CminConfig, Execution, Executor, Fate, Reduced, cmin};

/// @brief How many positions the target has.
const POSITIONS: usize = 64;

/// @brief A target that visits the position of each byte of its input. Four bytes
/// do something else: `!` crashes, `?` hangs, `^` goes over a limit, and `~` visits the last position only
/// in the first run of two.
#[derive(Default)]
struct Visits {
    /// @brief How often it was run.
    runs: u64,
}

impl Executor for Visits {
    type Error = fmt::Error;

    fn map_len(&self) -> usize {
        POSITIONS
    }

    fn run(&mut self, input: &[u8], trace: &mut Trace<Raw>) -> Result<Execution, fmt::Error> {
        self.runs += 1;
        trace.reset(POSITIONS);
        let mut verdict = Verdict::Completed { exit_code: 1 };
        for byte in input {
            match byte {
                b'!' => {
                    let signal = Signal::new(6).unwrap();
                    verdict = Verdict::Crashed { signal };
                }
                b'?' => verdict = Verdict::TimedOut,
                b'^' => {
                    let resource = Resource::FileSize;
                    verdict = Verdict::LimitReached { resource };
                }
                b'#' => return Err(fmt::Error),
                b'~' if self.runs.is_multiple_of(2) => {}
                byte => trace.counts_mut()[usize::from(*byte) % POSITIONS] += 1,
            }
        }
        Ok(Execution::firm(verdict, Duration::ZERO))
    }

    fn diagnostics(&self) -> &[u8] {
        b""
    }
}

/// @brief Reduces inputs and checks the numbers that hold for any.
///
/// @param inputs The inputs.
///
/// @param config How it is done.
///
/// @return The result.
fn reduce(inputs: &[&[u8]], config: CminConfig) -> Reduced {
    let mut target = Visits::default();
    let reduced = cmin(&mut target, inputs, config).unwrap();
    assert_eq!(reduced.executions, target.runs);
    assert_eq!(reduced.fates.len(), inputs.len());
    reduced
}

/// @brief Lists the inputs that are kept.
///
/// @param inputs The inputs.
///
/// @param reduced The result.
///
/// @return They, in their order.
fn kept<'a>(inputs: &[&'a [u8]], reduced: &Reduced) -> Vec<&'a [u8]> {
    let fates = inputs.iter().zip(&reduced.fates);
    fates
        .filter(|(_, fate)| **fate == Fate::Kept)
        .map(|(input, _)| *input)
        .collect()
}

/// @brief Lists what inputs reach together.
///
/// @param inputs The inputs.
///
/// @param buckets The table.
///
/// @return The pairs of a position and the bit of its bucket.
fn reached(inputs: &[&[u8]], buckets: Buckets) -> BTreeSet<(usize, u8)> {
    let mut pairs = BTreeSet::new();
    for input in inputs {
        let mut trace = Trace::new();
        Visits::default().run(input, &mut trace).unwrap();
        let trace = trace.classify(&buckets);
        let bits = trace.bits().iter().copied().enumerate();
        pairs.extend(bits.filter(|(_, bit)| *bit != 0));
    }
    pairs
}

#[test]
fn the_smallest_input_of_each_pair_is_enough() {
    let inputs: [&[u8]; 6] = [b"aabb", b"ab", b"abab", b"ba", b"a", b""];
    let reduced = reduce(&inputs, CminConfig::default());
    // `ab` comes before `ba`, and `aabb` before `abab`.
    assert_eq!(kept(&inputs, &reduced), [&b"aabb"[..], b"ab"]);
    assert_eq!((reduced.positions, reduced.pairs), (2, 4));
    assert_eq!(reduced.executions, 12);
    assert_eq!(reduced.unstable, []);
}

#[test]
fn an_input_that_became_unnecessary_is_left_out() {
    // The first one reaches most and is taken first. The other two are needed for
    // `e` and `f`, and then have all of it.
    let inputs: [&[u8]; 3] = [b"abcd", b"abe", b"cdf"];
    let reduced = reduce(&inputs, CminConfig::default());
    assert_eq!(kept(&inputs, &reduced), [&b"abcd"[..], b"abe", b"cdf"][1..]);
}

#[test]
fn an_input_that_does_not_complete_is_not_kept_and_does_not_count() {
    let inputs: [&[u8]; 5] = [b"x!", b"a", b"y?", b"b", b"z^"];
    let reduced = reduce(&inputs, CminConfig::default());
    let signal = Signal::new(6).unwrap();
    assert_eq!(
        reduced.fates,
        [
            Fate::Crashed { signal },
            Fate::Kept,
            Fate::TimedOut,
            Fate::Kept,
            Fate::LimitReached {
                resource: Resource::FileSize
            }
        ]
    );
    assert_eq!((reduced.positions, reduced.pairs), (2, 2));
    assert_eq!(reduced.executions, 7, "they are not run again");
}

#[test]
fn an_input_that_changes_is_named_and_counts_as_in_its_first_run() {
    let inputs: [&[u8]; 3] = [b"c", b"a~", b"ab"];
    let reduced = reduce(&inputs, CminConfig::default());
    assert_eq!(reduced.unstable, [1]);
    assert_eq!(reduced.pairs, 4);
    // Nobody looks without a second run.
    let config = CminConfig {
        check: false,
        ..CminConfig::default()
    };
    let reduced = reduce(&inputs, config);
    assert_eq!(reduced.unstable, []);
    assert_eq!(reduced.executions, 3);
}

#[test]
fn an_input_that_crashes_only_the_second_time_is_not_kept() {
    /// @brief Crashes in its second run.
    struct Later(u8);
    impl Executor for Later {
        type Error = fmt::Error;

        fn map_len(&self) -> usize {
            1
        }

        fn run(&mut self, _: &[u8], trace: &mut Trace<Raw>) -> Result<Execution, fmt::Error> {
            self.0 += 1;
            trace.reset(1);
            trace.counts_mut()[0] = 1;
            let verdict = if self.0 == 2 {
                Verdict::TimedOut
            } else {
                Verdict::Completed { exit_code: 0 }
            };
            Ok(Execution::firm(verdict, Duration::ZERO))
        }

        fn diagnostics(&self) -> &[u8] {
            b""
        }
    }
    let reduced = cmin(&mut Later(0), &[b"a"], CminConfig::default()).unwrap();
    assert_eq!(reduced.fates, [Fate::TimedOut]);
    assert_eq!((reduced.pairs, reduced.unstable), (0, vec![]));
}

#[test]
fn nothing_gives_nothing_and_an_error_is_passed_on() {
    let reduced = reduce(&[], CminConfig::default());
    assert_eq!((reduced.fates, reduced.executions), (vec![], 0));
    // An input that reaches nothing is not needed.
    assert_eq!(reduce(&[b""], CminConfig::default()).fates, [Fate::Covered]);
    let inputs: [&[u8]; 2] = [b"a", b"b#"];
    let error = cmin(&mut Visits::default(), &inputs, CminConfig::default());
    assert_eq!(error, Err(fmt::Error));
}

#[test]
fn any_set_is_covered_without_an_input_too_many() {
    let mut rng = Rng::from_seed(3);
    for round in 0..300 {
        let mut inputs: Vec<Vec<u8>> = (0..40)
            .map(|_| {
                let mut input = vec![0; rng.index(12.try_into().unwrap())];
                rng.fill(&mut input);
                input.iter_mut().map(|byte| b'a' + *byte % 24).collect()
            })
            .collect();
        for buckets in Buckets::ALL {
            let config = CminConfig {
                buckets,
                ..CminConfig::default()
            };
            let given: Vec<&[u8]> = inputs.iter().map(Vec::as_slice).collect();
            let reduced = reduce(&given, config);
            let few = kept(&given, &reduced);
            let whole = reached(&given, buckets);
            assert_eq!(reached(&few, buckets), whole, "round {round}");
            assert_eq!(reduced.pairs, whole.len());
            // Without any of them something is missing, and so a second time
            // removes nothing.
            for at in 0..few.len() {
                let mut fewer = few.clone();
                fewer.remove(at);
                assert_ne!(reached(&fewer, buckets), whole);
            }
            assert_eq!(kept(&few, &reduce(&few, config)), few);
        }
        // The order matters only among inputs of the same size.
        let count = |inputs: &[Vec<u8>]| {
            let given: Vec<&[u8]> = inputs.iter().map(Vec::as_slice).collect();
            kept(&given, &reduce(&given, CminConfig::default()))
                .into_iter()
                .map(<[u8]>::to_vec)
                .collect::<BTreeSet<_>>()
        };
        inputs.sort();
        let sorted = count(&inputs);
        inputs.sort_by_key(Vec::len);
        assert_eq!(count(&inputs), sorted);
    }
}
