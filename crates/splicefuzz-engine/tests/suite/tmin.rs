/*
 * @file tmin.rs
 * @brief Tests of making an input smaller, with a target that does what its input says.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.7.0
 * @copyright Apache-2.0
 */

//! @brief Tests of making an input smaller, with a target that does what its input says.

use std::error::Error as _;

use splicefuzz_core::rng::Rng;
use splicefuzz_core::{Resource, Signal, Verdict};
use splicefuzz_engine::{
    Minimized, Oracle, SameEdges, SameSignature, TminConfig, TminEnd, TminError, tmin,
};
use splicefuzz_triage::{Signature, SignaturePolicy};

use crate::scripted::Scripted;

/// @brief Gives a configuration with a budget.
///
/// @param budget The budget.
///
/// @return The configuration.
fn with_budget(budget: u64) -> TminConfig {
    TminConfig {
        budget,
        ..TminConfig::default()
    }
}

/// @brief Makes an input smaller and checks what holds for any.
///
/// @param input The input.
///
/// @param oracle Decides what is kept.
///
/// @param config How often the target is run.
///
/// @return The result.
fn reduce<O: Oracle>(input: &[u8], oracle: &O, config: TminConfig) -> Minimized<O::Kept> {
    let mut target = Scripted::default();
    let result = tmin(&mut target, input, oracle, config).unwrap();
    assert_eq!(target.runs, u64::from(result.checks) + result.candidates);
    assert!(result.bytes.len() <= input.len());
    assert!(result.accepted + result.others <= result.candidates);
    // It is never something that was not run.
    assert!(target.inputs.contains(&result.bytes));
    result
}

/// @brief The same with the default signature and configuration.
///
/// @param input The input.
///
/// @return The result.
fn smaller(input: &[u8]) -> Minimized<Signature> {
    reduce(input, &SameSignature::default(), TminConfig::default())
}

#[test]
fn only_what_the_signature_needs_stays() {
    let result = smaller(b"some text !f and more of it");
    assert_eq!(result.bytes, b"!f");
    assert_eq!(result.kept.frames(), ["f"]);
    assert_eq!(result.end, TminEnd::FixedPoint);
    assert_eq!(result.checks, 3);
    // Without its last byte it is a crash in another function.
    assert!(result.others > 0);
    // Bytes that cannot go are made simple. This policy does not look at the function.
    let kind = SameSignature(SignaturePolicy {
        frames: 0,
        ..SignaturePolicy::default()
    });
    assert_eq!(reduce(b"a!f", &kind, TminConfig::default()).bytes, b"!");
}

#[test]
fn the_order_is_from_large_to_small_and_from_the_end() {
    let mut target = Scripted::default();
    let oracle = SameSignature::default();
    tmin(&mut target, b"abcd$", &oracle, TminConfig::default()).unwrap();
    let inputs: Vec<String> = target.inputs[3..]
        .iter()
        .map(|input| String::from_utf8(input.clone()).unwrap())
        .collect();
    assert_eq!(inputs[0], "");
    assert_eq!(inputs[1].len(), 3);
    assert_eq!(inputs.last().unwrap().len(), 1);
}

#[test]
fn an_input_that_is_minimal_stays_as_it_is() {
    for input in [&b"$"[..], b"!f", b"?"] {
        let result = smaller(input);
        assert_eq!((result.bytes.as_slice(), result.accepted), (input, 0));
        assert_eq!(result.end, TminEnd::FixedPoint);
    }
}

#[test]
fn an_empty_input_can_be_kept() {
    let result = reduce(b"", &AnyEnd, TminConfig::default());
    assert_eq!((result.bytes.len(), result.candidates), (0, 0));
    assert_eq!(result.end, TminEnd::FixedPoint);
    let result = reduce(b"abc", &AnyEnd, TminConfig::default());
    assert_eq!((result.bytes.len(), result.candidates), (0, 1));
}

/// @brief An oracle that is happy with everything.
struct AnyEnd;

impl Oracle for AnyEnd {
    type Kept = ();

    fn learn(&self, _: &splicefuzz_engine::Run<'_>) -> Option<()> {
        Some(())
    }

    fn check(&self, (): &mut (), _: &splicefuzz_engine::Run<'_>) -> bool {
        true
    }

    fn holds(&self, (): &(), _: &splicefuzz_engine::Run<'_>) -> bool {
        true
    }
}

#[test]
fn the_budget_holds_and_is_said() {
    let input = b"some text !f and more";
    let oracle = SameSignature::default();
    let whole = smaller(input);
    for budget in 0..whole.candidates {
        let result = reduce(input, &oracle, with_budget(budget));
        assert_eq!(result.candidates, budget);
        assert_eq!(result.end, TminEnd::Budget);
        assert_eq!(result.kept, whole.kept);
    }
    assert_eq!(reduce(input, &oracle, with_budget(0)).bytes, input);
    let result = reduce(input, &oracle, with_budget(whole.candidates));
    assert_eq!(result, whole);
}

#[test]
fn a_hang_has_a_budget_of_its_own() {
    let config = TminConfig {
        budget: 1000,
        hang_budget: 2,
        ..TminConfig::default()
    };
    let result = reduce(b"a long ? hang", &SameSignature::default(), config);
    assert_eq!((result.candidates, result.end), (2, TminEnd::Budget));
    assert_eq!(result.verdict, Verdict::TimedOut);
}

#[test]
fn an_input_that_shows_nothing_or_not_always_the_same_is_refused() {
    let completed = Verdict::Completed { exit_code: 0 };
    let first = Verdict::Crashed {
        signal: Signal::new(11).unwrap(),
    };
    let signature = SameSignature::default();
    let refuse = |input: &[u8]| {
        let mut target = Scripted::default();
        let error = tmin(&mut target, input, &signature, TminConfig::default()).unwrap_err();
        (error, target.runs)
    };
    let (error, runs) = refuse(b"fine");
    assert_eq!(error, TminError::Nothing { verdict: completed });
    assert_eq!(runs, 1);
    assert!(error.source().is_none());
    // A report without a crash is no signature either.
    assert_eq!(refuse(b"~").0, TminError::Nothing { verdict: completed });

    // A limit of the fuzzer is no crash.
    let over = Verdict::LimitReached {
        resource: Resource::FileSize,
    };
    assert_eq!(refuse(b"^").0, TminError::Nothing { verdict: over });

    let (error, runs) = refuse(b"%");
    let expected = TminError::Unstable {
        first,
        run: 2,
        verdict: completed,
    };
    assert_eq!((&error, runs), (&expected, 2));
    assert_eq!(
        error.to_string(),
        "run 2 of the input was not like the first one"
    );

    let (error, _) = refuse(b"#");
    assert_eq!(error, TminError::Executor(std::fmt::Error));
    assert!(error.source().is_some());

    for input in [&b"$"[..], b"?", b"^", b""] {
        let mut target = Scripted::default();
        let error = tmin(&mut target, input, &SameEdges, TminConfig::default()).unwrap_err();
        assert!(matches!(error, TminError::Nothing { .. }), "{input:?}");
        assert!(error.to_string().contains("anything to keep"));
    }
    // It crashes, but not each time.
    let mut target = Scripted {
        runs: 1,
        ..Scripted::default()
    };
    let error = tmin(&mut target, b"%", &SameEdges, TminConfig::default()).unwrap_err();
    assert!(matches!(error, TminError::Unstable { run: 2, .. }));
}

#[test]
fn an_input_over_a_limit_is_never_a_smaller_one() {
    // Without its first byte the crash is gone, and what is left goes over the limit.
    let result = smaller(b"!^");
    assert_eq!((result.bytes.as_slice(), result.accepted), (&b"!^"[..], 0));
    let mut target = Scripted::default();
    let oracle = SameSignature::default();
    tmin(&mut target, b"!^", &oracle, TminConfig::default()).unwrap();
    assert!(target.inputs.contains(&b"^".to_vec()));
}

#[test]
fn an_error_in_the_middle_is_an_error() {
    // Without its first byte the target cannot be run.
    let mut target = Scripted::default();
    let error = tmin(
        &mut target,
        b"!#",
        &SameSignature::default(),
        TminConfig::default(),
    );
    assert_eq!(error.unwrap_err(), TminError::Executor(std::fmt::Error));
}

#[test]
fn the_edges_stay_and_their_counts_do_not() {
    let result = reduce(b"abcabcaaaa", &SameEdges, TminConfig::default());
    let mut bytes = result.bytes.clone();
    bytes.sort_unstable();
    assert_eq!(bytes, b"abc");
    let positions: Vec<usize> = b"abc".iter().map(|byte| usize::from(*byte)).collect();
    assert_eq!(result.kept.always, positions);
    assert_eq!(result.kept.sometimes, [0; 0]);
}

#[test]
fn an_edge_that_is_not_always_reached_does_not_count() {
    let result = reduce(b"aa&aa", &SameEdges, TminConfig::default());
    assert_eq!(result.kept.sometimes, [255]);
    let mut bytes = result.bytes;
    bytes.sort_unstable();
    assert_eq!(bytes, b"&a");
}

#[test]
fn the_same_input_gives_the_same_result() {
    let mut rng = Rng::from_seed(7);
    for _ in 0..200 {
        let length = rng.next_u64() % 40;
        let input: Vec<u8> = (0..length)
            .map(|_| b"abcdef!$?"[usize::try_from(rng.next_u64() % 9).unwrap()])
            .chain(*b"!")
            .collect();
        let first = smaller(&input);
        assert_eq!(first, smaller(&input));
        // At a fixed point there is nothing left to do.
        let again = smaller(&first.bytes);
        assert_eq!((&again.bytes, again.accepted), (&first.bytes, 0));
        assert_eq!(again.kept, first.kept);
    }
}
