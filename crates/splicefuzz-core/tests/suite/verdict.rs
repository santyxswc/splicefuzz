/*
 * @file verdict.rs
 * @brief Tests of the verdict and of the signal number.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

//! @brief Tests of the verdict and of the signal number.

use splicefuzz_core::{Signal, Verdict};

#[test]
fn a_signal_is_a_number_from_1_to_64() {
    for number in 0..=u8::MAX {
        let expected = (1..=64).contains(&number).then_some(number);
        assert_eq!(Signal::new(number).map(Signal::number), expected);
    }
}

#[test]
fn no_exit_code_is_a_finding() {
    for exit_code in 0..=u8::MAX {
        assert!(!Verdict::Completed { exit_code }.is_finding());
    }
}

#[test]
fn every_crash_and_a_timeout_are_findings() {
    for signal in (0..=u8::MAX).filter_map(Signal::new) {
        assert!(Verdict::Crashed { signal }.is_finding());
    }
    assert!(Verdict::TimedOut.is_finding());
}
