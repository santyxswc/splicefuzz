/*
 * @file wrong.rs
 * @brief Executors that break the contract, which the battery has to notice.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

//! @brief Executors that break the contract, which the battery has to notice.
//!
//! Each one breaks it in one way, and only the cases about that may fail: a
//! battery that always fails would prove as little as one that never does.

use std::time::Duration;

use splicefuzz_contract::{Breach, Point, TOLERANCE, check};
use splicefuzz_core::Verdict;
use splicefuzz_engine::{Clock as _, Execution, Executor};
use splicefuzz_synthetic::{Injected, ManualClock, SyntheticTarget};

use crate::support::{LIMITS, Synthetic};

/// @brief An executor that is right except for what a function does.
struct Wrong<F> {
    /// @brief The right one.
    target: SyntheticTarget,
    /// @brief Runs it in a wrong way. It can change what is kept as the
    /// diagnostics.
    run: F,
    /// @brief The diagnostics. The function finds those of the last execution.
    diagnostics: Vec<u8>,
}

impl<F> Executor for Wrong<F>
where
    F: FnMut(&mut SyntheticTarget, &[u8], &mut Vec<u8>) -> Result<Execution, Injected>,
{
    type Error = Injected;

    /// @brief Calls the function.
    ///
    /// @param input The input.
    ///
    /// @return What it says.
    ///
    /// @retval `Err(_)` It says so.
    fn run(&mut self, input: &[u8]) -> Result<Execution, Injected> {
        (self.run)(&mut self.target, input, &mut self.diagnostics)
    }

    /// @brief Gives what the function left.
    ///
    /// @return The bytes.
    fn diagnostics(&self) -> &[u8] {
        &self.diagnostics
    }
}

/// @brief Runs the battery on a wrong executor.
///
/// @param wrong Makes the function that is wrong, for each executor. It gets the
/// clock.
///
/// @return The cases that failed, and why.
fn failures<F>(wrong: impl Fn(ManualClock) -> F) -> Vec<(Point, String, Breach)>
where
    F: FnMut(&mut SyntheticTarget, &[u8], &mut Vec<u8>) -> Result<Execution, Injected>,
{
    let subject = Synthetic::new(|target, clock: &ManualClock| Wrong {
        target,
        run: wrong(clock.clone()),
        diagnostics: Vec::new(),
    });
    let report = check(&subject);
    println!("{report}");
    report
        .broken()
        .into_iter()
        .map(|(point, name, breach)| (point, name.to_owned(), breach.clone()))
        .collect()
}

/// @brief Runs the target as a right executor does.
///
/// @param target The target.
///
/// @param input The input.
///
/// @param diagnostics Receives what it wrote.
///
/// @return The execution.
///
/// @retval `Err(_)` The target could not be started.
fn right(
    target: &mut SyntheticTarget,
    input: &[u8],
    diagnostics: &mut Vec<u8>,
) -> Result<Execution, Injected> {
    let execution = target.run(input);
    diagnostics.clear();
    diagnostics.extend_from_slice(target.diagnostics());
    execution
}

/// @brief Names the cases without what was wrong.
///
/// @param failures The failures.
///
/// @return The point and the name of each one.
fn names(failures: &[(Point, String, Breach)]) -> Vec<(Point, &str)> {
    failures
        .iter()
        .map(|(point, name, _)| (*point, name.as_str()))
        .collect()
}

#[test]
fn the_wrapper_alone_breaks_nothing() {
    assert_eq!(failures(|_| right), []);
}

#[test]
fn a_timeout_that_is_told_as_a_completion() {
    let failures = failures(|_| {
        |target: &mut SyntheticTarget, input: &[u8], diagnostics: &mut Vec<u8>| {
            let mut execution = right(target, input, diagnostics)?;
            if execution.verdict == Verdict::TimedOut {
                execution.verdict = Verdict::Completed { exit_code: 0 };
            }
            Ok(execution)
        }
    });
    assert_eq!(
        names(&failures),
        [
            (Point::Independence, "mixes the verdicts"),
            (Point::Deadline, "hangs")
        ]
    );
    for (_, _, breach) in failures {
        assert_eq!(
            breach,
            Breach::Verdict {
                expected: Verdict::TimedOut,
                found: Verdict::Completed { exit_code: 0 }
            }
        );
    }
}

#[test]
fn an_input_that_is_cut() {
    let failures = failures(|_| {
        |target: &mut SyntheticTarget, input: &[u8], diagnostics: &mut Vec<u8>| {
            right(target, &input[..input.len().min(4096)], diagnostics)
        }
    });
    assert_eq!(
        names(&failures),
        [
            (Point::Input, "sums 1048576 bytes"),
            (Point::Diagnostics, "writes more than fits")
        ]
    );
}

#[test]
fn an_input_that_loses_its_last_zero() {
    let failures = failures(|_| {
        |target: &mut SyntheticTarget, input: &[u8], diagnostics: &mut Vec<u8>| {
            right(
                target,
                input.strip_suffix(b"\0").unwrap_or(input),
                diagnostics,
            )
        }
    });
    assert!(names(&failures).contains(&(Point::Input, "sums 2 bytes")));
}

#[test]
fn diagnostics_that_are_kept_from_the_run_before() {
    let failures = failures(|_| {
        |target: &mut SyntheticTarget, input: &[u8], diagnostics: &mut Vec<u8>| {
            let execution = target.run(input);
            diagnostics.extend_from_slice(target.diagnostics());
            execution
        }
    });
    assert_eq!(
        names(&failures),
        [(Point::Diagnostics, "keeps only the last ones")]
    );
    assert!(matches!(failures[0].2, Breach::Diagnostics { .. }));
}

#[test]
fn a_verdict_for_a_target_that_did_not_start() {
    // What a shell says of a command that it does not find.
    let verdict = Verdict::Completed { exit_code: 127 };
    let failures = failures(|_| {
        move |target: &mut SyntheticTarget, input: &[u8], diagnostics: &mut Vec<u8>| {
            Ok(right(target, input, diagnostics).unwrap_or(Execution {
                verdict,
                elapsed: Duration::ZERO,
            }))
        }
    });
    let name = "runs a program that does not exist".to_owned();
    assert_eq!(
        failures,
        [(Point::Verdicts, name, Breach::Started(verdict))]
    );
}

#[test]
fn a_crash_that_is_repeated_in_the_next_run() {
    let failures = failures(|_| {
        let mut crash = None;
        move |target: &mut SyntheticTarget, input: &[u8], diagnostics: &mut Vec<u8>| {
            let mut execution = right(target, input, diagnostics)?;
            let own = execution.verdict;
            execution.verdict = crash.take().unwrap_or(own);
            crash = Some(own).filter(|own| matches!(own, Verdict::Crashed { .. }));
            Ok(execution)
        }
    });
    assert_eq!(
        names(&failures),
        [(Point::Independence, "mixes the verdicts")]
    );
    assert!(matches!(
        failures[0].2,
        Breach::Verdict {
            expected: Verdict::Completed { .. },
            found: Verdict::Crashed { .. }
        }
    ));
}

#[test]
fn a_change_of_the_input_that_reaches_the_next_run() {
    let failures = failures(|_| {
        let mut changed = false;
        move |target: &mut SyntheticTarget, input: &[u8], diagnostics: &mut Vec<u8>| {
            let mut shared = input.to_vec();
            if changed && let Some(byte) = shared.get_mut(1) {
                *byte ^= 1;
            }
            changed = input.starts_with(b"M");
            right(target, &shared, diagnostics)
        }
    });
    assert_eq!(
        names(&failures),
        [(Point::Untouched, "goes on after an attempt")]
    );
}

#[test]
fn a_deadline_that_is_not_kept() {
    let late = failures(|clock| {
        move |target: &mut SyntheticTarget, input: &[u8], diagnostics: &mut Vec<u8>| {
            let mut execution = right(target, input, diagnostics)?;
            if execution.verdict == Verdict::TimedOut {
                let more = TOLERANCE + Duration::from_millis(1);
                clock.advance(more);
                execution.elapsed += more;
            }
            Ok(execution)
        }
    });
    let early = failures(|_| {
        |target: &mut SyntheticTarget, input: &[u8], diagnostics: &mut Vec<u8>| {
            let mut execution = right(target, input, diagnostics)?;
            execution.elapsed = execution.elapsed.saturating_sub(Duration::from_millis(1));
            Ok(execution)
        }
    });
    let invented = failures(|clock| {
        move |target: &mut SyntheticTarget, input: &[u8], diagnostics: &mut Vec<u8>| {
            let before = clock.elapsed();
            let mut execution = right(target, input, diagnostics)?;
            if execution.verdict == Verdict::TimedOut {
                execution.elapsed =
                    clock.elapsed().saturating_sub(before) + Duration::from_millis(1);
            }
            Ok(execution)
        }
    });
    for failures in [late, early, invented] {
        assert_eq!(names(&failures), [(Point::Deadline, "hangs")]);
        assert!(matches!(failures[0].2, Breach::Time { .. }));
    }
}

#[test]
fn diagnostics_without_a_limit() {
    let subject = Synthetic::new(|target: SyntheticTarget, _: &_| target.keeps(usize::MAX));
    let report = check(&subject);
    let breach = Breach::Unbounded {
        limit: LIMITS.diagnostics,
        found: LIMITS.diagnostics + 2 * 4096 + 1,
    };
    assert_eq!(
        report.broken(),
        [(Point::Diagnostics, "writes more than fits", &breach)]
    );
}

#[test]
#[should_panic(expected = "BROKEN  diagnostics   writes more than fits: when it writes more")]
fn a_broken_contract_fails_the_test() {
    let subject = Synthetic::new(|target: SyntheticTarget, _: &_| target.keeps(usize::MAX));
    check(&subject).assert_kept();
}
