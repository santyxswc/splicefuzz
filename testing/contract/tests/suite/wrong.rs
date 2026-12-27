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
use splicefuzz_core::comparison::{Comparison, Comparisons, Kind, Operand, Site, Width};
use splicefuzz_core::coverage::{Raw, Trace};
use splicefuzz_engine::{Clock as _, ComparisonLog, Execution, Executor};
use splicefuzz_synthetic::{Injected, ManualClock, SyntheticTarget};

use crate::support::{LIMITS, Synthetic};

/// @brief An executor that is right except for what a function does. It says
/// nothing about coverage: [`WrongTrace`] is for that.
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

    /// @brief Tells that there is no coverage.
    ///
    /// @return Zero.
    fn map_len(&self) -> usize {
        0
    }

    /// @brief Calls the function.
    ///
    /// @param input The input.
    ///
    /// @param\[out\] trace Left without positions.
    ///
    /// @return What it says.
    ///
    /// @retval `Err(_)` It says so.
    fn run(&mut self, input: &[u8], trace: &mut Trace<Raw>) -> Result<Execution, Injected> {
        trace.reset(0);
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
    let execution = target.run(input, &mut Trace::new());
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
            let execution = target.run(input, &mut Trace::new());
            diagnostics.extend_from_slice(target.diagnostics());
            execution
        }
    });
    assert_eq!(
        names(&failures),
        [
            (Point::Independence, "answers for its own input"),
            (Point::Diagnostics, "keeps only the last ones")
        ]
    );
    assert!(matches!(failures[0].2, Breach::Diagnostics { .. }));
}

#[test]
fn a_verdict_for_a_target_that_did_not_start() {
    // What a shell says of a command that it does not find.
    let verdict = Verdict::Completed { exit_code: 127 };
    let failures = failures(|_| {
        move |target: &mut SyntheticTarget, input: &[u8], diagnostics: &mut Vec<u8>| {
            Ok(right(target, input, diagnostics)
                .unwrap_or(Execution::firm(verdict, Duration::ZERO)))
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
        [
            (Point::Independence, "mixes the verdicts"),
            (Point::Independence, "answers for its own input")
        ]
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

/// @brief An executor that is right except for its traces.
struct WrongTrace<F> {
    /// @brief The right one.
    target: SyntheticTarget,
    /// @brief Changes the trace of each execution. It gets the one that a right
    /// executor gives.
    change: F,
}

impl<F: FnMut(&mut Trace<Raw>)> Executor for WrongTrace<F> {
    type Error = Injected;

    /// @brief Gives what the target says.
    ///
    /// @return The number of positions.
    fn map_len(&self) -> usize {
        self.target.map_len()
    }

    /// @brief Runs the target and changes its trace.
    ///
    /// @param input The input.
    ///
    /// @param\[out\] trace Receives the wrong one.
    ///
    /// @return What the target says.
    ///
    /// @retval `Err(_)` It could not be started.
    fn run(&mut self, input: &[u8], trace: &mut Trace<Raw>) -> Result<Execution, Injected> {
        let execution = self.target.run(input, trace)?;
        (self.change)(trace);
        Ok(execution)
    }

    /// @brief Gives the diagnostics of the target.
    ///
    /// @return The bytes.
    fn diagnostics(&self) -> &[u8] {
        self.target.diagnostics()
    }
}

/// @brief Runs the battery on an executor with wrong traces.
///
/// @param wrong Makes the function that changes them, for each executor.
///
/// @return The point of each case that failed, and why.
fn trace_failures<F: FnMut(&mut Trace<Raw>)>(wrong: impl Fn() -> F) -> Vec<(Point, Breach)> {
    let report = check(&Synthetic::new(|target, _: &_| WrongTrace {
        target,
        change: wrong(),
    }));
    println!("{report}");
    let broken = report.broken();
    broken
        .into_iter()
        .map(|(point, _, breach)| (point, breach.clone()))
        .collect()
}

/// @brief Replaces the counts of a trace, and its length.
///
/// @param\[out\] trace The trace.
///
/// @param counts The counts.
fn replace(trace: &mut Trace<Raw>, counts: &[u8]) {
    trace.reset(counts.len());
    trace.counts_mut().copy_from_slice(counts);
}

#[test]
fn a_trace_of_another_length() {
    for change in [-1, 1] {
        let failures = trace_failures(|| {
            |trace: &mut Trace<Raw>| {
                let mut counts = trace.counts().to_vec();
                counts.resize(counts.len().checked_add_signed(change).unwrap(), 0);
                replace(trace, &counts);
            }
        });
        let breach = Breach::TraceLength {
            expected: 4,
            found: 4_usize.checked_add_signed(change).unwrap(),
        };
        assert_eq!(failures, [(Point::TraceLength, breach)]);
    }
}

#[test]
fn an_executor_without_coverage_skips_what_it_cannot_show() {
    let report = check(&Synthetic::new(|target, _: &_| Wrong {
        target,
        run: right,
        diagnostics: Vec::new(),
    }));
    let skipped = report.skipped();
    assert!(skipped.contains(&"forgets the counts"));
    assert!(skipped.contains(&"repeats an input"));
    assert!(!skipped.contains(&"measures every trace"));
}

#[test]
fn counts_that_are_kept_from_the_run_before() {
    let failures = trace_failures(|| {
        let mut all = vec![0_u8; 4];
        move |trace: &mut Trace<Raw>| {
            for (kept, count) in all.iter_mut().zip(trace.counts()) {
                *kept = kept.saturating_add(*count);
            }
            replace(trace, &all);
        }
    });
    let points: Vec<_> = failures.iter().map(|(point, _)| *point).collect();
    assert_eq!(
        points,
        [
            Point::Independence,
            Point::TraceOwn,
            Point::TraceOwn,
            Point::TraceSame
        ]
    );
    let differs = |(_, breach): &_| matches!(breach, Breach::TraceDiffers { .. });
    assert!(failures.iter().all(differs), "{failures:?}");
}

#[test]
fn counts_that_change_between_two_runs_of_an_input() {
    let failures = trace_failures(|| {
        let mut runs = 0_u8;
        move |trace: &mut Trace<Raw>| {
            // Not in the first run after another input: only the third in a row
            // is different.
            runs = runs.wrapping_add(1);
            if runs % 4 == 3 {
                trace.counts_mut()[2] ^= 0x80;
            }
        }
    });
    assert!(
        failures.contains(&(Point::TraceSame, Breach::TraceDiffers { position: 2 })),
        "{failures:?}"
    );
}

#[test]
fn coverage_that_is_promised_and_never_given() {
    let failures = trace_failures(|| |trace: &mut Trace<Raw>| trace.counts_mut().fill(0));
    assert_eq!(failures, [(Point::TraceOwn, Breach::NothingReached)]);
}

#[test]
fn an_answer_that_is_lost_after_many_inputs() {
    // As an executor that forgets, when it takes another process, that the verdict
    // was of the last input of the old one.
    let failures = failures(|_| {
        let mut runs = 0;
        move |target: &mut SyntheticTarget, input: &[u8], diagnostics: &mut Vec<u8>| {
            let mut execution = right(target, input, diagnostics)?;
            runs += 1;
            if runs == 100 {
                execution.verdict = Verdict::Completed { exit_code: 7 };
            }
            Ok(execution)
        }
    });
    assert_eq!(
        names(&failures),
        [(Point::Independence, "answers for its own input")]
    );
}

#[test]
fn a_trace_that_is_not_whole_after_a_restart() {
    // A new session with the memory of another size, or with the counts of the old
    // one.
    for (counts, breach) in [
        (
            None,
            Breach::TraceLength {
                expected: 4,
                found: 5,
            },
        ),
        (Some(3), Breach::TraceDiffers { position: 3 }),
    ] {
        let report = check(&Synthetic::new(|target, _: &_| AfterHang {
            target,
            hung: false,
            counts,
        }));
        println!("{report}");
        let mut expected = vec![(Point::TraceOwn, "starts again after a hang", &breach)];
        if counts.is_none() {
            // The case that measures them all has a hang too.
            expected.insert(0, (Point::TraceLength, "measures every trace", &breach));
        }
        assert_eq!(report.broken(), expected);
    }
}

/// @brief An executor whose first trace after a timeout is wrong.
struct AfterHang {
    /// @brief The right one.
    target: SyntheticTarget,
    /// @brief Whether the last execution timed out.
    hung: bool,
    /// @brief The position with a wrong count, or `None` if there is one position
    /// too many.
    counts: Option<usize>,
}

impl Executor for AfterHang {
    type Error = Injected;

    /// @brief Gives what the target says.
    ///
    /// @return The number of positions.
    fn map_len(&self) -> usize {
        self.target.map_len()
    }

    /// @brief Runs the target, and changes its trace if the last one hung.
    ///
    /// @param input The input.
    ///
    /// @param\[out\] trace Receives the counts.
    ///
    /// @return What the target says.
    ///
    /// @retval `Err(_)` It could not be started.
    fn run(&mut self, input: &[u8], trace: &mut Trace<Raw>) -> Result<Execution, Injected> {
        let execution = self.target.run(input, trace)?;
        let hangs = execution.verdict == Verdict::TimedOut;
        if self.hung && !hangs {
            let mut counts = trace.counts().to_vec();
            match self.counts {
                Some(position) => counts[position] ^= 0x80,
                None => counts.push(0),
            }
            replace(trace, &counts);
        }
        self.hung = hangs;
        Ok(execution)
    }

    /// @brief Gives the diagnostics of the target.
    ///
    /// @return The bytes.
    fn diagnostics(&self) -> &[u8] {
        self.target.diagnostics()
    }
}

/// @brief An executor that is right except for its comparisons.
struct WrongLog<F> {
    /// @brief The right one.
    target: SyntheticTarget,
    /// @brief Whether the comparisons are wanted.
    wanted: bool,
    /// @brief What it tells.
    log: ComparisonLog,
    /// @brief Gives what is told, from whether that was asked for, the comparisons of
    /// this execution, and what was told before.
    tell: F,
}

impl<F: FnMut(bool, Comparisons, &ComparisonLog) -> ComparisonLog> Executor for WrongLog<F> {
    type Error = Injected;

    /// @brief Gives what the target says.
    ///
    /// @return The number of positions.
    fn map_len(&self) -> usize {
        self.target.map_len()
    }

    /// @brief Runs the target. It compares each of its first bytes with a constant.
    ///
    /// @param input The input.
    ///
    /// @param\[out\] trace Receives the counts.
    ///
    /// @return What the target says.
    ///
    /// @retval `Err(_)` It could not be started.
    fn run(&mut self, input: &[u8], trace: &mut Trace<Raw>) -> Result<Execution, Injected> {
        let execution = self.target.run(input, trace)?;
        let list = input.iter().take(3).map(|byte| Comparison {
            site: Site {
                module: 0,
                offset: 16,
            },
            kind: Kind::Integer {
                width: Width::One,
                is_first_constant: true,
            },
            first: Operand::new(b"E", false).unwrap(),
            second: Operand::new(&[*byte], false).unwrap(),
        });
        let own = Comparisons {
            list: list.collect(),
            ..Comparisons::default()
        };
        self.log = (self.tell)(self.wanted, own, &self.log);
        Ok(execution)
    }

    /// @brief Gives the diagnostics of the target.
    ///
    /// @return The bytes.
    fn diagnostics(&self) -> &[u8] {
        self.target.diagnostics()
    }

    /// @brief Keeps what is wanted.
    ///
    /// @param wanted Whether the comparisons are wanted.
    fn log_comparisons(&mut self, wanted: bool) {
        self.wanted = wanted;
    }

    /// @brief Gives what the function said.
    ///
    /// @return The comparisons.
    fn comparisons(&self) -> &ComparisonLog {
        &self.log
    }
}

/// @brief Runs the battery on an executor with wrong comparisons.
///
/// @param tell Makes the function that gives them, for each executor.
///
/// @return The name of each case that failed, and why.
fn log_failures<F>(tell: impl Fn() -> F) -> Vec<(String, Breach)>
where
    F: FnMut(bool, Comparisons, &ComparisonLog) -> ComparisonLog,
{
    let report = check(&Synthetic::new(|target, _: &_| WrongLog {
        target,
        wanted: false,
        log: ComparisonLog::NotAsked,
        tell: tell(),
    }));
    println!("{report}");
    assert!(!report.skipped().contains(&"repeats the comparisons"));
    let broken = report.broken().into_iter();
    broken
        .map(|(point, name, breach)| {
            assert_eq!(point, Point::Comparisons);
            (name.to_owned(), breach.clone())
        })
        .collect()
}

/// @brief Tells the right comparisons.
///
/// @param wanted Whether they were asked for.
///
/// @param own The comparisons.
///
/// @return What a right executor says.
fn told(wanted: bool, own: Comparisons) -> ComparisonLog {
    if wanted {
        ComparisonLog::Read(own)
    } else {
        ComparisonLog::NotAsked
    }
}

#[test]
fn right_comparisons_break_nothing() {
    assert_eq!(log_failures(|| |wanted, own, _: &_| told(wanted, own)), []);
}

#[test]
fn comparisons_that_nobody_asked_for() {
    let failures = log_failures(|| |_, own, _: &_| told(true, own));
    let name = "tells comparisons only if it is asked".to_owned();
    assert_eq!(failures, [(name, Breach::Unasked)]);
}

#[test]
fn comparisons_that_are_kept_from_the_run_before() {
    let failures = log_failures(|| {
        |wanted, own: Comparisons, last: &ComparisonLog| {
            let mut kept = match last {
                ComparisonLog::Read(last) => last.clone(),
                _ => Comparisons::default(),
            };
            kept.list.extend(own.list);
            told(wanted, kept)
        }
    });
    let names: Vec<&str> = failures.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(
        names,
        ["forgets the comparisons", "repeats the comparisons"]
    );
    let differ = |(_, breach): &_| matches!(breach, Breach::ComparisonsDiffer { .. });
    assert!(failures.iter().all(differ), "{failures:?}");
}

#[test]
fn comparisons_that_are_promised_and_never_given() {
    let failures = log_failures(|| |wanted, _, _: &_| told(wanted, Comparisons::default()));
    let breaches: Vec<_> = failures.into_iter().map(|(_, breach)| breach).collect();
    assert_eq!(breaches, [Breach::NothingCompared, Breach::NothingCompared]);
}
