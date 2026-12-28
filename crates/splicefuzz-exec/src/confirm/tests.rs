/*
 * @file tests.rs
 * @brief Tests of the decorators with executors that have no process.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.4.0
 * @copyright Apache-2.0
 */

//! @brief Tests of the decorators with executors that have no process.

use std::collections::VecDeque;
use std::error::Error as _;

use splicefuzz_core::Resource;
use splicefuzz_core::comparison::Comparisons;

use super::*;
use crate::End;

/// @brief The deadline that the tests give.
const TIMEOUT: Duration = Duration::from_millis(100);

/// @brief The end of an input that completes.
const COMPLETED: Verdict = Verdict::Completed { exit_code: 0 };

/// @brief Another end of an input that completes.
const EXITED: Verdict = Verdict::Completed { exit_code: 1 };

/// @brief Names a signal.
fn signal(number: u8) -> Signal {
    Signal::new(number).unwrap()
}

/// @brief The end of an input that crashes.
fn crashed(number: u8) -> Verdict {
    Verdict::Crashed {
        signal: signal(number),
    }
}

/// @brief An executor that says what it was told to, in order.
struct Scripted {
    /// @brief What it says, or how it fails.
    script: VecDeque<Result<Attempt, SessionError>>,
    /// @brief How the attempts to start the target end. Without one it is alive.
    starts: VecDeque<Result<(), SessionError>>,
    /// @brief The count that it leaves in every position.
    mark: u8,
    /// @brief The deadline that it has.
    timeout: Duration,
    /// @brief Whether it left nothing.
    quiet: bool,
    /// @brief What it says each time that it is told to stop.
    stops: VecDeque<bool>,
    /// @brief Inputs that it was given.
    calls: u32,
    /// @brief What it says about comparisons, if it is asked.
    log: ComparisonLog,
    /// @brief Whether it was asked.
    wanted: bool,
}

impl Scripted {
    /// @brief Creates one.
    fn new(mark: u8, script: impl IntoIterator<Item = Attempt>) -> Self {
        Self {
            script: script.into_iter().map(Ok).collect(),
            starts: VecDeque::new(),
            mark,
            timeout: Duration::ZERO,
            quiet: true,
            stops: VecDeque::new(),
            calls: 0,
            log: ComparisonLog::Read(Comparisons {
                repeated: mark.into(),
                ..Comparisons::default()
            }),
            wanted: false,
        }
    }

    /// @brief Creates one that gives verdicts of new processes.
    fn clean(verdicts: impl IntoIterator<Item = Verdict>) -> Self {
        let took = Duration::from_millis(7);
        let attempts = verdicts
            .into_iter()
            .map(|verdict| Attempt::Clean(Execution::firm(verdict, took)));
        Self::new(2, attempts)
    }
}

impl Executor for Scripted {
    type Error = SessionError;

    fn map_len(&self) -> usize {
        3
    }

    fn run(&mut self, input: &[u8], trace: &mut Trace<Raw>) -> Result<Execution, SessionError> {
        self.attempt(input, trace)?.execution()
    }

    fn diagnostics(&self) -> &[u8] {
        if self.mark == 1 { b"fast" } else { b"clean" }
    }

    fn evidence(&self) -> Evidence<'_> {
        Evidence {
            diagnostics: b"evidence",
            earlier: &[],
        }
    }

    fn set_timeout(&mut self, timeout: Duration) {
        self.timeout = timeout;
    }

    fn log_comparisons(&mut self, wanted: bool) {
        self.wanted = wanted;
    }

    fn comparisons(&self) -> &ComparisonLog {
        if self.wanted {
            &self.log
        } else {
            &ComparisonLog::NotAsked
        }
    }
}

impl Candidate for Scripted {
    fn attempt(&mut self, _: &[u8], trace: &mut Trace<Raw>) -> Result<Attempt, SessionError> {
        self.calls += 1;
        trace.reset(3);
        trace.counts_mut().fill(self.mark);
        self.script.pop_front().unwrap()
    }

    fn guards(&self) -> Option<TargetGuards> {
        Some(TargetGuards::announced(2))
    }

    fn is_quiet(&self) -> bool {
        self.quiet
    }

    fn stop(&mut self) -> Option<bool> {
        self.stops.pop_front()
    }
}

impl Mortal for Scripted {
    fn revive(&mut self) -> Result<(), SessionError> {
        self.starts.pop_front().unwrap_or(Ok(()))
    }
}

/// @brief What a process of the target says.
fn claimed(verdict: Verdict) -> Attempt {
    Attempt::Claimed(Execution::firm(verdict, Duration::from_millis(1)))
}

/// @brief Every combination, and what has to come out of it.
#[test]
fn the_clean_process_has_the_last_word() {
    let clean = |verdict| Attempt::Clean(Execution::firm(verdict, Duration::ZERO));
    let lost = || Attempt::Suspicious(SessionError::ControlFull);
    let not = |number| Standing::NotReproduced {
        signal: signal(number),
    };
    let exit = Verdict::Completed { exit_code: 9 };
    let hang = Verdict::TimedOut;
    let over = Verdict::LimitReached {
        resource: Resource::FileSize,
    };
    let (firm, slow) = (Standing::Firm, Standing::Slow);
    let cases: Vec<(Attempt, Option<Verdict>, Verdict, Standing)> = vec![
        // These are believed, and nobody else is asked.
        (claimed(COMPLETED), None, COMPLETED, firm),
        (claimed(exit), None, exit, firm),
        (clean(COMPLETED), None, COMPLETED, firm),
        (clean(crashed(11)), None, crashed(11), firm),
        // A crash.
        (claimed(crashed(11)), Some(crashed(11)), crashed(11), firm),
        (claimed(crashed(11)), Some(crashed(6)), crashed(6), firm),
        (claimed(crashed(11)), Some(exit), exit, not(11)),
        (claimed(crashed(11)), Some(hang), hang, not(11)),
        // A limit, that inputs before this one may have used up.
        (clean(over), None, over, firm),
        (claimed(over), Some(over), over, firm),
        (claimed(over), Some(COMPLETED), COMPLETED, firm),
        (claimed(over), Some(crashed(6)), crashed(6), firm),
        (claimed(over), Some(hang), hang, firm),
        (claimed(crashed(11)), Some(over), over, not(11)),
        (claimed(hang), Some(over), over, slow),
        // A timeout, also of a new process.
        (claimed(hang), Some(COMPLETED), COMPLETED, slow),
        (claimed(hang), Some(crashed(6)), crashed(6), slow),
        (claimed(hang), Some(hang), hang, firm),
        (clean(hang), Some(COMPLETED), COMPLETED, slow),
        (clean(hang), Some(hang), hang, firm),
        // The process had died before.
        (Attempt::Late(signal(6)), Some(COMPLETED), COMPLETED, not(6)),
        (
            Attempt::Late(signal(6)),
            Some(crashed(6)),
            crashed(6),
            not(6),
        ),
        (Attempt::Late(signal(6)), Some(hang), hang, not(6)),
        // Nothing is known.
        (lost(), Some(COMPLETED), COMPLETED, firm),
        (lost(), Some(crashed(6)), crashed(6), firm),
        (lost(), Some(hang), hang, firm),
    ];
    for (attempt, second, verdict, standing) in cases {
        let name = format!("{attempt:?} and {second:?}");
        let suspicious = matches!(attempt, Attempt::Suspicious(_));
        let fast = Scripted::new(1, [attempt]);
        let mut executor = Confirming::new(fast, Scripted::clean(second), TIMEOUT, None);
        let mut trace = Trace::new();
        let execution = executor.run(b"x", &mut trace).unwrap();
        assert_eq!(execution.verdict, verdict, "{name}");
        assert_eq!(execution.standing, standing, "{name}");
        let asked = second.is_some();
        let (mark, text): (u8, &[u8]) = if asked { (2, b"clean") } else { (1, b"fast") };
        assert_eq!(trace.counts(), [mark; 3], "{name}");
        assert_eq!(executor.diagnostics(), text, "{name}");
        assert_eq!(executor.evidence().diagnostics, b"evidence");
        assert_eq!(executor.clean.calls, u32::from(asked), "{name}");
        assert_eq!(executor.tally().confirmations, u64::from(asked));
        assert_eq!(executor.tally().suspicious, u64::from(suspicious));
        assert_eq!(executor.tally().last_suspicion.is_some(), suspicious);
    }
}

#[test]
fn the_comparisons_are_of_the_execution_that_is_believed() {
    let script = [COMPLETED, crashed(6), COMPLETED, COMPLETED].map(claimed);
    let fast = Retrying::new(Scripted::new(1, script));
    let clean = Scripted::clean([crashed(6)]);
    let mut executor = Confirming::new(fast, clean, TIMEOUT, None);
    executor.log_comparisons(true);
    for mark in [1, 2, 1] {
        executor.run(b"x", &mut Trace::new()).unwrap();
        let ComparisonLog::Read(found) = executor.comparisons() else {
            panic!("{:?}", executor.comparisons());
        };
        assert_eq!(found.repeated, mark);
    }
    executor.log_comparisons(false);
    executor.run(b"x", &mut Trace::new()).unwrap();
    assert_eq!(executor.comparisons(), &ComparisonLog::NotAsked);
}

#[test]
fn both_deadlines_change_together_unless_one_was_chosen() {
    let ms = Duration::from_millis;
    for (chosen, first, second) in [
        (None, ms(1000), ms(1500)),
        (Some(ms(200)), ms(200), ms(500)),
        (Some(ms(9000)), ms(9000), ms(9000)),
    ] {
        let fast = Scripted::new(1, []);
        let mut executor = Confirming::new(fast, Scripted::clean([]), TIMEOUT, chosen);
        assert_eq!(executor.fast.timeout, TIMEOUT);
        assert_eq!(executor.clean.timeout, first);
        executor.set_timeout(ms(500));
        assert_eq!(executor.timeout(), ms(500));
        assert_eq!(executor.fast.timeout, ms(500));
        assert_eq!(executor.clean.timeout, second);
    }
}

#[test]
fn what_was_left_is_counted_until_the_end() {
    let fast = Scripted::new(1, [COMPLETED, COMPLETED, crashed(6)].map(claimed));
    let mut executor = Confirming::new(fast, Scripted::clean([COMPLETED]), TIMEOUT, None);
    for (quiet, incomplete, left) in [(false, 1, true), (true, 1, false), (false, 1, false)] {
        executor.fast.quiet = quiet;
        executor.run(b"", &mut Trace::new()).unwrap();
        let tally = executor.tally();
        // The last time the clean one ends what the fast one left.
        assert_eq!(
            (tally.incomplete_sweeps, tally.left_behind),
            (incomplete, left)
        );
    }
    assert_eq!(executor.guards(), Some(TargetGuards::announced(2)));
    // The end is one more search, if there is something to end.
    executor.fast.stops = [false, true].into();
    for left in [true, false, false] {
        executor.stop();
        let tally = executor.tally();
        assert_eq!((tally.incomplete_sweeps, tally.left_behind), (2, left));
    }
}

#[test]
fn an_error_of_either_ends_it() {
    let mut fast = Scripted::new(1, []);
    fast.script.push_back(Err(SessionError::Over));
    let mut executor = Confirming::new(fast, Scripted::clean([]), TIMEOUT, None);
    let error = executor.run(b"", &mut Trace::new()).unwrap_err();
    assert!(matches!(error, SessionError::Over));
    let mut clean = Scripted::clean([]);
    clean.script.push_back(Err(SessionError::ControlFull));
    let fast = Scripted::new(1, [claimed(crashed(6))]);
    let mut executor = Confirming::new(fast, clean, TIMEOUT, None);
    let error = executor.run(b"", &mut Trace::new()).unwrap_err();
    assert!(matches!(error, SessionError::ControlFull));
}

#[test]
fn a_target_is_started_some_times_in_a_row() {
    let failing = |times: usize| {
        let mut executor = Scripted::new(1, [claimed(COMPLETED), claimed(EXITED)]);
        executor.starts = (0..times).map(|_| Err(SessionError::Over)).collect();
        Retrying::new(executor)
    };
    let mut trace = Trace::new();
    let mut executor = failing(2);
    let attempt = executor.attempt(b"", &mut trace).unwrap();
    assert!(matches!(attempt, Attempt::Claimed(_)));
    // It worked, so the next failures are counted from the start.
    executor.executor.starts = [Err(SessionError::Over), Err(SessionError::Over)].into();
    assert_eq!(executor.run(b"", &mut trace).unwrap().verdict, EXITED);

    for run in [false, true] {
        let mut executor = failing(3);
        let error = if run {
            executor.run(b"", &mut trace).map(|_| ()).unwrap_err()
        } else {
            executor.attempt(b"", &mut trace).map(|_| ()).unwrap_err()
        };
        assert_eq!(
            error.to_string(),
            "the target cannot be started again, after 3 attempts in a row"
        );
        assert_eq!(error.source().unwrap().to_string(), "the session is over");
        assert_eq!(executor.executor.calls, 0);
    }
}

#[test]
fn a_target_that_dies_with_every_input_has_every_input_judged() {
    let mut fast = Scripted::new(1, []);
    for _ in 0..10 {
        fast.script
            .push_back(Err(SessionError::ServerEnded(End::Code(1))));
    }
    let clean = Scripted::clean([COMPLETED; 10]);
    let mut executor = Confirming::new(Retrying::new(fast), clean, TIMEOUT, None);
    for _ in 0..10 {
        let execution = executor.run(b"", &mut Trace::new()).unwrap();
        assert_eq!(execution.standing, Standing::Firm);
    }
    assert_eq!(executor.tally().suspicious, 10);
    assert_eq!(executor.guards(), Some(TargetGuards::announced(2)));
    assert_eq!(executor.map_len(), 3);
}

#[test]
fn an_attempt_without_an_execution_says_why() {
    let late = Attempt::Late(signal(9)).execution().unwrap_err();
    assert_eq!(
        late.to_string(),
        "a process of the target ended before it took an input (signal 9)"
    );
    let lost = Attempt::Suspicious(SessionError::Over).execution();
    assert!(matches!(lost, Err(SessionError::Over)));
}
