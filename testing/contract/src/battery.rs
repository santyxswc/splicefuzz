/*
 * @file battery.rs
 * @brief The cases that every executor has to pass.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

//! @brief The cases that every executor has to pass.

use std::time::Duration;

use splicefuzz_core::Verdict;
use splicefuzz_core::coverage::{Raw, Trace};
use splicefuzz_engine::{Execution, Executor};

use crate::table::{
    BLOCK, exits, hangs, raises, reports, sums, tampers, writes_bytes, writes_nothing, writes_text,
};
use crate::{
    Breach, Broken, Case, Limits, Outcome, Point, Processes, Program, Report, Row, Subject, marked,
    table,
};

/// @brief How long after the deadline an executor may return.
///
/// It has to kill the target and clean up. Most of it is for a loaded machine,
/// where the test itself waits for the processor.
pub const TOLERANCE: Duration = Duration::from_secs(2);

/// @brief Deadline of a target that ends by itself. It is far more than it needs.
const PATIENT: Duration = Duration::from_secs(120);

/// @brief First deadline of a target that hangs.
const SHORT: Duration = Duration::from_millis(500);

/// @brief Last deadline of a target that hangs.
const LONGEST_SHORT: Duration = Duration::from_secs(8);

/// @brief Deadline when targets that hang and targets that end are mixed.
const MIXED: Duration = Duration::from_secs(1);

/// @brief Times that the mixed executions are repeated.
const REPETITIONS: usize = 3;

/// @brief How many times in a row an input comes that a process can survive. It is
/// more than one search for processes apart.
const LONG_ROW: usize = 120;

/// @brief Why the cases about what a trace says are skipped.
const BLIND: &str = "the executor reports no coverage";

/// @brief A case with several executions of the same executor.
type Sequence<S> = (Point, &'static str, fn(&S) -> Result<(), Broken>);

/// @brief Runs every case.
///
/// A broken case does not stop the others.
///
/// @param subject Obtains the executors.
///
/// @return What happened with each case. A subject without coverage skips the
/// cases about what a trace says, but not the one about its length.
pub fn check<S: Subject>(subject: &S) -> Report {
    let blind = start(subject, PATIENT).is_ok_and(|executor| executor.map_len() == 0);
    let sequences: [Sequence<S>; 9] = [
        (
            Point::Verdicts,
            "runs a program that does not exist",
            missing,
        ),
        (Point::Independence, "mixes the verdicts", mixed),
        (Point::Independence, "answers for its own input", own),
        (Point::Diagnostics, "keeps only the last ones", last_only),
        (Point::Untouched, "goes on after an attempt", untouched),
        (Point::TraceLength, "measures every trace", measured),
        (Point::TraceOwn, "forgets the counts", forgets),
        (Point::TraceOwn, "starts again after a hang", restarts),
        (Point::TraceSame, "repeats an input", repeats),
    ];
    let mut cases: Vec<Case> = table(&subject.limits())
        .into_iter()
        .map(|row| Case {
            point: row.point,
            outcome: match subject.processes() {
                Processes::None(reason) if row.needs_process => Outcome::Skipped(reason),
                Processes::None(_) | Processes::Marked(_) => alone(subject, &row).into(),
            },
            name: row.name,
        })
        .collect();
    cases.extend(sequences.map(|(point, name, run)| Case {
        point,
        name: name.into(),
        outcome: match point {
            Point::TraceOwn | Point::TraceSame if blind => Outcome::Skipped(BLIND),
            _ => run(subject).into(),
        },
    }));
    cases.sort_by_key(|case| case.point);
    Report { cases }
}

impl From<Result<(), Broken>> for Outcome {
    /// @brief Turns the result of a case into its outcome.
    ///
    /// @param result The result.
    ///
    /// @return The outcome.
    fn from(result: Result<(), Broken>) -> Self {
        result.map_or_else(Self::Broken, |()| Self::Kept)
    }
}

/// @brief Checks everything about one row, with an executor of its own.
///
/// @param subject Obtains the executor.
///
/// @param row The row.
///
/// @return Nothing.
///
/// @retval `Err(_)` The first breach.
fn alone<S: Subject>(subject: &S, row: &Row) -> Result<(), Broken> {
    let hangs = row.verdict == Verdict::TimedOut;
    let mut deadline = if hangs { SHORT } else { PATIENT };
    loop {
        let mut executor = start(subject, deadline)?;
        let before = subject.now();
        let execution = run(&mut executor, row)?;
        let measured = subject.now().saturating_sub(before);
        same_verdict(row, execution)?;
        // On a loaded machine the target may not have got as far as hanging. It
        // says when it does.
        if hangs && executor.diagnostics().is_empty() && deadline < LONGEST_SHORT {
            deadline *= 2;
            continue;
        }

        let elapsed = execution.elapsed;
        let in_time = if hangs {
            deadline <= elapsed && measured <= deadline + TOLERANCE
        } else {
            elapsed < deadline
        };
        if !in_time || elapsed > measured {
            return Err(broken(
                row,
                Breach::Time {
                    deadline,
                    elapsed,
                    measured,
                },
            ));
        }
        same_diagnostics(row, executor.diagnostics(), &subject.limits())?;
        if let Processes::Marked(mark) = subject.processes() {
            let residents = subject.residents(&executor);
            let mut alive = marked(&mark);
            alive.retain(|pid| !residents.contains(pid));
            if !alive.is_empty() {
                return Err(broken(row, Breach::Alive(alive)));
            }
        }
        return Ok(());
    }
}

/// @brief A program that does not exist is an error, and leaves no diagnostics.
///
/// @param subject Obtains the executor.
///
/// @return Nothing.
///
/// @retval `Err(_)` It has a verdict or diagnostics.
fn missing<S: Subject>(subject: &S) -> Result<(), Broken> {
    // An executor that starts the target early fails here.
    let Ok(mut executor) = subject.executor(Program::Missing, PATIENT) else {
        return Ok(());
    };
    let row = exits(0);
    match executor.run(&row.input, &mut used()) {
        Ok(execution) => Err(broken(&row, Breach::Started(execution.verdict))),
        Err(_) => nothing(executor.diagnostics(), "failed to start"),
    }
}

/// @brief The verdict of each execution is its own, whatever the ones before it
/// were.
///
/// @param subject Obtains the executor.
///
/// @return Nothing.
///
/// @retval `Err(_)` The first one with another verdict.
fn mixed<S: Subject>(subject: &S) -> Result<(), Broken> {
    let mut executor = start(subject, MIXED)?;
    let rows = [raises(11), sums(4096), hangs(), exits(1)];
    for row in rows.iter().cycle().take(REPETITIONS * rows.len()) {
        let execution = run(&mut executor, row)?;
        same_verdict(row, execution)?;
    }
    Ok(())
}

/// @brief Everything that is said after an execution is about it, also if the
/// executor uses one process for many inputs and takes another one in between.
///
/// @param subject Obtains the executor.
///
/// @return Nothing.
///
/// @retval `Err(_)` The first execution with the verdict, the diagnostics or the
/// trace of another.
fn own<S: Subject>(subject: &S) -> Result<(), Broken> {
    let rows = [exits(0), raises(11), writes_text(), exits(1), reports()];
    let mut expected = Vec::new();
    for row in &rows {
        let mut trace = Trace::new();
        traced(&mut start(subject, PATIENT)?, row, &mut trace)?;
        expected.push((row, trace));
    }
    let mut executor = start(subject, PATIENT)?;
    let mut found = used();
    // Every pair of them comes at least once, and the first one, which leaves its
    // process alive, comes many times in a row.
    let order = (0..rows.len()).flat_map(|first| (0..rows.len()).map(move |next| [first, next]));
    for index in order.flatten().chain([0; LONG_ROW]).chain([1, 0]) {
        let (row, trace) = &expected[index];
        let execution = traced(&mut executor, row, &mut found)?;
        same_verdict(row, execution)?;
        same_diagnostics(row, executor.diagnostics(), &subject.limits())?;
        same_trace(row, trace, &found)?;
    }
    Ok(())
}

/// @brief The diagnostics are those of the last execution and of no other.
///
/// @param subject Obtains the executor.
///
/// @return Nothing.
///
/// @retval `Err(_)` There were some before the first execution, or the first
/// execution with those of another.
fn last_only<S: Subject>(subject: &S) -> Result<(), Broken> {
    let mut executor = start(subject, PATIENT)?;
    nothing(executor.diagnostics(), "had not run yet")?;
    // Shorter ones after longer ones, and nothing after something.
    for row in [
        writes_text(),
        writes_nothing(),
        reports(),
        exits(0),
        writes_text(),
        writes_bytes(),
        raises(11),
    ] {
        run(&mut executor, &row)?;
        same_diagnostics(&row, executor.diagnostics(), &subject.limits())?;
    }
    Ok(())
}

/// @brief A target that tries to change its input changes neither the bytes of
/// the caller nor the next input.
///
/// @param subject Obtains the executor.
///
/// @return Nothing.
///
/// @retval `Err(_)` One of them changed.
fn untouched<S: Subject>(subject: &S) -> Result<(), Broken> {
    let mut executor = start(subject, PATIENT)?;
    let row = tampers();
    let held = row.clone();
    run(&mut executor, &held)?;
    if held.input != row.input {
        return Err(broken(&row, Breach::InputChanged));
    }
    // As long as the one before, so that nothing of it would be noticed only
    // because of its length.
    let next = sums(row.input.len());
    let execution = run(&mut executor, &next)?;
    same_verdict(&next, execution)?;
    same_diagnostics(&next, executor.diagnostics(), &subject.limits())
}

/// @brief Every trace has as many positions as the executor said, however the
/// execution ends.
///
/// @param subject Obtains the executor.
///
/// @return Nothing.
///
/// @retval `Err(_)` The first one with another length.
fn measured<S: Subject>(subject: &S) -> Result<(), Broken> {
    let mut executor = start(subject, MIXED)?;
    let expected = executor.map_len();
    // One trace for all, as a campaign has.
    let mut trace = used();
    for row in [raises(11), sums(4096), hangs(), exits(1)] {
        traced(&mut executor, &row, &mut trace)?;
        for found in [trace.len(), executor.map_len()] {
            if found != expected {
                return Err(broken(&row, Breach::TraceLength { expected, found }));
            }
        }
    }
    Ok(())
}

/// @brief A trace has the counts of its own execution, and nothing of the ones
/// before it or of what the buffer had.
///
/// @param subject Obtains the executor.
///
/// @return Nothing.
///
/// @retval `Err(_)` An input has another trace after a longer one than in an
/// executor that has run nothing, or it reaches nothing.
fn forgets<S: Subject>(subject: &S) -> Result<(), Broken> {
    let row = exits(0);
    let mut expected = Trace::new();
    traced(&mut start(subject, PATIENT)?, &row, &mut expected)?;
    if expected.reached() == 0 {
        return Err(broken(&row, Breach::NothingReached));
    }
    let mut executor = start(subject, PATIENT)?;
    let mut found = used();
    for before in [sums(4096), raises(11)] {
        traced(&mut executor, &before, &mut found)?;
        traced(&mut executor, &row, &mut found)?;
        same_trace(&row, &expected, &found)?;
    }
    Ok(())
}

/// @brief After a deadline, for which an executor has to end everything, the next
/// trace is complete and has nothing of the one before.
///
/// @param subject Obtains the executor.
///
/// @return Nothing.
///
/// @retval `Err(_)` It has another length, or other counts than in an executor
/// that has run nothing.
fn restarts<S: Subject>(subject: &S) -> Result<(), Broken> {
    let row = sums(4096);
    let mut expected = Trace::new();
    traced(&mut start(subject, PATIENT)?, &row, &mut expected)?;
    let mut executor = start(subject, MIXED)?;
    let mut found = used();
    for _ in 0..REPETITIONS {
        traced(&mut executor, &hangs(), &mut found)?;
        traced(&mut executor, &row, &mut found)?;
        let (expected, found) = (&expected, &found);
        if expected.len() != found.len() {
            let (expected, found) = (expected.len(), found.len());
            return Err(broken(&row, Breach::TraceLength { expected, found }));
        }
        same_trace(&row, expected, found)?;
    }
    Ok(())
}

/// @brief The same input has the same trace. The target of the contract is
/// deterministic, so a difference comes from the executor.
///
/// @param subject Obtains the executor.
///
/// @return Nothing.
///
/// @retval `Err(_)` Two executions in a row have different traces.
fn repeats<S: Subject>(subject: &S) -> Result<(), Broken> {
    let mut executor = start(subject, PATIENT)?;
    for row in [sums(4096), exits(1), raises(11)] {
        let mut expected = Trace::new();
        traced(&mut executor, &row, &mut expected)?;
        for _ in 0..REPETITIONS {
            let mut found = used();
            traced(&mut executor, &row, &mut found)?;
            same_trace(&row, &expected, &found)?;
        }
    }
    Ok(())
}

/// @brief Compares the counts of two traces.
///
/// @param row The row.
///
/// @param expected A trace.
///
/// @param found The one that has to be equal.
///
/// @return Nothing.
///
/// @retval `Err(_)` They are different.
fn same_trace(row: &Row, expected: &Trace<Raw>, found: &Trace<Raw>) -> Result<(), Broken> {
    let mut pairs = expected.counts().iter().zip(found.counts());
    match pairs.position(|(expected, found)| expected != found) {
        Some(position) => Err(broken(row, Breach::TraceDiffers { position })),
        None => Ok(()),
    }
}

/// @brief Gives a trace as an executor may find it: it has positions, and every
/// one has a count.
///
/// @return The trace. The executor has to replace all of it.
fn used() -> Trace<Raw> {
    let mut trace = Trace::new();
    trace.reset(13);
    trace.counts_mut().fill(u8::MAX);
    trace
}

/// @brief Obtains an executor for the target of the contract.
///
/// @param subject Obtains it.
///
/// @param deadline How long an execution may take.
///
/// @return The executor.
///
/// @retval `Err(_)` There is none.
fn start<S: Subject>(subject: &S, deadline: Duration) -> Result<S::Executor, Broken> {
    subject
        .executor(Program::Contract, deadline)
        .map_err(|error| Broken {
            during: "was being prepared".into(),
            breach: Breach::Failed(error.to_string()),
        })
}

/// @brief Runs the target on the input of a row.
///
/// @param executor The executor.
///
/// @param row The row.
///
/// @return What the executor said.
///
/// @retval `Err(_)` It did not run it.
fn run(executor: &mut impl Executor, row: &Row) -> Result<Execution, Broken> {
    traced(executor, row, &mut used())
}

/// @brief Runs the target on the input of a row, and keeps the trace.
///
/// @param executor The executor.
///
/// @param row The row.
///
/// @param\[out\] trace Receives it.
///
/// @return What the executor said.
///
/// @retval `Err(_)` It did not run it.
fn traced(
    executor: &mut impl Executor,
    row: &Row,
    trace: &mut Trace<Raw>,
) -> Result<Execution, Broken> {
    executor
        .run(&row.input, trace)
        .map_err(|error| broken(row, Breach::Failed(error.to_string())))
}

/// @brief Compares a verdict with the one of the table.
///
/// @param row The row.
///
/// @param execution What the executor said.
///
/// @return Nothing.
///
/// @retval `Err(_)` They are different.
fn same_verdict(row: &Row, execution: Execution) -> Result<(), Broken> {
    let (expected, found) = (row.verdict, execution.verdict);
    if expected == found {
        Ok(())
    } else {
        Err(broken(row, Breach::Verdict { expected, found }))
    }
}

/// @brief Compares the diagnostics with those of the table.
///
/// @param row The row.
///
/// @param found The diagnostics.
///
/// @param limits The limits of the executor.
///
/// @return Nothing.
///
/// @retval `Err(_)` They are too long, or they are not what the target wrote.
fn same_diagnostics(row: &Row, found: &[u8], limits: &Limits) -> Result<(), Broken> {
    let limit = limits.diagnostics;
    if found.len() > limit {
        let found = found.len();
        return Err(broken(row, Breach::Unbounded { limit, found }));
    }
    let same = row.diagnostics.strip_prefix(found).is_some_and(|lost| {
        // What does not fit is lost, and so may be zeros at the end.
        let full = row.diagnostics.len() > limit && found.len() + BLOCK > limit;
        full || lost.iter().all(|byte| *byte == 0)
    });
    if same {
        Ok(())
    } else {
        Err(broken(
            row,
            Breach::Diagnostics {
                expected: row.diagnostics.clone(),
                found: found.to_vec(),
            },
        ))
    }
}

/// @brief Checks that there are no diagnostics when nothing was run.
///
/// @param found The diagnostics.
///
/// @param during Why there should be none.
///
/// @return Nothing.
///
/// @retval `Err(_)` There are some.
fn nothing(found: &[u8], during: &str) -> Result<(), Broken> {
    if found.is_empty() {
        return Ok(());
    }
    Err(Broken {
        during: during.into(),
        breach: Breach::Diagnostics {
            expected: Vec::new(),
            found: found.to_vec(),
        },
    })
}

/// @brief Says in which execution a breach was seen.
///
/// @param row What the target was doing.
///
/// @param breach The breach.
///
/// @return Both.
fn broken(row: &Row, breach: Breach) -> Broken {
    Broken {
        during: row.name.clone(),
        breach,
    }
}
