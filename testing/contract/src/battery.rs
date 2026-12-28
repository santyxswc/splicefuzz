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
use splicefuzz_engine::{ComparisonLog, Execution, Executor};

use crate::table::{
    BLOCK, exits, fills, hangs, raises, reports, sums, tampers, writes_bytes, writes_nothing,
    writes_text,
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

/// @brief Why the cases about the comparisons are skipped.
const SILENT: &str = "the executor does not tell what the target compares";

/// @brief A case with several executions of the same executor.
type Sequence<S> = (Point, &'static str, fn(&S) -> Result<(), Broken>);

/// @brief Runs every case.
///
/// A broken case does not stop the others.
///
/// @param subject Obtains the executors.
///
/// @return What happened with each case. A subject without coverage skips the
/// cases about what a trace says, but not the one about its length. One that does
/// not tell what the target compares skips the cases about that.
pub fn check<S: Subject>(subject: &S) -> Report {
    let blind = start(subject, PATIENT).is_ok_and(|executor| executor.map_len() == 0);
    let silent = start(subject, PATIENT)
        .and_then(|mut executor| compared(&mut executor, &exits(0)))
        .is_ok_and(|log| log == ComparisonLog::Unsupported);
    let sequences: [Sequence<S>; 12] = [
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
        (
            Point::Comparisons,
            "tells comparisons only if it is asked",
            asked,
        ),
        (
            Point::Comparisons,
            "forgets the comparisons",
            forgets_comparisons,
        ),
        (
            Point::Comparisons,
            "repeats the comparisons",
            repeats_comparisons,
        ),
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
            Point::Comparisons if silent => Outcome::Skipped(SILENT),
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
    let mut rows = vec![raises(11), sums(4096), hangs(), exits(1)];
    if subject.limits().file_size.is_some() {
        rows.push(fills());
    }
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
    let mut rows = vec![exits(0), raises(11), writes_text(), exits(1), reports()];
    if subject.limits().file_size.is_some() {
        rows.push(fills());
    }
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

/// @brief An executor tells the comparisons of the executions for which it was
/// asked, and of no other. The verdict, the diagnostics and the trace are the same
/// in both cases.
///
/// @param subject Obtains the executor.
///
/// @return Nothing.
///
/// @retval `Err(_)` It told some that nobody wanted, or none that somebody did, or
/// something else changed.
fn asked<S: Subject>(subject: &S) -> Result<(), Broken> {
    let mut executor = start(subject, PATIENT)?;
    let unasked = |executor: &S::Executor, row: &Row| match executor.comparisons() {
        ComparisonLog::NotAsked => Ok(()),
        _ => Err(broken(row, Breach::Unasked)),
    };
    for row in [exits(0), sums(4096), raises(11), reports()] {
        unasked(&executor, &row)?;
        let (mut expected, mut found) = (used(), used());
        traced(&mut executor, &row, &mut expected)?;
        unasked(&executor, &row)?;
        executor.log_comparisons(true);
        let execution = traced(&mut executor, &row, &mut found)?;
        executor.log_comparisons(false);
        same_verdict(&row, execution)?;
        same_diagnostics(&row, executor.diagnostics(), &subject.limits())?;
        same_trace(&row, &expected, &found)?;
        if !tells(executor.comparisons()) {
            return Err(broken(&row, Breach::NothingCompared));
        }
        traced(&mut executor, &row, &mut found)?;
    }
    Ok(())
}

/// @brief The comparisons of an input are the same after any other input and in an
/// executor that has run nothing.
///
/// @param subject Obtains the executor.
///
/// @return Nothing.
///
/// @retval `Err(_)` They are not, or there are none.
fn forgets_comparisons<S: Subject>(subject: &S) -> Result<(), Broken> {
    let row = exits(0);
    let expected = compared(&mut start(subject, PATIENT)?, &row)?;
    if !tells(&expected) {
        return Err(broken(&row, Breach::NothingCompared));
    }
    let mut executor = start(subject, MIXED)?;
    for before in [sums(4096), raises(11), hangs(), row.clone(), reports()] {
        compared(&mut executor, &before)?;
        same_comparisons(&row, &expected, &compared(&mut executor, &row)?)?;
    }
    // What a target leaves in the memory without being asked is not told later.
    executor.log_comparisons(false);
    run(&mut executor, &sums(4096))?;
    same_comparisons(&row, &expected, &compared(&mut executor, &row)?)
}

/// @brief The same input gives the same comparisons.
///
/// @param subject Obtains the executor.
///
/// @return Nothing.
///
/// @retval `Err(_)` Two executions in a row have different ones.
fn repeats_comparisons<S: Subject>(subject: &S) -> Result<(), Broken> {
    let mut executor = start(subject, PATIENT)?;
    for row in [sums(4096), exits(1), raises(11)] {
        let expected = compared(&mut executor, &row)?;
        for _ in 0..REPETITIONS {
            same_comparisons(&row, &expected, &compared(&mut executor, &row)?)?;
        }
    }
    Ok(())
}

/// @brief Gives what the target of the contract compares for several inputs, to
/// compare one executor with another.
///
/// @param subject Obtains the executor.
///
/// @return The name of each input, and what the executor told.
///
/// # Panics
///
/// The executor cannot run the target.
#[must_use]
pub fn comparisons<S: Subject>(subject: &S) -> Vec<(String, ComparisonLog)> {
    let mut executor = start(subject, PATIENT).expect("the contract is checked before");
    [
        exits(0),
        exits(1),
        sums(0),
        sums(4096),
        raises(11),
        reports(),
        writes_bytes(),
        writes_nothing(),
    ]
    .into_iter()
    .map(|row| {
        let log = compared(&mut executor, &row).expect("the contract is checked before");
        (row.name, log)
    })
    .collect()
}

/// @brief Runs the target on the input of a row and asks what it compared.
///
/// @param executor The executor. It is still asked afterwards.
///
/// @param row The row.
///
/// @return What it told.
///
/// @retval `Err(_)` It did not run it.
fn compared(executor: &mut impl Executor, row: &Row) -> Result<ComparisonLog, Broken> {
    executor.log_comparisons(true);
    run(executor, row)?;
    Ok(executor.comparisons().clone())
}

/// @brief Tells whether there is a comparison in a log.
///
/// @param log The log.
///
/// @return `true` if there is one or more.
fn tells(log: &ComparisonLog) -> bool {
    matches!(log, ComparisonLog::Read(found) if !found.list.is_empty())
}

/// @brief Compares two logs, with their order and their counts.
///
/// @param row The row.
///
/// @param expected A log.
///
/// @param found The one that has to be equal.
///
/// @return Nothing.
///
/// @retval `Err(_)` They are different.
fn same_comparisons(
    row: &Row,
    expected: &ComparisonLog,
    found: &ComparisonLog,
) -> Result<(), Broken> {
    if expected == found {
        return Ok(());
    }
    let count = |log: &ComparisonLog| match log {
        ComparisonLog::Read(found) => found.list.len(),
        _ => 0,
    };
    let (expected, found) = (count(expected), count(found));
    Err(broken(row, Breach::ComparisonsDiffer { expected, found }))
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
