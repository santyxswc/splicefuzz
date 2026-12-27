/*
 * @file session.rs
 * @brief Measures how many inputs per second a target takes in each mode.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.4.0
 * @copyright Apache-2.0
 */

//! @brief Measures how many inputs per second a target takes in each mode.
//!
//! The target is any program built with `splicefuzz cc`, and its input is always
//! the letter `x`. The counts are taken after each input, as a fuzzer does. Run
//! it on one core:
//!
//! ```text
//! cargo build --release --package splicefuzz-exec --example session
//! taskset -c 0 target/release/examples/session <program>
//! ```

use std::error::Error;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use splicefuzz_core::coverage::{Raw, Trace};
use splicefuzz_engine::Executor as _;
use splicefuzz_exec::{
    CoverageMode, ForkExec, Greeted, Launched, Outcome, SessionError, SessionSettings, Settings,
    TargetCommand,
};
use splicefuzz_os::spawn::Supervisor;

/// @brief Rounds. The modes take turns, so that a change of the machine reaches
/// all of them, and the best round of each is printed.
const ROUNDS: usize = 5;

/// @brief Inputs of a round with a process for each one.
const PROCESSES: u32 = 1000;

/// @brief Inputs of a round in one process.
const ITERATIONS: u32 = 50_000;

/// @brief Deadline of an input.
const DEADLINE: Duration = Duration::from_secs(10);

/// @brief The input.
const INPUT: &[u8] = b"x";

/// @brief Starts a target that waits for its mode.
///
/// @param command The target.
///
/// @param guards Its number of guards.
///
/// @return The target.
///
/// @retval `Err(_)` It did not say hello.
fn greet(command: &TargetCommand, guards: u32) -> Result<Greeted, SessionError> {
    Launched::start(command, guards, SessionSettings::default())?.greet()
}

/// @brief Measures the time of an action that is repeated.
///
/// @param times How often.
///
/// @param action What to do.
///
/// @return The time of one, on average.
///
/// @retval `Err(_)` It failed once.
fn each(
    times: u32,
    mut action: impl FnMut() -> Result<(), Box<dyn Error>>,
) -> Result<Duration, Box<dyn Error>> {
    let start = Instant::now();
    for _ in 0..times {
        action()?;
    }
    Ok(start.elapsed() / times)
}

fn main() -> Result<(), Box<dyn Error>> {
    let program = std::env::args_os()
        .nth(1)
        .ok_or("usage: session <program built with splicefuzz cc>")?;
    let command = TargetCommand {
        program: PathBuf::from(program),
        args: Vec::new(),
    };
    let coverage = CoverageMode::Guards { maximum: 1 << 22 };
    let settings = Settings {
        timeout: DEADLINE,
        coverage,
        ..Settings::default()
    };
    let mut executor = ForkExec::new(command.clone(), settings)?;
    let guards = executor.guards().map_or(0, |known| known.guards);
    let mut trace = Trace::<Raw>::new();

    let mut forking = greet(&command, guards)?.forking()?;
    let greeted = greet(&command, guards)?;
    let mut persistent = if greeted.has_driver() {
        let mut session = greeted.persistent()?;
        session.spawn()?;
        Some(session)
    } else {
        None
    };
    let supervisor = Supervisor::install()?;

    let names = [
        "a new process for each input",
        "a child for each input",
        "one child for all inputs",
        "starting and ending a session",
        "searching for orphans",
    ];
    let mut best = [None; 5];
    for _ in 0..ROUNDS {
        let mut keep = |case: usize, time: Duration| {
            if let Some(best) = best.get_mut(case) {
                *best = Some(best.map_or(time, |best: Duration| best.min(time)));
            }
        };
        let time = each(PROCESSES, || {
            executor.run(INPUT, &mut trace)?;
            Ok(())
        })?;
        keep(0, time);
        let time = each(PROCESSES, || {
            forking.run(INPUT, DEADLINE)?;
            Ok(forking.collect(&mut trace)?)
        })?;
        keep(1, time);
        if let Some(session) = &mut persistent {
            let time = each(ITERATIONS, || {
                let run = session.run(INPUT, DEADLINE)?;
                if run.outcome != Outcome::Done {
                    return Err(format!("the child did not go on: {:?}", run.outcome).into());
                }
                Ok(session.collect(&mut trace)?)
            })?;
            keep(2, time);
        }
        let time = each(PROCESSES / 10, || {
            Ok(greet(&command, guards)?.forking()?.close()?)
        })?;
        keep(3, time);
        let time = each(PROCESSES, || {
            supervisor.reap_orphans()?;
            Ok(())
        })?;
        keep(4, time);
    }
    println!("{guards} guards");
    for (name, best) in names.into_iter().zip(best) {
        if let Some(time) = best {
            let micros = time.as_secs_f64() * 1e6;
            println!(
                "{name:<30} {micros:>9.2} us {:>9.0} per second",
                1e6 / micros
            );
        }
    }
    Ok(())
}
