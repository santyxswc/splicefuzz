/*
 * @file comparisons.rs
 * @brief Measures what the comparison log costs a target that stays alive.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.6.0
 * @copyright Apache-2.0
 */

//! @brief Measures what the comparison log costs a target that stays alive.
//!
//! It runs the files of its last arguments, one after the other and again from the
//! first, until the time is over. The counts are taken after each input, as a
//! fuzzer does. `armed` asks for the comparisons of every input, and `quiet` for
//! none. It prints one line of JSON, which `bench/speed/comparisons.py` reads.
//!
//! ```text
//! cargo build --release --package splicefuzz-exec --example comparisons
//! taskset -c 4 target/release/examples/comparisons \
//!     forkserver|persistent quiet|armed <seconds> <program> <input>...
//! ```

use std::error::Error;
use std::num::NonZeroU32;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use splicefuzz_core::Verdict;
use splicefuzz_core::coverage::Trace;
use splicefuzz_engine::{ComparisonLog, Executor};
use splicefuzz_exec::{
    CoverageMode, ForkExec, Forkserver, Persistent, SessionSettings, Settings, TargetCommand,
};

/// @brief How the example is called.
const USAGE: &str =
    "usage: comparisons forkserver|persistent quiet|armed <seconds> <program> <input>...";

/// @brief Deadline of an input.
const DEADLINE: Duration = Duration::from_secs(10);

/// @brief Inputs of a persistent child, as in a campaign by default.
const ITERATIONS: NonZeroU32 = NonZeroU32::new(1000).unwrap();

/// @brief Runs the inputs in turns until the time is over, and prints the result.
///
/// @param executor The executor.
///
/// @param inputs The inputs.
///
/// @param armed Whether the comparisons are asked for.
///
/// @param seconds How long.
///
/// @return Nothing.
///
/// @retval `Err(_)` An input did not end by itself, or there is no log.
fn measure<E: Executor>(
    mut executor: E,
    inputs: &[Vec<u8>],
    armed: bool,
    seconds: u64,
) -> Result<(), Box<dyn Error>>
where
    E::Error: 'static,
{
    executor.log_comparisons(armed);
    let mut trace = Trace::new();
    // The first ones start the target.
    for input in inputs {
        executor.run(input, &mut trace)?;
    }
    let (mut executions, mut records) = (0_u64, 0_u64);
    let budget = Duration::from_secs(seconds);
    let start = Instant::now();
    while start.elapsed() < budget {
        for input in inputs {
            let execution = executor.run(input, &mut trace)?;
            if !matches!(execution.verdict, Verdict::Completed { .. }) {
                return Err(format!("an input ended as {:?}", execution.verdict).into());
            }
            executions += 1;
            match executor.comparisons() {
                ComparisonLog::Read(found) => records += u64::try_from(found.list.len())?,
                ComparisonLog::NotAsked if !armed => {}
                other => return Err(format!("there is no log: {other:?}").into()),
            }
        }
    }
    let micros = start.elapsed().as_micros();
    println!("{{\"executions\": {executions}, \"elapsed_us\": {micros}, \"records\": {records}}}");
    Ok(())
}

fn main() -> Result<(), Box<dyn Error>> {
    let mut args = std::env::args_os().skip(1);
    let mut word = || args.next().and_then(|word| word.into_string().ok());
    let (Some(mode), Some(log), Some(seconds)) = (word(), word(), word()) else {
        return Err(USAGE.into());
    };
    let armed = log == "armed";
    let seconds = seconds.parse()?;
    let command = TargetCommand {
        program: PathBuf::from(args.next().ok_or(USAGE)?),
        args: Vec::new(),
    };
    let inputs = args.map(std::fs::read).collect::<Result<Vec<_>, _>>()?;
    if inputs.is_empty() {
        return Err(USAGE.into());
    }
    let settings = Settings {
        timeout: DEADLINE,
        coverage: CoverageMode::Guards { maximum: 1 << 22 },
        ..Settings::default()
    };
    let greeted = ForkExec::new(command.clone(), settings)?;
    let known = greeted.guards().ok_or("the target has no coverage")?;
    let settings = SessionSettings {
        // As `fuzz`, which gives the target no log.
        has_log: armed && known.has_log,
        ..SessionSettings::default()
    };
    match mode.as_str() {
        "forkserver" => {
            let executor = Forkserver::new(command, known.guards, DEADLINE, settings);
            measure(executor, &inputs, armed, seconds)
        }
        "persistent" => {
            let executor = Persistent::new(command, known.guards, DEADLINE, ITERATIONS, settings);
            measure(executor, &inputs, armed, seconds)
        }
        _ => Err(USAGE.into()),
    }
}
