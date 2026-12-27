/*
 * @file store-writer.rs
 * @brief Writes findings and entries until it is killed.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

//! @brief Writes findings and entries until it is killed.

//!
//! Usage: `store-writer OUTPUT_DIRECTORY SEEDS`. Crashes, hangs and
//! entries of the queue take turns, and the number of each decides all of its
//! contents.

use std::env;
use std::error::Error;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use splicefuzz_e2e::store;
use splicefuzz_engine::{Corpus as _, Finding, FindingKind};
use splicefuzz_store::{Campaign, StoreLimits};

/// @brief When it ends by itself, if the test that should kill it is gone.
const ABANDONED: Duration = Duration::from_secs(30);

fn main() -> ExitCode {
    // It never succeeds: a test that sees it end by itself has to fail.
    match write() {
        Ok(()) => eprintln!("error: nobody killed it"),
        Err(error) => eprintln!("error: {error}"),
    }
    ExitCode::FAILURE
}

/// @brief Writes findings and entries.
///
/// @return Nothing, after a long time.
///
/// @retval `Err(_)` Something was not written.
fn write() -> Result<(), Box<dyn Error>> {
    let start = Instant::now();
    let path = env::args_os().nth(1).ok_or("no output directory")?;
    let seeds: u32 = env::args().nth(2).ok_or("no number of seeds")?.parse()?;
    let seeds = (0..seeds).map(store::seed).collect::<Result<Vec<_>, _>>()?;
    let mut campaign = Campaign::create(path.as_ref(), seeds.clone(), StoreLimits::default())?;
    let mut queue = campaign.queue();
    let signal = store::signal().ok_or("no such signal")?;
    for number in 0.. {
        for kind in [FindingKind::Crashed { signal }, FindingKind::TimedOut] {
            campaign.save(&Finding {
                kind,
                execution: u64::from(number) + 1,
                input: &store::input(number, &seeds)?,
                lineage: &store::lineage(number),
                diagnostics: &store::diagnostics(number),
                earlier: &[],
            })?;
        }
        let entry = queue.entry_count();
        let input = store::entry(entry, &seeds)?;
        queue.add(&input, &store::entry_lineage(entry))?;
        if start.elapsed() > ABANDONED {
            break;
        }
    }
    Ok(())
}
