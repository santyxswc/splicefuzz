/*
 * @file executions.rs
 * @brief Measures how many processes per second a small target allows.
 * @author Santiago Caicedo
 * @date 2026-12-26
 * @since 0.3.0
 * @copyright Apache-2.0
 */

//! @brief Measures how many processes per second a small target allows.
//!
//! The target is `testing/programs/coverage.c`: plain, instrumented and without
//! a map, and instrumented with a map that is taken after each execution. Run it
//! on one core with
//! `taskset -c 0 cargo run --release --package splicefuzz --example executions`.

use std::error::Error;
use std::os::fd::AsRawFd as _;
use std::time::{Duration, Instant};

use splicefuzz_e2e::program;
use splicefuzz_os::memfd::{CappedCapture, SealedInput};
use splicefuzz_os::shared::SharedRegion;
use splicefuzz_os::spawn::{CoreDumps, Launch, Limits, Supervisor};
use splicefuzz_proto::decode_greeting;
use splicefuzz_proto::layout::{MAP_HEADER_LEN, MAP_VARIABLE, map_len};

/// @brief Executions of each program in a round.
const EXECUTIONS: u32 = 2000;

/// @brief Rounds. The programs take turns, so that a change of the machine
/// reaches all of them, and the best round of each is printed.
const ROUNDS: usize = 5;

/// @brief Runs a program once.
///
/// @param supervisor Starts it.
///
/// @param name The program.
///
/// @param map The coverage region, if it gets one.
///
/// @return Nothing.
///
/// @retval `Err(_)` It could not be run.
fn run(
    supervisor: &Supervisor,
    name: &str,
    map: Option<&SharedRegion>,
) -> Result<(), Box<dyn Error>> {
    let mut env = Vec::new();
    let mut inherit = Vec::new();
    if let Some(map) = map {
        let descriptor = map.descriptor()?;
        env.push((
            MAP_VARIABLE.into(),
            descriptor.as_raw_fd().to_string().into(),
        ));
        inherit.push(descriptor);
    }
    let running = supervisor.spawn(Launch {
        program: program(name),
        args: Vec::new(),
        env,
        stdin: Some(SealedInput::new(b"a")?.reader()?),
        stdout: None,
        stderr: CappedCapture::new(4096)?.writer()?,
        inherit,
        core_dumps: CoreDumps::Suppress,
        limits: Limits::default(),
    })?;
    running.wait(Duration::from_secs(60))?;
    Ok(())
}

fn main() -> Result<(), Box<dyn Error>> {
    let supervisor = Supervisor::install()?;
    let greeting = SharedRegion::new(MAP_HEADER_LEN)?;
    run(&supervisor, "coverage", Some(&greeting))?;
    let mut header = vec![0; MAP_HEADER_LEN];
    greeting.copy(0, &mut header)?;
    let guards = decode_greeting(&header, 1 << 20)?;
    let mut map = SharedRegion::new(map_len(guards).ok_or("too many guards")?)?;
    let mut counts = vec![0; map.len() - MAP_HEADER_LEN];

    let mut best = [Duration::MAX; 3];
    for _ in 0..ROUNDS {
        for (case, best) in best.iter_mut().enumerate() {
            let start = Instant::now();
            for _ in 0..EXECUTIONS {
                match case {
                    0 => run(&supervisor, "coverage-plain", None)?,
                    1 => run(&supervisor, "coverage", None)?,
                    _ => {
                        map.clear(0, MAP_HEADER_LEN)?;
                        run(&supervisor, "coverage", Some(&map))?;
                        map.take(MAP_HEADER_LEN, &mut counts)?;
                    }
                }
            }
            *best = start.elapsed().min(*best);
        }
    }
    let names = ["plain", "instrumented, no map", "instrumented, with a map"];
    for (name, best) in names.into_iter().zip(best) {
        let rate = f64::from(EXECUTIONS) / best.as_secs_f64();
        println!("{name:<26} {rate:>7.0} executions per second");
    }
    Ok(())
}
