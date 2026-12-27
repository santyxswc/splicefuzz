/*
 * @file measurements.rs
 * @brief What the schedules cost, and what they give over many seeds.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.5.0
 * @copyright Apache-2.0
 */

//! @brief What the schedules cost, and what they give over many seeds.
//!
//! These are measurements and not tests: they print what `docs/roadblocks.md` and
//! `docs/architecture.md` have. Run them with optimizations:
//! `cargo nextest run --cargo-profile release --package splicefuzz-synthetic
//! --run-ignored only --success-output final`.

use std::thread;
use std::time::Instant;

use splicefuzz_core::Verdict;
use splicefuzz_core::coverage::{Buckets, Positions, Raw, Trace};
use splicefuzz_core::rng::Rng;
use splicefuzz_engine::{
    Budget, CampaignConfig, Candidate, Cycles, Ports, Power, Schedule, Scheduler as _, campaign,
};
use splicefuzz_mutators::{Havoc, HavocConfig};
use splicefuzz_synthetic::{StopFlag, SyntheticTarget, ports, scheduled};

use crate::support::After;

/// @brief Campaigns with each configuration.
const CAMPAIGNS: u64 = 300;

/// @brief Executions after which a campaign is given up.
const BUDGET: u64 = 3_000_000;

/// @brief Looks for the word of `targets/roadblocks/magic-bytes.c`.
///
/// @param config The configuration.
///
/// @return The execution that found it, or the budget.
fn solve(config: &CampaignConfig) -> u64 {
    let stop = StopFlag::default();
    let request = stop.clone();
    let executor = After {
        executor: SyntheticTarget::new().stages(11, "BOOM"),
        hook: move |_: &[u8], verdict: &mut Verdict, _: &mut Trace<Raw>| {
            if verdict.is_finding() {
                request.request();
            }
        },
    };
    let mutator = Havoc::new(HavocConfig {
        max_len: 48,
        ..HavocConfig::default()
    });
    let mut ports = Ports {
        stop,
        ..scheduled(ports(executor, ["AAAAAAAA"], mutator), config)
    };
    campaign(&mut ports, config).unwrap().executions
}

#[test]
#[ignore = "a measurement that takes minutes, and passes whatever it finds"]
fn how_many_executions_the_word_takes() {
    let threads = u64::try_from(thread::available_parallelism().unwrap().get()).unwrap();
    for (schedule, trims) in [
        (Schedule::Uniform, false),
        (Schedule::Uniform, true),
        (Schedule::Explore, false),
        (Schedule::Explore, true),
        (Schedule::Fast, false),
        (Schedule::Fast, true),
    ] {
        let run = |seed| {
            let mut config = CampaignConfig::new(seed, Budget::Executions(BUDGET));
            config.schedule = schedule;
            config.trim = config.trim.filter(|_| trims);
            solve(&config)
        };
        let mut solved: Vec<u64> = thread::scope(|scope| {
            let part = |first| {
                let seeds = (first..=CAMPAIGNS).step_by(usize::try_from(threads).unwrap());
                scope.spawn(move || seeds.map(run).collect::<Vec<_>>())
            };
            let parts: Vec<_> = (1..=threads).map(part).collect();
            let parts = parts.into_iter();
            parts.flat_map(|part| part.join().unwrap()).collect()
        });
        solved.sort_unstable();
        let at = |percent: usize| solved[solved.len() * percent / 100];
        println!(
            "{:<8} trimming={trims:<5}: half under {}, 95 % under {}, 99 % under {}, slowest {}",
            schedule.name(),
            at(50),
            at(95),
            at(99),
            solved.last().unwrap()
        );
    }
}

#[test]
#[ignore = "a measurement, which passes whatever it finds"]
fn how_long_the_scheduler_takes() {
    const ENTRIES: usize = 5000;
    for map_len in [1 << 12, 1 << 16, 1 << 20] {
        let mut rng = Rng::from_seed(1);
        let map = map_len.try_into().unwrap();
        // One position of 20 is reached, half of them by every entry.
        let traces: Vec<_> = (0..16)
            .map(|_| {
                let mut trace = Trace::new();
                trace.reset(map_len);
                trace.counts_mut()[..map_len / 40].fill(1);
                for _ in 0..map_len / 40 {
                    trace.counts_mut()[rng.index(map)] = 1;
                }
                trace.classify(&Buckets::Classic)
            })
            .collect();
        let stable = Positions::new(map_len);
        let mut cycles = Cycles::new(Power::Fast, true);
        cycles.begin(map_len);
        let mut add = |entries: usize| {
            let start = Instant::now();
            for number in 0..entries {
                let candidate = Candidate {
                    len: 100,
                    effort: rng.below(1000.try_into().unwrap()),
                    reached: map_len / 20,
                    depth: 1,
                };
                let trace = &traces[number % traces.len()];
                cycles.add(&candidate, trace, &stable).unwrap();
            }
            start.elapsed() / u32::try_from(entries).unwrap()
        };
        let first = add(100);
        add(ENTRIES - 200);
        let last = add(100);

        let start = Instant::now();
        for trace in &traces {
            cycles.observe(trace, &stable).unwrap();
        }
        let observe = start.elapsed() / 16;
        let start = Instant::now();
        let parents = ENTRIES.try_into().unwrap();
        for _ in 0..100_000 {
            cycles.choose(parents, &mut rng);
        }
        let choose = start.elapsed() / 100_000;
        println!(
            "map of {map_len}: {first:?} to add each of the first 100 entries, {last:?} each of \
             the last 100 of {ENTRIES}, {observe:?} to count a path, {choose:?} to choose"
        );
    }
}
