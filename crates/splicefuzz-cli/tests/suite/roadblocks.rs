/*
 * @file roadblocks.rs
 * @brief What coverage buys: the same campaigns with it and without it.
 * @author Santiago Caicedo
 * @date 2026-12-26
 * @since 0.3.0
 * @copyright Apache-2.0
 */

//! @brief What coverage buys: the same campaigns with it and without it.
//!
//! The two gates need minutes, so they are ignored unless somebody asks for
//! them, and have a job of their own in CI:
//! `cargo nextest run --package splicefuzz-cli --run-ignored only`.

use std::path::Path;
use std::thread::{self, sleep};
use std::time::{Duration, Instant};

use crate::campaign::{Place, send, start};
use crate::support::stdout;

/// @brief The seeds of the random decisions of the ten campaigns.
const SEEDS: std::ops::RangeInclusive<u64> = 1..=10;

/// @brief How long a campaign may take before the test fails. It is far more
/// than it needs.
const DEADLINE: Duration = Duration::from_secs(3600);

/// @brief The one of them that finds the bug first.
const QUICKEST: u64 = 9;

/// @brief The first crash of 0.4.0 with some of the seeds: the seed and the
/// execution.
const BEFORE_THE_SCHEDULER: [(u64, u64); 2] = [(5, 2682), (10, 6715)];

/// @brief How a campaign looks for the bug.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    /// @brief Without looking at the coverage.
    Blind,
    /// @brief With coverage, and the default schedule.
    Guided,
    /// @brief With coverage, and what 0.4.0 did with its queue.
    Uniform,
}

/// @brief A roadblock of `targets/manifest.toml`.
#[derive(Debug)]
struct Roadblock {
    /// @brief Its name, which is the one of its program too.
    name: String,
    /// @brief The signal of its bug.
    signal: u64,
    /// @brief The only seed.
    seed: String,
    /// @brief The longest input.
    max_len: u32,
    /// @brief Executions of a campaign with coverage.
    budget: u64,
    /// @brief Executions of a campaign without it.
    blind_budget: u64,
}

impl Roadblock {
    /// @brief Reads a roadblock from the manifest.
    ///
    /// @param name Its name.
    ///
    /// @return The roadblock.
    fn read(name: &str) -> Self {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../targets/manifest.toml");
        let text = std::fs::read_to_string(path).unwrap();
        let entry = text
            .split("[[roadblock]]")
            .find(|entry| entry.contains(&format!("\nname = \"{name}\"\n")))
            .unwrap();
        // The manifest promises one line for each value.
        let value = |key: &str| {
            let line = entry.lines().find_map(|line| line.strip_prefix(key));
            line.unwrap().strip_prefix(" = ").unwrap().trim_matches('"')
        };
        Self {
            name: value("name").to_owned(),
            signal: value("signal").parse().unwrap(),
            seed: value("seed").to_owned(),
            max_len: value("max-len").parse().unwrap(),
            budget: value("budget").parse().unwrap(),
            blind_budget: value("blind-budget").parse().unwrap(),
        }
    }

    /// @brief Runs a campaign until it finds the bug or its budget is spent.
    ///
    /// @param seed The seed of the random decisions.
    ///
    /// @param kind How it looks for it.
    ///
    /// @return The execution that found the bug.
    fn solve(&self, seed: u64, kind: Kind) -> Option<u64> {
        let name = format!("roadblock-{}-{kind:?}-{seed}", self.name);
        let place = Place::new(&name, &[("seed", self.seed.as_bytes())]);
        let budget = match kind {
            Kind::Blind => self.blind_budget,
            Kind::Guided | Kind::Uniform => self.budget,
        };
        let options = format!(
            "--deterministic --quiet --seed {seed} --budget {budget}x --max-len {}",
            self.max_len
        );
        let mut command = match kind {
            Kind::Blind => place.fuzz(&options),
            Kind::Guided => place.guided(&options),
            Kind::Uniform => place.guided(&format!("{options} --schedule uniform --no-trim")),
        };
        command.arg("--").arg(splicefuzz_e2e::program(&self.name));
        let mut child = start(&mut command);
        let start = Instant::now();
        let mut stopped = false;
        while child.try_wait().unwrap().is_none() {
            assert!(start.elapsed() < DEADLINE, "{name} does not end");
            // Nothing that comes after the bug is of interest.
            if !stopped
                && place
                    .events()
                    .iter()
                    .any(|event| event["event"] == "finding_saved")
            {
                send(&child, "INT");
                stopped = true;
            }
            sleep(Duration::from_millis(50));
        }
        let output = child.wait_with_output().unwrap();
        let events = place.events();
        let found = events
            .iter()
            .find(|event| event["event"] == "finding_saved");
        stdout(&output, i32::from(found.is_some()));
        found.map(|event| {
            assert_eq!(event["verdict"]["signal"], self.signal);
            event["execution"].as_u64().unwrap()
        })
    }

    /// @brief Runs the campaigns of all the seeds, each one in a thread. What
    /// they do does not depend on it.
    ///
    /// @param kind How they look for it.
    ///
    /// @return The execution that found the bug in each one.
    fn solve_all(&self, kind: Kind) -> Vec<Option<u64>> {
        let start = Instant::now();
        let solved = thread::scope(|scope| {
            let campaigns: Vec<_> = SEEDS
                .map(|seed| scope.spawn(move || self.solve(seed, kind)))
                .collect();
            campaigns
                .into_iter()
                .map(|campaign| campaign.join().unwrap())
                .collect()
        });
        println!(
            "{} {kind:?}: {solved:?} in {:?}",
            self.name,
            start.elapsed()
        );
        solved
    }
}

#[test]
#[ignore = "a gate that needs minutes, with a job of its own in CI"]
fn with_coverage_ten_campaigns_of_ten_get_through_the_magic_bytes() {
    let roadblock = Roadblock::read("magic-bytes");
    let solved = roadblock.solve_all(Kind::Guided);
    assert!(solved.iter().all(Option::is_some), "{solved:?}");
    // The margin of the budget. If a change of the engine takes it away, the
    // manifest needs another measurement.
    let slowest = solved.iter().flatten().max().unwrap();
    assert!(slowest * 4 <= roadblock.budget, "{solved:?}");
    // Else the campaigns without coverage would have less than these needed.
    assert!(*slowest <= roadblock.blind_budget, "{solved:?}");
}

#[test]
#[ignore = "a gate that needs minutes, with a job of its own in CI"]
fn without_coverage_none_of_the_same_campaigns_does() {
    let solved = Roadblock::read("magic-bytes").solve_all(Kind::Blind);
    assert_eq!(solved, [None; 10]);
}

#[test]
fn a_campaign_with_coverage_gets_through_the_magic_bytes() {
    // One of the ten, and the quickest, for whoever does not run the gates.
    let solved = Roadblock::read("magic-bytes").solve(QUICKEST, Kind::Guided);
    assert!(solved.is_some());
}

#[test]
fn a_uniform_schedule_without_trimming_is_the_campaign_of_0_4_0() {
    let roadblock = Roadblock::read("magic-bytes");
    for (seed, execution) in BEFORE_THE_SCHEDULER {
        assert_eq!(roadblock.solve(seed, Kind::Uniform), Some(execution));
    }
}
