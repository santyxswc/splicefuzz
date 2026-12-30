/*
 * @file roadblocks.rs
 * @brief What gets a campaign through each roadblock, and what does not.
 * @author Santiago Caicedo
 * @date 2026-12-26
 * @since 0.3.0
 * @copyright Apache-2.0
 */

//! @brief What gets a campaign through each roadblock, and what does not.
//!
//! The gates need minutes, so they are ignored unless somebody asks for
//! them, and have a job of their own in CI:
//! `cargo nextest run --package splicefuzz-cli --run-ignored only`.

use std::path::{Path, PathBuf};
use std::thread::{self, sleep};
use std::time::{Duration, Instant};

use crate::campaign::{Place, send, start};
use crate::support::stdout;

/// @brief The seeds of the random decisions of the ten campaigns.
const SEEDS: std::ops::RangeInclusive<u64> = 1..=10;

/// @brief How long a campaign may take before the test fails. It is far more
/// than it needs.
const DEADLINE: Duration = Duration::from_secs(3600);

/// @brief The one of them that finds the bug of the magic bytes first.
const QUICKEST: u64 = 9;

/// @brief The first crash of 0.4.0 with some of the seeds: the seed and the
/// execution.
const BEFORE_THE_SCHEDULER: [(u64, u64); 2] = [(5, 2682), (10, 6715)];

/// @brief How a campaign looks for the bug.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// @brief Without looking at the coverage.
    Blind,
    /// @brief With coverage, and these options besides.
    Guided(&'static str),
    /// @brief With coverage and the dictionary of the roadblock.
    Dictionary,
    /// @brief With coverage, on the program that can tell what it compares, and these
    /// options besides.
    Comparisons(&'static str),
}

/// @brief The signal of a call to a place that is no memory of the program.
const SEGV: u64 = 11;

/// @brief The signal of a call to a place where there is something else than code.
const ILL: u64 = 4;

/// @brief With coverage, and the default of everything else.
pub const GUIDED: Kind = Kind::Guided("");

/// @brief With coverage and both uses of the comparisons, and the default of
/// everything else.
pub const COMPARED: Kind = Kind::Comparisons("--cmp --auto-dictionary");

/// @brief With coverage, and nothing that 0.4.0 did not have.
const LIKE_0_4_0: Kind = Kind::Guided("--schedule uniform --no-trim --block-sizes even");

/// @brief A roadblock of `targets/manifest.toml`.
#[derive(Debug)]
pub struct Roadblock {
    /// @brief Its name, which is the one of its program too.
    pub name: String,
    /// @brief The signal of its bug.
    signal: u64,
    /// @brief The seeds.
    seeds: Vec<String>,
    /// @brief The file with its words, if it has one.
    dictionary: Option<PathBuf>,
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
    pub fn read(name: &str) -> Self {
        let targets = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../targets");
        let text = std::fs::read_to_string(targets.join("manifest.toml")).unwrap();
        let entry = text
            .split("[[roadblock]]")
            .find(|entry| entry.contains(&format!("\nname = \"{name}\"\n")))
            .unwrap();
        // The manifest promises one line for each value.
        let given = |key: &str| {
            let mut lines = entry.lines().filter_map(|line| line.split_once(" = "));
            let line = lines.find(|(name, _)| *name == key);
            line.map(|(_, value)| value.trim_matches('"'))
        };
        let value = |key: &str| given(key).unwrap();
        Self {
            name: value("name").to_owned(),
            signal: value("signal").parse().unwrap(),
            seeds: ["seed", "second-seed"]
                .into_iter()
                .filter_map(|key| given(key).map(str::to_owned))
                .collect(),
            dictionary: given("dictionary").map(|path| targets.join(path)),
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
    pub fn solve(&self, seed: u64, kind: Kind) -> Option<u64> {
        let name = format!("roadblock-{}-{kind:?}-{seed}", self.name);
        let numbers = ["1", "2"].into_iter();
        let seeds: Vec<_> = numbers
            .zip(self.seeds.iter().map(String::as_bytes))
            .collect();
        let place = Place::new(&name.replace(['"', '(', ')', ' '], ""), &seeds);
        let budget = match kind {
            Kind::Blind => self.blind_budget,
            Kind::Guided(_) | Kind::Dictionary | Kind::Comparisons(_) => self.budget,
        };
        let options = format!(
            "--deterministic --quiet --seed {seed} --budget {budget}x --max-len {}",
            self.max_len
        );
        let mut command = match kind {
            // A blind campaign starts a process for each input, and a start in the
            // sandbox takes about twice as long: that would be 7 to 13 minutes more for
            // all the gates on the machine of `docs/roadblocks.md`. These campaigns only
            // count executions, and a sandbox changes none of them
            // (`a_roadblock_takes_the_same_executions_in_namespaces`).
            Kind::Blind => place.fuzz(&format!("{options} --sandbox off")),
            Kind::Guided(more) | Kind::Comparisons(more) => {
                place.guided(&format!("{options} {more}"))
            }
            Kind::Dictionary => place.guided(&options),
        };
        if kind == Kind::Dictionary {
            command.arg("-x").arg(self.dictionary.as_ref().unwrap());
        }
        let can_tell = matches!(kind, Kind::Comparisons(_));
        let program = format!("{}{}", self.name, if can_tell { "-cmp" } else { "" });
        command.arg("--").arg(splicefuzz_e2e::program(&program));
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
            let signal = event["verdict"]["signal"].as_u64().unwrap();
            // The programs are static, so a few letters of the input can be an
            // address in their code. What is there is no instruction then.
            let is_lost = self.signal == SEGV && signal == ILL;
            assert!(signal == self.signal || is_lost, "{name} {signal}");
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

/// @brief Checks that the ten campaigns find the bug, and how much of their budget is
/// left.
///
/// @param name The roadblock.
///
/// @param kind How they look for it.
fn all_get_through(name: &str, kind: Kind) {
    let roadblock = Roadblock::read(name);
    let solved = roadblock.solve_all(kind);
    assert!(solved.iter().all(Option::is_some), "{solved:?}");
    // The margin of the budget. If a change of the engine takes it away, the
    // manifest needs another measurement.
    let slowest = solved.iter().flatten().max().unwrap();
    assert!(slowest * 4 <= roadblock.budget, "{solved:?}");
    // Else the campaigns without coverage would have less than these needed.
    assert!(*slowest <= roadblock.blind_budget, "{solved:?}");
}

/// @brief Checks that none of the ten campaigns finds the bug.
///
/// @param name The roadblock.
///
/// @param kind How they look for it.
fn none_gets_through(name: &str, kind: Kind) {
    assert_eq!(Roadblock::read(name).solve_all(kind), [None; 10]);
}

#[test]
#[ignore = "a gate that needs minutes, with a job of its own in CI"]
fn with_coverage_ten_campaigns_of_ten_get_through_the_magic_bytes() {
    all_get_through("magic-bytes", GUIDED);
}

#[test]
#[ignore = "a gate that needs minutes, with a job of its own in CI"]
fn without_coverage_none_of_the_same_campaigns_does() {
    none_gets_through("magic-bytes", Kind::Blind);
}

#[test]
#[ignore = "a gate that needs minutes, with a job of its own in CI"]
fn a_dictionary_gets_all_of_them_through_a_whole_word_and_nothing_else_does() {
    all_get_through("whole-word", Kind::Dictionary);
    none_gets_through("whole-word", GUIDED);
    none_gets_through("whole-word", Kind::Blind);
}

#[test]
#[ignore = "a gate that needs minutes, with a job of its own in CI"]
fn splicing_gets_all_of_them_through_two_halves_and_nothing_else_does() {
    all_get_through("two-halves", GUIDED);
    none_gets_through("two-halves", Kind::Guided("--no-splice"));
    none_gets_through("two-halves", Kind::Blind);
}

/// @brief Checks that the ten campaigns with comparisons find the bug, and that none
/// of the ones without them does.
///
/// @param name The roadblock.
fn only_comparisons_get_through(name: &str) {
    all_get_through(name, COMPARED);
    none_gets_through(name, GUIDED);
    none_gets_through(name, Kind::Blind);
}

#[test]
#[ignore = "a gate that needs minutes, with a job of its own in CI"]
fn comparisons_get_all_of_them_through_a_whole_word_without_a_dictionary() {
    // Without them the same program is as closed as the one of the other gate.
    all_get_through("whole-word", COMPARED);
    all_get_through("whole-word", Kind::Comparisons("--auto-dictionary"));
    all_get_through("whole-word", Kind::Comparisons("--cmp"));
    none_gets_through("whole-word", Kind::Comparisons(""));
}

#[test]
#[ignore = "a gate that needs minutes, with a job of its own in CI"]
fn comparisons_get_all_of_them_through_a_number_and_nothing_else_does() {
    only_comparisons_get_through("magic-32");
    only_comparisons_get_through("magic-64");
}

#[test]
#[ignore = "a gate that needs minutes, with a job of its own in CI"]
fn comparisons_get_all_of_them_through_a_block_and_a_string_and_nothing_else_does() {
    only_comparisons_get_through("long-block");
    only_comparisons_get_through("string");
}

#[test]
#[ignore = "a gate that needs minutes, with a job of its own in CI"]
fn comparisons_get_all_of_them_through_a_switch_and_nothing_else_does() {
    only_comparisons_get_through("many-cases");
}

#[test]
#[ignore = "a gate that needs minutes, with a job of its own in CI"]
fn comparisons_get_all_of_them_through_a_checksum_and_nothing_else_does() {
    only_comparisons_get_through("checksum");
}

#[test]
#[ignore = "a gate that needs minutes, with a job of its own in CI"]
fn nothing_gets_through_a_number_in_decimal() {
    for kind in [COMPARED, GUIDED, Kind::Blind] {
        none_gets_through("decimal", kind);
    }
}

#[test]
#[ignore = "a gate that needs minutes, with a job of its own in CI"]
fn nothing_gets_through_a_word_that_a_checksum_protects() {
    for kind in [COMPARED, GUIDED, Kind::Blind] {
        none_gets_through("checksum-word", kind);
    }
}

#[test]
fn a_campaign_gets_through_each_roadblock() {
    // One of the ten, for whoever does not run the gates.
    for (name, seed, kind) in [
        ("magic-bytes", QUICKEST, GUIDED),
        ("whole-word", 1, Kind::Dictionary),
        ("two-halves", 1, GUIDED),
        ("whole-word", 1, COMPARED),
        ("magic-32", 1, COMPARED),
        ("magic-64", 1, COMPARED),
        ("long-block", 1, COMPARED),
        ("string", 1, COMPARED),
        ("many-cases", 1, COMPARED),
        ("checksum", 1, COMPARED),
    ] {
        assert!(Roadblock::read(name).solve(seed, kind).is_some(), "{name}");
    }
}

#[test]
fn a_uniform_schedule_without_trimming_is_the_campaign_of_0_4_0() {
    let roadblock = Roadblock::read("magic-bytes");
    for (seed, execution) in BEFORE_THE_SCHEDULER {
        assert_eq!(roadblock.solve(seed, LIKE_0_4_0), Some(execution));
    }
}
