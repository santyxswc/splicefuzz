/*
 * @file mutants.rs
 * @brief Runs cargo-mutants and says what no test noticed, for each area.
 * @author Santiago Caicedo
 * @date 2026-12-30
 * @since 0.9.0
 * @copyright Apache-2.0
 */

//! @brief Runs cargo-mutants and says what no test noticed, for each area.
//!
//! `.cargo/mutants.toml` decides what is changed and which tests run. This gives
//! the tool a place for its copies of the repository, inside the build directory,
//! and turns its results into a table. The document `docs/mutation-testing.md` says
//! what the numbers mean.

use std::fmt::Write as _;
use std::path::Path;
use std::process::Command;

use serde_json::Value;

use crate::workspace;

/// @brief Where everything of a run is, from the root of the repository.
const DIRECTORY: &str = "target/mutants";

/// @brief The configuration of cargo-mutants, from the root of the repository.
const CONFIGURATION: &str = ".cargo/mutants.toml";

/// @brief How many mutants are tested at the same time.
const JOBS: &str = "4";

/// @brief The areas, each with how the paths of its files start. The first one that
/// fits counts, so the buckets come before the rest of the coverage.
const AREAS: [(&str, &[&str]); 6] = [
    (
        "Buckets",
        &["crates/splicefuzz-core/src/coverage/buckets.rs"],
    ),
    (
        "Novelty",
        &[
            "crates/splicefuzz-core/src/coverage",
            "crates/splicefuzz-engine/src/feedback.rs",
        ],
    ),
    (
        "Energy and favored set",
        &["crates/splicefuzz-engine/src/scheduler"],
    ),
    ("Protocol", &["crates/splicefuzz-proto/src/"]),
    (
        "Signature and groups",
        &[
            "crates/splicefuzz-triage/src/signature",
            "crates/splicefuzz-triage/src/report.rs",
        ],
    ),
    (
        "Checkpoint",
        &[
            "crates/splicefuzz-engine/src/memento.rs",
            "crates/splicefuzz-engine/src/campaign/resuming.rs",
            "crates/splicefuzz-engine/src/policy.rs",
            "crates/splicefuzz-engine/src/blocks.rs",
        ],
    ),
];

/// @brief The row of a file that is in no area.
const OTHER: &str = "Other";

/// @brief What came out for the mutants of an area.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Counts {
    /// @brief A test failed.
    caught: usize,
    /// @brief Every test passed.
    missed: usize,
    /// @brief The tests did not end in time.
    timed_out: usize,
    /// @brief It does not compile.
    unviable: usize,
}

impl Counts {
    /// @brief Counts the mutants.
    ///
    /// @return All of them.
    const fn all(self) -> usize {
        self.caught + self.missed + self.timed_out + self.unviable
    }
}

/// @brief The results of a run.
#[derive(Debug, Default, PartialEq, Eq)]
struct Results {
    /// @brief The counts of each area that has mutants, in the order of [`AREAS`].
    areas: Vec<(&'static str, Counts)>,
    /// @brief The names of the mutants that no test noticed.
    missed: Vec<String>,
    /// @brief The names of those whose tests did not end.
    timed_out: Vec<String>,
}

/// @brief Runs `cargo xtask mutants`.
///
/// @param args Arguments after the subcommand. cargo-mutants gets them.
///
/// @return Nothing. The table and the names of the mutants that were not caught are
/// printed, in Markdown.
///
/// @retval `Err(_)` A mutant was missed or timed out, the tests fail without a
/// mutant, or the tool cannot be run.
pub fn run(args: &[String]) -> Result<(), String> {
    let root = workspace::root()?;
    let directory = root.join(DIRECTORY);
    // A run that was killed leaves its copies, and its results must not be taken for
    // the ones of this run.
    if directory.exists() {
        std::fs::remove_dir_all(&directory)
            .map_err(|error| format!("mutants: {}: {error}", directory.display()))?;
    }
    let copies = directory.join("copies");
    std::fs::create_dir_all(&copies)
        .map_err(|error| format!("mutants: {}: {error}", copies.display()))?;
    test_unchanged(&root, &directory, &copies)?;
    let status = Command::new("cargo")
        .current_dir(&root)
        // Each copy builds in itself. With one directory for all, one mutant would
        // run what was compiled for another one.
        .env_remove("CARGO_TARGET_DIR")
        .env("TMPDIR", &copies)
        .args(["mutants", "--jobs", JOBS, "--jobserver-tasks", JOBS])
        .arg("--output")
        .arg(&directory)
        .args(args)
        // Its progress is for whoever waits. What is printed here is the result.
        .stdout(std::io::stderr())
        .status()
        .map_err(|error| format!("mutants: cannot run cargo mutants: {error}"))?;
    let results = read(&directory.join("mutants.out/outcomes.json"))?;
    print!("{}", report(&results));
    judge(status.code(), &results, args.is_empty())
}

/// @brief Runs the tests that every mutant gets, without a mutant.
///
/// cargo-mutants does it only for the packages that have mutants. A test that fails in
/// another one, always, would make every mutant look caught.
///
/// @param root The root of the repository.
///
/// @param directory Where everything of the run is.
///
/// @param copies The directory for temporary files.
///
/// @return Nothing.
///
/// @retval `Err(_)` A test fails, or they cannot be run.
fn test_unchanged(root: &Path, directory: &Path, copies: &Path) -> Result<(), String> {
    let path = root.join(CONFIGURATION);
    let text = std::fs::read_to_string(&path)
        .map_err(|error| format!("mutants: {}: {error}", path.display()))?;
    let packages = tested(&text);
    if packages.is_empty() {
        return Err(format!("mutants: {CONFIGURATION} names no test_package"));
    }
    let status = Command::new("cargo")
        .current_dir(root)
        .env("CARGO_TARGET_DIR", directory.join("unchanged"))
        .env("TMPDIR", copies)
        .args(["nextest", "run", "--locked"])
        .args(["--cargo-profile", "mutants", "--profile", "mutants"])
        .args(packages.iter().flat_map(|name| ["--package", name]))
        .stdout(std::io::stderr())
        .status()
        .map_err(|error| format!("mutants: cannot run cargo nextest: {error}"))?;
    if status.success() {
        Ok(())
    } else {
        Err("mutants: the tests fail without a mutant".to_owned())
    }
}

/// @brief Finds the packages whose tests run for each mutant.
///
/// @param configuration The text of the configuration.
///
/// @return The names in the list `test_package`, none if it is not there.
fn tested(configuration: &str) -> Vec<&str> {
    let list = configuration
        .split_once("\ntest_package = [")
        .and_then(|(_, rest)| rest.split_once(']'));
    // What is between two quotes is every second part.
    list.map_or_default(|(names, _)| names.split('"').skip(1).step_by(2).collect())
}

/// @brief Decides whether a run is good.
///
/// @param code How cargo-mutants ended. 0 is that every mutant was caught, 2 that some
/// were missed and 3 that some timed out. Anything else is an error of its own.
///
/// @param results What it wrote.
///
/// @param is_whole Whether it had to look at every mutant.
///
/// @return Nothing.
///
/// @retval `Err(_)` It is not, with the reason.
fn judge(code: Option<i32>, results: &Results, is_whole: bool) -> Result<(), String> {
    let (missed, timed_out) = (results.missed.len(), results.timed_out.len());
    if missed + timed_out > 0 {
        return Err(format!("mutants: {missed} missed, {timed_out} timed out"));
    }
    if code != Some(0) {
        return Err("mutants: cargo mutants failed, see its output".to_owned());
    }
    // A pattern that fits no file must not look like good tests.
    if is_whole && results.areas.len() != AREAS.len() {
        return Err("mutants: an area has no mutants, see .cargo/mutants.toml".to_owned());
    }
    Ok(())
}

/// @brief Reads what cargo-mutants wrote.
///
/// @param path The file. It is not there if there was nothing to test.
///
/// @return The results.
///
/// @retval `Err(_)` It cannot be read, or it has another form.
fn read(path: &Path) -> Result<Results, String> {
    if !path.exists() {
        return Ok(Results::default());
    }
    let failed = |error: &dyn std::fmt::Display| format!("mutants: {}: {error}", path.display());
    let text = std::fs::read_to_string(path).map_err(|error| failed(&error))?;
    let outcomes = serde_json::from_str(&text).map_err(|error| failed(&error))?;
    collect(&outcomes).map_err(|error| failed(&error))
}

/// @brief Counts the outcomes of each area.
///
/// @param outcomes The contents of `outcomes.json`.
///
/// @return The results.
///
/// @retval `Err(_)` It has another form.
fn collect(outcomes: &Value) -> Result<Results, String> {
    let list = outcomes["outcomes"].as_array();
    let mut rows = [Counts::default(); AREAS.len() + 1];
    let mut results = Results::default();
    for outcome in list.ok_or("there is no list of outcomes")? {
        // The other scenario is the tests without a mutant.
        let mutant = &outcome["scenario"]["Mutant"];
        if mutant.is_null() {
            continue;
        }
        let (Some(name), Some(file)) = (mutant["name"].as_str(), mutant["file"].as_str()) else {
            return Err("a mutant has no name or no file".to_owned());
        };
        let counts = &mut rows[area(file)];
        match outcome["summary"].as_str() {
            Some("CaughtMutant") => counts.caught += 1,
            Some("Unviable") => counts.unviable += 1,
            Some("MissedMutant") => {
                counts.missed += 1;
                results.missed.push(name.to_owned());
            }
            Some("Timeout") => {
                counts.timed_out += 1;
                results.timed_out.push(name.to_owned());
            }
            _ => return Err(format!("no known outcome for {name}")),
        }
    }
    let names = AREAS.iter().map(|(name, _)| *name).chain([OTHER]);
    results.areas = names
        .zip(rows)
        .filter(|(_, counts)| counts.all() > 0)
        .collect();
    Ok(results)
}

/// @brief Finds the area of a file.
///
/// @param file Its path, from the root of the repository.
///
/// @return The position of the area in [`AREAS`], or the one after the last.
fn area(file: &str) -> usize {
    AREAS
        .iter()
        .position(|(_, starts)| starts.iter().any(|start| file.starts_with(start)))
        .unwrap_or(AREAS.len())
}

/// @brief Writes the results in Markdown.
///
/// @param results The results.
///
/// @return The table, and a list of what was missed and of what timed out if there is
/// any.
fn report(results: &Results) -> String {
    let mut text = String::new();
    if results.areas.is_empty() {
        text.push_str("No mutant to test.\n");
        return text;
    }
    text.push_str(
        "\n| Area | Mutants | Caught | Missed | Timed out | Unviable |\n\
         | --- | --- | --- | --- | --- | --- |\n",
    );
    let mut total = Counts::default();
    for (name, counts) in &results.areas {
        row(&mut text, name, *counts);
        total.caught += counts.caught;
        total.missed += counts.missed;
        total.timed_out += counts.timed_out;
        total.unviable += counts.unviable;
    }
    row(&mut text, "All", total);
    for (title, names) in [
        ("Missed: no test noticed", &results.missed),
        ("Timed out: the tests did not end", &results.timed_out),
    ] {
        if !names.is_empty() {
            let _ = writeln!(text, "\n{title}\n");
            for name in names {
                let _ = writeln!(text, "- `{name}`");
            }
        }
    }
    text
}

/// @brief Writes a row of the table.
///
/// @param\[in,out\] text Where it goes.
///
/// @param name The first column.
///
/// @param counts The others.
fn row(text: &mut String, name: &str, counts: Counts) {
    let Counts {
        caught,
        missed,
        timed_out,
        unviable,
    } = counts;
    let all = counts.all();
    let _ = writeln!(
        text,
        "| {name} | {all} | {caught} | {missed} | {timed_out} | {unviable} |"
    );
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    /// @brief Builds the outcome of a mutant.
    ///
    /// @param file Its file.
    ///
    /// @param summary What came out.
    ///
    /// @return The entry of the list.
    fn outcome(file: &str, summary: &str) -> Value {
        let mutant = json!({ "name": format!("{file}:1:1: {summary}"), "file": file });
        json!({ "scenario": { "Mutant": mutant }, "summary": summary })
    }

    #[test]
    fn each_outcome_is_counted_in_its_area_and_the_open_ones_are_named() {
        let buckets = "crates/splicefuzz-core/src/coverage/buckets.rs";
        let seen = "crates/splicefuzz-core/src/coverage/seen.rs";
        let table = "crates/splicefuzz-proto/src/table.rs";
        let results = collect(&json!({ "outcomes": [
            { "scenario": "Baseline", "summary": "Success" },
            outcome(table, "Timeout"),
            outcome(buckets, "CaughtMutant"),
            outcome(seen, "MissedMutant"),
            outcome(seen, "Unviable"),
            outcome("somewhere/else.rs", "CaughtMutant"),
        ] }))
        .unwrap();
        assert_eq!(
            report(&results),
            "\n| Area | Mutants | Caught | Missed | Timed out | Unviable |\n\
             | --- | --- | --- | --- | --- | --- |\n\
             | Buckets | 1 | 1 | 0 | 0 | 0 |\n\
             | Novelty | 2 | 0 | 1 | 0 | 1 |\n\
             | Protocol | 1 | 0 | 0 | 1 | 0 |\n\
             | Other | 1 | 1 | 0 | 0 | 0 |\n\
             | All | 5 | 2 | 1 | 1 | 1 |\n\
             \nMissed: no test noticed\n\n\
             - `crates/splicefuzz-core/src/coverage/seen.rs:1:1: MissedMutant`\n\
             \nTimed out: the tests did not end\n\n\
             - `crates/splicefuzz-proto/src/table.rs:1:1: Timeout`\n"
        );
    }

    #[test]
    fn only_a_run_in_which_every_mutant_was_caught_is_good() {
        let every_area = || Results {
            areas: AREAS.map(|(name, _)| (name, Counts::default())).into(),
            ..Results::default()
        };
        assert_eq!(judge(Some(0), &every_area(), true), Ok(()));
        // The lines of a change can have no mutants. All the files cannot.
        assert_eq!(judge(Some(0), &Results::default(), false), Ok(()));
        assert!(judge(Some(0), &Results::default(), true).is_err());
        // The tests failed before any mutant, or the tool was killed.
        assert!(judge(Some(4), &every_area(), true).is_err());
        assert!(judge(None, &every_area(), true).is_err());
        let missed = Results {
            missed: vec!["a".to_owned()],
            ..every_area()
        };
        let timed_out = Results {
            timed_out: vec!["a".to_owned()],
            ..every_area()
        };
        // Also if the tool said that nothing was wrong.
        for results in [missed, timed_out] {
            assert!(judge(Some(0), &results, true).is_err());
        }
    }

    #[test]
    fn a_file_with_another_form_is_an_error() {
        let unnamed = json!({ "scenario": { "Mutant": {} }, "summary": "CaughtMutant" });
        for wrong in [
            json!({}),
            json!({ "outcomes": [unnamed] }),
            json!({ "outcomes": [outcome("a.rs", "Something")] }),
        ] {
            assert!(collect(&wrong).is_err());
        }
    }

    #[test]
    fn the_tests_without_a_mutant_are_those_of_every_package_that_is_configured() {
        let configured = tested(include_str!("../../.cargo/mutants.toml"));
        assert!(configured.contains(&"splicefuzz-synthetic"));
        assert!(
            configured
                .iter()
                .all(|name| name.starts_with("splicefuzz-"))
        );
        assert_eq!(
            tested("a = 1\ntest_package = [\"b\", \"c\"]\nd = [\"e\"]\n"),
            ["b", "c"]
        );
        assert_eq!(tested("a = [\"b\"]\n"), [] as [&str; 0]);
    }

    /// @brief Finds the paths of source files in a list of TOML or of YAML.
    ///
    /// @param text The file.
    ///
    /// @return They, sorted.
    fn paths(text: &str) -> Vec<&str> {
        let lines = text
            .lines()
            .map(|line| line.trim().trim_start_matches("- "));
        let mut paths: Vec<&str> = lines
            .filter(|line| line.starts_with("\"crates/"))
            .map(|line| line.trim_matches([',', '"']))
            .collect();
        paths.sort_unstable();
        paths
    }

    #[test]
    fn every_file_of_the_configuration_is_in_an_area_and_starts_the_workflow() {
        let configured = paths(include_str!("../../.cargo/mutants.toml"));
        assert!(configured.len() > AREAS.len());
        for path in &configured {
            assert!(area(path) < AREAS.len(), "{path}");
        }
        let workflow = include_str!("../../.github/workflows/mutants.yml");
        assert_eq!(paths(workflow), configured);
    }
}
