/*
 * @file bugs.rs
 * @brief The triage of the planted bugs, whose truth is known.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.7.0
 * @copyright Apache-2.0
 */

//! @brief The triage of the planted bugs, whose truth is known.
//!
//! The marks of `targets/bugs/mark.h` say which bug happened, whatever the sanitizer
//! says. The table is in `targets/manifest.toml`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use splicefuzz::triage::{
    Class, Diagnosis, SignaturePolicy, TriageLimits, TriageReport, assess, markdown,
};
use splicefuzz::{
    CoreDumps, ReportOutcome, ReproOptions, ReproReport, Reproduction, repro, repro::Symbolizer,
};
use splicefuzz_e2e::program;

use crate::support::{LONG, completed, crashed};

/// @brief How many bugs the manifest has.
const BUGS: usize = 11;

/// @brief A planted bug of `targets/manifest.toml`.
struct Bug {
    /// @brief Its keys and values.
    values: BTreeMap<String, String>,
}

impl Bug {
    /// @brief Reads all of them.
    ///
    /// @return The bugs, in the order of the file.
    fn all() -> Vec<Self> {
        let targets = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../targets");
        let text = std::fs::read_to_string(targets.join("manifest.toml")).unwrap();
        let bugs: Vec<Self> = text
            .split("[[bug]]\n")
            .skip(1)
            .map(|entry| Self {
                values: entry
                    .lines()
                    .take_while(|line| !line.starts_with('['))
                    .filter_map(|line| line.split_once(" = "))
                    .map(|(key, value)| (key.to_owned(), value.trim_matches('"').to_owned()))
                    .collect(),
            })
            .collect();
        assert_eq!(bugs.len(), BUGS);
        bugs
    }

    /// @brief Gives a value.
    ///
    /// @param key Its key.
    ///
    /// @return The value.
    fn get(&self, key: &str) -> &str {
        &self.values[key]
    }

    /// @brief Gives the name of its program.
    ///
    /// @param variant What follows the name in `build.rs`.
    ///
    /// @return The name.
    fn program(&self, variant: &str) -> String {
        let source = Path::new(self.get("source")).file_stem().unwrap();
        format!("bug-{}{variant}", source.to_str().unwrap())
    }

    /// @brief Lists the ways in which its program is built.
    ///
    /// @return What follows the name.
    fn variants(&self) -> [&'static str; 3] {
        let elsewhere = match self.get("sanitizer") {
            "ubsan" => "-static",
            _ => "-shared",
        };
        ["", "-nodebug", elsewhere]
    }

    /// @brief Runs its program.
    ///
    /// @param variant How it was built.
    ///
    /// @param input The key of the input.
    ///
    /// @return What is known about the run.
    fn run(&self, variant: &str, input: &str) -> ReproReport {
        static NUMBER: AtomicU32 = AtomicU32::new(0);
        let number = NUMBER.fetch_add(1, Ordering::Relaxed);
        let name = format!("bugs-{}-{number}", std::process::id());
        let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
        std::fs::write(&path, self.get(input)).unwrap();
        let report = repro(ReproOptions {
            timeout: LONG,
            core_dumps: CoreDumps::Suppress,
            ..ReproOptions::new(&path, program(&self.program(variant)))
        });
        std::fs::remove_file(&path).unwrap();
        report.unwrap()
    }

    /// @brief Lists the marks that a run should leave.
    ///
    /// @param triggered Whether the bug happens.
    ///
    /// @return The lines. The neighbour that comes first is reached by the second one.
    fn marks(&self, triggered: bool) -> Vec<String> {
        let name = self.get("name");
        let mut marks = Vec::new();
        if name == "neighbour-write" {
            marks.push("bug-mark reached neighbour-read".to_owned());
        }
        marks.push(format!("bug-mark reached {name}"));
        if triggered {
            marks.push(format!("bug-mark triggered {name}"));
        } else if name == "neighbour-read" {
            marks.push("bug-mark reached neighbour-write".to_owned());
        }
        marks
    }
}

/// @brief Finds the marks in what a program wrote.
///
/// @param run The run.
///
/// @return The lines.
fn marks(run: &Reproduction) -> Vec<String> {
    String::from_utf8_lossy(&run.diagnostics)
        .lines()
        .filter(|line| line.starts_with("bug-mark "))
        .map(str::to_owned)
        .collect()
}

/// @brief Tells whether the runs have names, which they need for these tests.
///
/// @param report A run.
///
/// @return Whether there was a symbolizer.
fn has_names(report: &ReproReport) -> bool {
    matches!(report.symbolizer, Symbolizer::Program(_))
}

#[test]
fn every_bug_is_classified_as_what_it_is() {
    for bug in Bug::all() {
        for variant in bug.variants() {
            for input in ["input-1", "input-2"] {
                let context = format!("{}{variant} {input}", bug.get("name"));
                let report = bug.run(variant, input);
                let run = &report.result;
                assert_eq!(run.verdict, crashed(6), "{context}");
                assert_eq!(marks(run), bug.marks(true), "{context}");
                let is_asan = matches!(run.report, ReportOutcome::Asan(_));
                assert_eq!(is_asan, bug.get("sanitizer") == "asan", "{context}");
                assert_eq!(run.report.reports_seen(), 1, "{context}");
                assert_eq!(report.warnings(), [""; 0], "{context}");

                let cause = run.cause().unwrap();
                let signature = SignaturePolicy::default().sign(cause);
                assert_eq!(signature.kind(), bug.get("kind"), "{context}");
                let assessment = assess(cause);
                assert_eq!(assessment.class.name(), bug.get("class"), "{context}");
                let cwes: Vec<String> = assessment
                    .cwes
                    .iter()
                    .map(|cwe| cwe.number().to_string())
                    .collect();
                assert_eq!(cwes.join(" "), bug.get("cwes"), "{context}");
            }
        }
    }
}

#[test]
fn a_bug_that_does_not_happen_is_only_reached() {
    for bug in Bug::all() {
        for variant in bug.variants() {
            let run = bug.run(variant, "harmless").result;
            let context = format!("{}{variant}", bug.get("name"));
            assert_eq!(run.verdict, completed(0), "{context}");
            assert_eq!(run.report, ReportOutcome::None, "{context}");
            let expected = match bug.get("name") {
                "neighbour-write" => vec![
                    "bug-mark reached neighbour-read".to_owned(),
                    "bug-mark reached neighbour-write".to_owned(),
                ],
                _ => bug.marks(false),
            };
            assert_eq!(marks(&run), expected, "{context}");
        }
    }
}

#[test]
fn each_bug_has_one_signature_and_no_other_bug_has_it() {
    let mut table = String::new();
    let mut seen = BTreeSet::new();
    for bug in Bug::all() {
        // Both inputs, two runs of each, with the debug information and without it, and
        // with the runtime of the sanitizer in the program and out of it.
        let mut signatures = BTreeSet::new();
        for variant in bug.variants() {
            for input in ["input-1", "input-2", "input-1", "input-2"] {
                let report = bug.run(variant, input);
                assert!(has_names(&report), "the tests need llvm-symbolizer in PATH");
                let signature = SignaturePolicy::default().sign(report.result.cause().unwrap());
                signatures.insert(signature);
            }
        }
        assert_eq!(signatures.len(), 1, "{}: {signatures:#?}", bug.get("name"));
        let signature = signatures.pop_first().unwrap();
        writeln!(
            table,
            "{} {signature} {} {:?}",
            bug.get("name"),
            signature.kind(),
            signature.frames()
        )
        .unwrap();
        assert!(seen.insert(signature.to_string()), "{table}");
    }
    assert_eq!(seen.len(), BUGS);
    println!("{table}");
}

#[test]
fn a_program_without_names_still_groups_its_crashes() {
    for bug in Bug::all() {
        let sign = |input| {
            let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
                .join(format!("bugs-plain-{}-{input}", bug.get("name")));
            std::fs::write(&path, bug.get(input)).unwrap();
            let report = repro(ReproOptions {
                timeout: LONG,
                core_dumps: CoreDumps::Suppress,
                symbolize: false,
                ..ReproOptions::new(path, program(&bug.program("")))
            })
            .unwrap();
            SignaturePolicy::default().sign(report.result.cause().unwrap())
        };
        // Offsets are of an instruction, so another line that calls the function is
        // another frame. The first one is the same.
        let (one, again, other) = (sign("input-1"), sign("input-1"), sign("input-2"));
        assert_eq!(one, again, "{}", bug.get("name"));
        assert_eq!(one.frames()[0], other.frames()[0], "{}", bug.get("name"));
        assert!(one.frames()[0].starts_with("bug-"), "{one:?}");
    }
}

#[test]
fn a_triage_has_a_group_for_each_bug() {
    let policy = SignaturePolicy::default();
    let mut report = TriageReport::new(b"bugs", policy, TriageLimits::default());
    for bug in Bug::all() {
        for input in ["input-1", "input-2", "harmless"] {
            let Reproduction {
                verdict,
                report: outcome,
                ..
            } = bug.run("", input).result;
            let diagnosis = Diagnosis {
                verdict,
                report: outcome,
            };
            let name = format!("{}/{input}", bug.get("name"));
            report.add(name.as_bytes(), &diagnosis).unwrap();
        }
    }
    let groups = report.groups();
    assert_eq!(groups.len(), BUGS);
    assert!(groups.iter().all(|group| group.findings.len() == 2));
    assert_eq!(report.not_reproduced().len(), BUGS);
    assert_eq!(groups[0].class(), Class::Corruption);
    assert_eq!(groups[BUGS - 1].class(), Class::Stop);
    // With the line tables, each one has its place in the source code.
    for group in &groups {
        let place = group.worst().unwrap().place.as_ref().unwrap();
        assert!(place.file.as_bytes().ends_with(b".c") && place.line > 0);
    }
    let page = markdown(&report);
    assert_eq!(page.matches("\n## ").count(), BUGS + 1);
}
