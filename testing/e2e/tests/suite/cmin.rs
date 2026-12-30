/*
 * @file cmin.rs
 * @brief A corpus that a campaign made reaches the same once it is reduced.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.5.0
 * @copyright Apache-2.0
 */

//! @brief A corpus that a campaign made reaches the same once it is reduced.
//!
//! What each file reaches is measured here again, without the code that chose.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use splicefuzz::{Buckets, Budget, CminOptions, CminReport, FuzzOptions, StopSignal};
use splicefuzz_core::coverage::Trace;
use splicefuzz_e2e::program;
use splicefuzz_engine::Executor as _;

use crate::support::{LONG, command, patient, with_coverage};

/// @brief Never asks for a stop.
pub struct Never;

impl StopSignal for Never {
    fn is_requested(&self) -> bool {
        false
    }
}

/// @brief Gives a directory that no other test uses.
///
/// @param name A name that is unique among the tests.
///
/// @return The directory. It is empty.
fn directory(name: &str) -> PathBuf {
    let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("cmin-{name}"));
    let _ = fs::remove_dir_all(&path);
    fs::create_dir(&path).unwrap();
    path
}

/// @brief Runs a campaign and gives its queue.
///
/// @param root Where everything is written.
///
/// @param name The test program.
///
/// @return The directory of the queue.
fn queue(root: &Path, name: &str) -> PathBuf {
    let seeds = root.join("seeds");
    fs::create_dir(&seeds).unwrap();
    fs::write(seeds.join("text"), b"AAAAAAAA").unwrap();
    fs::write(seeds.join("loop"), b"l\x02").unwrap();
    let mut options = FuzzOptions::new(seeds, root.join("campaign"), program(name));
    options.seed = Some(3);
    options.deterministic = true;
    options.budget = Some(Budget::Executions(4000));
    options.max_len = 512;
    options.timeout = Some(LONG);
    splicefuzz::fuzz(options, Never, ()).unwrap();
    root.join("campaign/queue")
}

/// @brief Reads the files of a directory.
///
/// @param path The directory.
///
/// @return Their bytes, by their names.
fn files(path: &Path) -> BTreeMap<String, Vec<u8>> {
    let entries = fs::read_dir(path).unwrap().map(Result::unwrap);
    entries
        .map(|entry| {
            let name = entry.file_name().into_string().unwrap();
            (name, fs::read(entry.path()).unwrap())
        })
        .collect()
}

/// @brief Runs every file of a directory and joins what they reach.
///
/// @param name The test program.
///
/// @param path The directory.
///
/// @param buckets The table.
///
/// @return The pairs of a position and the bit of its bucket.
fn reached(name: &str, path: &Path, buckets: Buckets) -> BTreeSet<(usize, u8)> {
    let mut executor = with_coverage(command(name, &[]), patient()).unwrap();
    let mut union = BTreeSet::new();
    for input in files(path).values() {
        let mut trace = Trace::new();
        let verdict = executor.run(input, &mut trace).unwrap().verdict;
        assert!(!verdict.is_finding());
        let trace = trace.classify(&buckets);
        let bits = trace.bits().iter().copied().enumerate();
        union.extend(bits.filter(|(_, bit)| *bit != 0));
    }
    union
}

/// @brief Reduces a directory.
///
/// @param name The test program.
///
/// @param from The directory.
///
/// @param to The new one.
///
/// @param buckets The table.
///
/// @return What became of the files.
fn reduce(name: &str, from: &Path, to: &Path, buckets: Buckets) -> CminReport {
    splicefuzz::cmin(CminOptions {
        timeout: LONG,
        buckets,
        ..CminOptions::new(from, to, program(name))
    })
    .unwrap()
}

#[test]
fn a_reduced_queue_reaches_what_the_whole_one_does_and_is_not_reduced_again() {
    let name = "echo-records";
    let root = directory("proof");
    let queue = queue(&root, name);
    let before = files(&queue);
    for buckets in Buckets::ALL {
        let few = root.join(format!("few-{buckets:?}"));
        let report = reduce(name, &queue, &few, buckets);
        assert_eq!(files(&queue), before, "the corpus is only read");
        assert_eq!(report.unstable, []);
        assert_eq!(report.crashed, []);
        assert!(
            report.kept.len() < before.len() && report.kept.len() > 1,
            "{} of {}: this shows nothing",
            report.kept.len(),
            before.len()
        );

        // Every file is one of the corpus, and each of them is needed.
        let kept = files(&few);
        assert_eq!(kept.len(), report.kept.len());
        assert!(kept.iter().all(|(name, bytes)| before[name] == *bytes));
        let whole = reached(name, &queue, buckets);
        assert_eq!(reached(name, &few, buckets), whole);
        assert_eq!(report.pairs, whole.len());

        let again = root.join(format!("again-{buckets:?}"));
        let report = reduce(name, &few, &again, buckets);
        assert_eq!(report.kept.len(), kept.len());
        assert_eq!(files(&again), kept);
        fs::remove_file(few.join(kept.keys().next().unwrap())).unwrap();
        assert_ne!(reached(name, &few, buckets), whole);
    }
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn the_defaults_are_the_documented_ones() {
    let options = CminOptions::new("corpus", "reduced", "target");
    assert_eq!(options.max_len, 1 << 20);
    assert_eq!(options.timeout.as_secs(), 5);
    assert_eq!(options.max_edges, 1 << 20);
    assert_eq!(options.buckets, Buckets::Classic);
    assert!(options.check && options.env.is_empty() && options.args.is_empty());
}
