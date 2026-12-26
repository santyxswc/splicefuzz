/*
 * @file main.rs
 * @brief Kills a process that writes findings and entries, and checks what it left.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

//! @brief Kills a process that writes findings and entries, and checks what it left.

//!
//! It is a program of its own because it starts processes with the standard
//! library, which the sweep of an executor in the same process would kill.
//!
//! A kill ends the process and not the system: what the kernel was given is not
//! lost. This shows that the order of the steps is right. It does not show what
//! a power failure would leave.

use std::fs;
use std::os::unix::fs::FileTypeExt as _;
use std::os::unix::process::ExitStatusExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use splicefuzz_core::lineage::{EntryId, encode};
use splicefuzz_e2e::store;
use splicefuzz_store::{FileName, OutputDirectory, SavedInput, Seed, StoreError, StoreLimits};

/// @brief How many processes are killed.
const KILLS: u32 = 100;

/// @brief Longest time, in microseconds, that one of them gets to write.
const LONGEST: u32 = 50_000;

/// @brief How many processes are killed while they create a campaign.
const CREATION_KILLS: u32 = 40;

/// @brief How many seeds that campaign has.
const MANY_SEEDS: u32 = 1000;

/// @brief What the killed processes left, all together.
#[derive(Debug, Default)]
struct Totals {
    /// @brief Processes killed before their campaign was complete.
    unfinished: u32,
    /// @brief Those of them that had written a part of the queue.
    half_queues: u32,
    /// @brief Crashes and hangs, all of them whole.
    findings: usize,
    /// @brief Entries that were added to the queue, all of them whole.
    entries: usize,
    /// @brief Temporary files.
    temporary: usize,
}

/// @brief Builds the seeds of a campaign.
///
/// @param count How many.
///
/// @return The seeds.
fn seeds(count: u32) -> Vec<Seed> {
    (0..count)
        .map(|number| store::seed(number).unwrap())
        .collect()
}

/// @brief Creates the directory for the campaigns of a test.
///
/// @param name A name that is unique among the tests.
///
/// @return Its path.
fn directory(name: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!("store-{name}-{}", std::process::id()));
    fs::create_dir(&path).unwrap();
    path
}

/// @brief Starts a process that creates a campaign, and writes findings and
/// entries.
///
/// @param out The output directory.
///
/// @param seeds How many seeds it has.
///
/// @return The process.
fn writer(out: &Path, seeds: usize) -> Child {
    Command::new(env!("CARGO_BIN_EXE_store-writer"))
        .arg(out)
        .arg(seeds.to_string())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap()
}

/// @brief Waits until a process has created its campaign.
///
/// @param writer The process.
///
/// @param out The output directory.
fn wait_for_campaign(writer: &mut Child, out: &Path) {
    while !out.join("splicefuzz/format").exists() {
        assert_eq!(writer.try_wait().unwrap(), None, "it ended by itself");
        std::thread::sleep(Duration::from_micros(100));
    }
}

/// @brief Kills a process, checks what it left, and removes it.
///
/// @param writer The process.
///
/// @param out The output directory.
///
/// @param seeds The seeds it had.
///
/// @param totals Where what is found is added.
fn kill_and_check(mut writer: Child, out: &Path, seeds: &[Seed], totals: &mut Totals) {
    // `kill` sends SIGKILL.
    writer.kill().unwrap();
    let status = writer.wait().unwrap();
    assert_eq!(status.signal(), Some(9), "it ended by itself: {status}");
    check(out, seeds, totals);
    if out.exists() {
        fs::remove_dir_all(out).unwrap();
    }
}

#[test]
fn a_kill_leaves_only_whole_files() {
    let start = Instant::now();
    let root = directory("kill");
    let seeds = seeds(store::SEEDS);
    let mut totals = Totals::default();
    for kill in 0..KILLS {
        let out = root.join(kill.to_string());
        let mut writer = writer(&out, seeds.len());
        // Half of them are killed from their start on. The others are killed
        // from the end of the creation of the campaign on.
        if kill % 2 == 1 {
            wait_for_campaign(&mut writer, &out);
        }
        // More of the delays are short, because the creation is.
        let delay = LONGEST * kill * kill / (KILLS * KILLS);
        std::thread::sleep(Duration::from_micros(delay.into()));
        kill_and_check(writer, &out, &seeds, &mut totals);
    }
    fs::remove_dir(&root).unwrap();
    eprintln!("{KILLS} kills in {:?}: {totals:?}", start.elapsed());
    // Otherwise the kills came too early or too late to show anything.
    assert!(totals.unfinished > 0, "{totals:?}");
    assert!(totals.findings > 0, "{totals:?}");
    assert!(totals.entries > 0, "{totals:?}");
    assert!(totals.temporary > 0, "{totals:?}");
}

#[test]
fn a_campaign_that_is_killed_while_it_is_created_is_whole_or_refused() {
    let start = Instant::now();
    let root = directory("kill-creation");
    let seeds = seeds(MANY_SEEDS);
    let mut totals = Totals::default();

    // How long the creation takes here.
    let out = root.join("whole");
    let creation = Instant::now();
    let mut first = writer(&out, seeds.len());
    wait_for_campaign(&mut first, &out);
    let creation = creation.elapsed();
    kill_and_check(first, &out, &seeds, &mut totals);
    assert_eq!(totals.unfinished, 0);

    // Up to one and a half times as long, so the last ones are complete.
    for kill in 0..CREATION_KILLS {
        let out = root.join(kill.to_string());
        let writer = writer(&out, seeds.len());
        std::thread::sleep(creation * 3 * kill / (2 * CREATION_KILLS));
        kill_and_check(writer, &out, &seeds, &mut totals);
    }
    fs::remove_dir(&root).unwrap();
    eprintln!(
        "{CREATION_KILLS} kills in {:?}, with a creation of {creation:?}: {totals:?}",
        start.elapsed()
    );
    assert!(totals.half_queues > 0, "{totals:?}");
    assert!(totals.unfinished < CREATION_KILLS, "{totals:?}");
}

/// @brief Checks what one process left.
///
/// @param out Its output directory, which can be missing.
///
/// @param seeds The seeds it had.
///
/// @param totals Where what is found is added.
fn check(out: &Path, seeds: &[Seed], totals: &mut Totals) {
    let output = match OutputDirectory::open(out, StoreLimits::default()) {
        Ok(output) => Some(output),
        // It was killed while it was creating it.
        Err(StoreError::Directory { .. } | StoreError::NotACampaign { .. }) => None,
        Err(error) => panic!("{error:?}"),
    };
    totals.unfinished += u32::from(output.is_none());

    let lineage_of = |number: u32| encode(&store::lineage(number)).into_bytes();
    let input_of = |number: u32| store::input(number, seeds).unwrap();
    let seed_count = u32::try_from(seeds.len()).unwrap();
    let entry_of = |number: u32| store::entry(number, seeds).unwrap();
    let entry_record = |number: u32| {
        if number < seed_count {
            b"splicefuzz-lineage 1\nseed\n".to_vec()
        } else {
            encode(&store::entry_lineage(number)).into_bytes()
        }
    };

    let queue = files(out, "queue", totals, entry_of);
    let queue_lineage = files(out, "splicefuzz/lineage/queue", totals, entry_record);
    assert_order(&queue_lineage, &queue);
    // The version is there exactly when the campaign is opened.
    assert_eq!(out.join("splicefuzz/format").exists(), output.is_some());
    if let Some(output) = &output {
        let added = queue.get(seeds.len()..).expect("every seed is there");
        totals.entries += added.len();
        for number in added {
            check_chain(output, *number, seed_count);
        }
        let names: Vec<_> = seeds
            .iter()
            .zip(0..)
            .map(|(seed, number)| format!("{number:06} {} {}", seed.bytes.len(), seed.name))
            .collect();
        let stored = fs::read_to_string(out.join("splicefuzz/seeds")).unwrap();
        assert!(stored.ends_with('\n'));
        assert!(stored.lines().eq(names), "the list of names is not whole");
    } else {
        totals.half_queues += u32::from(!queue.is_empty());
        assert_eq!(files(out, "splicefuzz", totals, |_| Vec::new()), [0; 0]);
    }
    for kind in ["crashes", "hangs"] {
        let inputs = files(out, kind, totals, input_of);
        let lineage = files(
            out,
            &format!("splicefuzz/lineage/{kind}"),
            totals,
            lineage_of,
        );
        let diagnostics = files(
            out,
            &format!("splicefuzz/diagnostics/{kind}"),
            totals,
            store::diagnostics,
        );
        assert_order(&lineage, &inputs);
        assert_order(&diagnostics, &lineage);
        totals.findings += inputs.len();
        let Some(output) = &output else {
            assert_eq!(inputs, [0; 0]);
            continue;
        };
        for number in inputs {
            let input = match kind {
                "crashes" => SavedInput::Crash {
                    number,
                    signal: store::signal().unwrap(),
                },
                _ => SavedInput::Hang(number),
            };
            let rebuilt = output.rebuild(input).unwrap();
            assert_eq!(rebuilt.chain.len(), 2);
            let parent = SavedInput::Queue(EntryId::new(number % store::SEEDS));
            assert_eq!(rebuilt.chain[0].input, parent);
        }
    }
}

/// @brief Rebuilds an entry that was added, and checks how it was made.
///
/// @param output The output directory.
///
/// @param number The entry.
///
/// @param seeds How many seeds there are.
fn check_chain(output: &OutputDirectory, number: u32, seeds: u32) {
    let entry = |number| SavedInput::Queue(EntryId::new(number));
    let rebuilt = output.rebuild(entry(number)).unwrap();
    let halves = std::iter::successors(Some(number), |number| {
        (*number >= seeds).then_some(number / 2)
    });
    let mut expected: Vec<_> = halves.map(entry).collect();
    expected.reverse();
    let steps: Vec<_> = rebuilt.chain.iter().map(|step| step.input).collect();
    assert_eq!(steps, expected);
}

/// @brief Checks every file of a directory that has its final name.
///
/// @param out The output directory.
///
/// @param folder The directory in it. It can be missing, and then has no files.
///
/// @param totals Where the temporary files are added.
///
/// @param expected Gives the contents for a number.
///
/// @return The numbers of the files, in order.
fn files(
    out: &Path,
    folder: &str,
    totals: &mut Totals,
    expected: impl Fn(u32) -> Vec<u8>,
) -> Vec<u32> {
    let Ok(entries) = fs::read_dir(out.join(folder)) else {
        return Vec::new();
    };
    let mut numbers = Vec::new();
    for entry in entries {
        let entry = entry.unwrap();
        let kind = entry.file_type().unwrap();
        assert!(!kind.is_symlink() && !kind.is_fifo());
        let name = entry.file_name().into_string().unwrap();
        if FileName::new(name.as_bytes()).unwrap().is_temporary() {
            totals.temporary += 1;
            continue;
        }
        if kind.is_dir() || name == "seeds" {
            continue;
        }
        let digits = name.strip_prefix("id:").unwrap_or(&name);
        let digits = digits.strip_suffix(",sig:06").unwrap_or(digits);
        let number = digits.parse().unwrap();
        // Not with assert_eq, which would print both.
        assert!(
            fs::read(entry.path()).unwrap() == expected(number),
            "{folder}/{name} is not whole"
        );
        numbers.push(number);
    }
    numbers.sort_unstable();
    // None is missing in the middle.
    assert!(
        numbers
            .iter()
            .zip(0..)
            .all(|(number, index)| *number == index)
    );
    numbers
}

/// @brief Checks that files were written in the order that readers rely on.
///
/// @param first Numbers of the files that are written first.
///
/// @param then Numbers of the ones that need them.
fn assert_order(first: &[u32], then: &[u32]) {
    assert!(first.starts_with(then), "{first:?} {then:?}");
    assert!(first.len() - then.len() <= 1, "{first:?} {then:?}");
}
