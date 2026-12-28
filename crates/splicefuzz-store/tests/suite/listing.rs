/*
 * @file listing.rs
 * @brief Tests of the list of findings, in directories that are traps.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.7.0
 * @copyright Apache-2.0
 */

//! @brief Tests of the list of findings, in directories that are traps.

use std::fs;
use std::io::Write as _;
use std::os::unix::fs::symlink;
use std::os::unix::net::UnixListener;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};

use splicefuzz_store::{
    Findings, FindingsFolder, MAX_ENTRIES, OutputDirectory, ReadError, SavedInput, StoreError,
    StoreLimits,
};

use crate::support::{Temporary, campaign, chain};

/// @brief Most bytes of an input in these tests.
const MAXIMUM: u32 = 1 << 16;

/// @brief Creates a campaign and opens its directory for reading.
///
/// @param root Where it goes.
///
/// @return The directory. It has no findings.
fn output(root: &Temporary) -> OutputDirectory {
    drop(campaign(&root.path("out")));
    let limits = StoreLimits {
        max_input_len: MAXIMUM,
        ..StoreLimits::default()
    };
    OutputDirectory::open(&root.path("out"), limits).unwrap()
}

#[test]
fn the_smallest_input_comes_first_and_the_number_decides_between_equals() {
    let root = Temporary::new("listing-order");
    let output = output(&root);
    for (name, bytes) in [
        ("id:000000,sig:06", "long"),
        ("id:000001,sig:11", "bb"),
        ("id:000002,sig:06", "aa"),
        ("id:000003,sig:06", ""),
    ] {
        fs::write(root.path("out/crashes").join(name), bytes).unwrap();
    }
    let found = output.findings(FindingsFolder::Crashes, 4).unwrap();
    let inputs: Vec<(u32, u64)> = found
        .inputs
        .iter()
        .map(|(input, size)| (input.number(), *size))
        .collect();
    assert_eq!(inputs, [(3, 0), (1, 2), (2, 2), (0, 4)]);
    assert!(found.skipped.is_empty());
    let hangs = output.findings(FindingsFolder::Hangs, 0).unwrap();
    assert!(hangs.inputs.is_empty() && hangs.skipped.is_empty());
}

#[test]
fn only_regular_files_with_the_name_of_a_finding_are_inputs() {
    let root = Temporary::new("listing-traps");
    let output = output(&root);
    let crashes = root.path("out/crashes");
    symlink("/dev/zero", crashes.join("id:000000,sig:06")).unwrap();
    fs::create_dir(crashes.join("id:000001,sig:06")).unwrap();
    let fifo = crashes.join("id:000002,sig:06");
    let status = Command::new("mkfifo").arg(fifo).status();
    assert!(status.unwrap().success());
    let _listener = UnixListener::bind(crashes.join("id:000003,sig:06")).unwrap();
    fs::write(crashes.join("id:4"), "").unwrap();
    fs::write(crashes.join("\x1b[2J"), "").unwrap();
    fs::write(crashes.join(".splicefuzz-tmp-1-1"), "").unwrap();
    fs::write(crashes.join("id:000005,sig:06,before:01"), "").unwrap();
    let Findings { inputs, skipped } = output.findings(FindingsFolder::Crashes, 100).unwrap();
    assert_eq!(inputs, []);
    let skipped: Vec<String> = skipped
        .iter()
        .map(|entry| format!("{}: {}", entry.name, entry.reason))
        .collect();
    assert_eq!(
        skipped,
        [
            "\\x1b[2J: its name is not the one of a saved input",
            ".splicefuzz-tmp-1-1: it is a temporary file",
            "id:000000,sig:06: it is a symbolic link, which is not followed",
            "id:000001,sig:06: it is not a regular file",
            "id:000002,sig:06: it is not a regular file",
            "id:000003,sig:06: it is not a regular file",
            "id:000005,sig:06,before:01: its name is not the one of a saved input",
            "id:4: its name is not the one of a saved input",
        ]
    );
}

#[test]
fn what_was_run_before_a_finding_belongs_to_it() {
    let root = Temporary::new("listing-before");
    let output = output(&root);
    let folder = root.path("out/not-reproduced");
    for name in [
        "id:000000,sig:11",
        "id:000000,sig:11,before:01",
        "id:000000,sig:11,before:1",
        "id:000000,before:01",
    ] {
        fs::write(folder.join(name), "").unwrap();
    }
    let found = output.findings(FindingsFolder::NotReproduced, 100).unwrap();
    assert_eq!(found.inputs.len(), 1);
    assert_eq!(found.skipped.len(), 2);
}

#[test]
fn a_directory_with_too_many_entries_is_refused() {
    let root = Temporary::new("listing-many");
    let output = output(&root);
    let hangs = root.path("out/hangs");
    for number in 0..=MAX_ENTRIES {
        fs::File::create(hangs.join(format!("id:{number:06}"))).unwrap();
    }
    // The list ends at the first name over the limit, however many follow it.
    let error = output
        .findings(FindingsFolder::Hangs, MAX_ENTRIES)
        .unwrap_err();
    assert_eq!(
        chain(&error),
        "cannot use the directory hangs of the campaign: it has more than 65536 entries"
    );
    let found = output
        .findings(FindingsFolder::Hangs, MAX_ENTRIES + 1)
        .unwrap();
    assert_eq!(found.inputs.len(), MAX_ENTRIES + 1);
}

#[test]
fn a_directory_that_is_a_link_or_is_missing_is_refused() {
    let root = Temporary::new("listing-link");
    let output = output(&root);
    fs::remove_dir(root.path("out/crashes")).unwrap();
    let list = || output.findings(FindingsFolder::Crashes, 10).unwrap_err();
    assert!(matches!(list(), StoreError::Folder { .. }));
    symlink("hangs", root.path("out/crashes")).unwrap();
    assert!(chain(&list()).ends_with("it is a symbolic link, which is not followed"));
}

#[test]
fn a_file_that_grows_is_read_within_the_limit() {
    let root = Temporary::new("listing-grows");
    let output = output(&root);
    let path = root.path("out/hangs/id:000000");
    fs::write(&path, "x").unwrap();
    let listed = output.findings(FindingsFolder::Hangs, 1).unwrap().inputs;
    assert_eq!(listed, [(SavedInput::Hang(0), 1)]);
    let ended = AtomicBool::new(false);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            let mut file = fs::OpenOptions::new().append(true).open(&path).unwrap();
            while !ended.load(Ordering::Relaxed) {
                file.write_all(&[b'x'; 100]).unwrap();
            }
        });
        let mut bytes = Vec::new();
        let error = loop {
            match output.input(SavedInput::Hang(0), &mut bytes) {
                Ok(()) => assert!(bytes.len() <= 1 << 16),
                Err(error) => break error,
            }
        };
        ended.store(true, Ordering::Relaxed);
        assert!(bytes.len() <= (1 << 16) + 1);
        let maximum = MAXIMUM.into();
        assert!(matches!(
            error,
            StoreError::Read { source: ReadError::TooLarge { maximum: found }, .. } if found == maximum
        ));
    });
}
