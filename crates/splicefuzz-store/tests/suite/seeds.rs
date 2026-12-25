/*
 * @file seeds.rs
 * @brief Tests of a directory of seeds with traps in it.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

//! @brief Tests of a directory of seeds with traps in it.

use std::ffi::OsStr;
use std::fs::{self, File};
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::os::unix::net::UnixListener;
use std::process::Command;
use std::sync::mpsc;
use std::time::Duration;

use splicefuzz_store::{DirectoryError, ReadError, SeedLimits, Seeds, SkipReason, load_seeds};

use crate::support::{Temporary, chain, seed};

/// @brief Lists what was skipped.
///
/// @param seeds What was read.
///
/// @return For each entry its name and the reason, both as they are displayed.
fn skipped(seeds: &Seeds) -> Vec<(String, String)> {
    seeds
        .skipped
        .iter()
        .map(|entry| (entry.name.to_string(), chain(&entry.reason)))
        .collect()
}

#[test]
fn seeds_are_in_the_order_of_the_bytes_of_their_names() {
    let root = Temporary::new("seeds-order");
    let names = [
        b"\x1b[2J".as_slice(),
        b"10",
        b"9",
        b"B",
        b"a",
        b"a.txt",
        b"\xff\xfe",
    ];
    for name in names.iter().rev() {
        fs::write(root.path("").join(OsStr::from_bytes(name)), name).unwrap();
    }
    let found = load_seeds(&root.path(""), &SeedLimits::default()).unwrap();
    assert_eq!(found.seeds, names.map(|name| seed(name, name)));
    assert!(found.skipped.is_empty());
    // What is not text, or would act on a terminal, is shown escaped.
    assert_eq!(found.seeds[0].name.to_string(), r"\x1b[2J");
    assert_eq!(found.seeds[6].name.to_string(), r"\xff\xfe");
}

#[test]
fn traps_are_skipped_with_a_reason_and_without_waiting() {
    let root = Temporary::new("seeds-traps");
    fs::write(root.path("good"), "good").unwrap();
    fs::write(root.path("empty"), "").unwrap();
    fs::create_dir(root.path("directory")).unwrap();
    fs::write(root.path("directory/inner"), "not read").unwrap();
    symlink("/etc/passwd", root.path("link-file")).unwrap();
    symlink("directory", root.path("link-directory")).unwrap();
    symlink("/dev/zero", root.path("link-device")).unwrap();
    symlink("nowhere", root.path("link-dangling")).unwrap();
    let status = Command::new("mkfifo").arg(root.path("fifo")).status();
    assert!(status.unwrap().success());
    let _listener = UnixListener::bind(root.path("socket")).unwrap();
    // It takes no space, and does not fit in the memory of the container.
    let huge = File::create(root.path("huge")).unwrap();
    huge.set_len(10_000_000_000).unwrap();
    fs::write(root.path(".splicefuzz-tmp-1-0"), "partial").unwrap();

    // If something waits for the FIFO, the test fails instead of hanging.
    let (sender, receiver) = mpsc::channel();
    let path = root.path("");
    std::thread::spawn(move || sender.send(load_seeds(&path, &SeedLimits::default())));
    let found = receiver
        .recv_timeout(Duration::from_secs(60))
        .unwrap()
        .unwrap();

    assert_eq!(found.seeds, [seed(b"empty", b""), seed(b"good", b"good")]);
    let link = "it is a symbolic link, which is not followed";
    let other = "it is not a regular file";
    let expected = [
        (".splicefuzz-tmp-1-0", "it is a temporary file"),
        ("directory", other),
        ("fifo", other),
        ("huge", "it has more than 1048576 bytes"),
        ("link-dangling", link),
        ("link-device", link),
        ("link-directory", link),
        ("link-file", link),
        ("socket", other),
    ]
    .map(|(name, reason)| (name.to_owned(), reason.to_owned()));
    assert_eq!(skipped(&found), expected);
}

#[test]
fn devices_are_skipped() {
    let found = load_seeds("/dev".as_ref(), &SeedLimits::default()).unwrap();
    let null = found
        .skipped
        .iter()
        .find(|entry| entry.name.as_bytes() == b"null")
        .unwrap();
    assert!(matches!(
        null.reason,
        SkipReason::Unusable(ReadError::NotRegular)
    ));
}

#[test]
fn a_file_that_cannot_be_read_does_not_stop_the_others() {
    let root = Temporary::new("seeds-denied");
    fs::write(root.path("a"), "a").unwrap();
    fs::write(root.path("b"), "b").unwrap();
    fs::set_permissions(root.path("a"), fs::Permissions::from_mode(0o000)).unwrap();
    let found = load_seeds(&root.path(""), &SeedLimits::default()).unwrap();
    assert_eq!(found.seeds, [seed(b"b", b"b")]);
    assert!(matches!(
        found.skipped[0].reason,
        SkipReason::Unusable(ReadError::System(_))
    ));
}

#[test]
fn a_seed_beyond_the_maximum_length_is_skipped_and_not_cut() {
    let root = Temporary::new("seeds-length");
    fs::write(root.path("a"), "12345").unwrap();
    fs::write(root.path("b"), "1234").unwrap();
    let limits = SeedLimits {
        max_input_len: 4,
        ..SeedLimits::default()
    };
    let found = load_seeds(&root.path(""), &limits).unwrap();
    assert_eq!(found.seeds, [seed(b"b", b"1234")]);
    assert!(matches!(
        found.skipped[0].reason,
        SkipReason::Unusable(ReadError::TooLarge { maximum: 4 })
    ));
}

#[test]
fn the_seeds_together_have_a_limit() {
    let root = Temporary::new("seeds-total");
    for (name, contents) in [
        ("a", "123"),
        ("b", "456"),
        ("c", "78"),
        ("d", ""),
        ("e", "9"),
    ] {
        fs::write(root.path(name), contents).unwrap();
    }
    let limits = SeedLimits {
        max_total_len: 5,
        ..SeedLimits::default()
    };
    let found = load_seeds(&root.path(""), &limits).unwrap();
    assert_eq!(
        found.seeds,
        [seed(b"a", b"123"), seed(b"c", b"78"), seed(b"d", b"")]
    );
    let reason = "with it the seeds have more than 5 bytes";
    assert_eq!(
        skipped(&found),
        ["b", "e"].map(|name| (name.to_owned(), reason.to_owned()))
    );
    assert!(matches!(
        found.skipped[0].reason,
        SkipReason::TotalTooLarge { maximum: 5 }
    ));
}

#[test]
fn too_many_entries_are_an_error() {
    let root = Temporary::new("seeds-entries");
    for name in ["a", "b", "c"] {
        fs::write(root.path(name), "").unwrap();
    }
    let limits = |max_entries| SeedLimits {
        max_entries,
        ..SeedLimits::default()
    };
    assert_eq!(
        load_seeds(&root.path(""), &limits(3)).unwrap().seeds.len(),
        3
    );
    let error = load_seeds(&root.path(""), &limits(2)).unwrap_err();
    assert!(matches!(
        error.source,
        DirectoryError::TooManyNames { maximum: 2 }
    ));
}

#[test]
fn a_directory_that_cannot_be_used_is_an_error_with_its_path_escaped() {
    let root = Temporary::new("seeds-directory");
    let empty = load_seeds(&root.path(""), &SeedLimits::default()).unwrap();
    assert!(empty.seeds.is_empty() && empty.skipped.is_empty());

    fs::write(root.path("file"), "").unwrap();
    symlink(root.path(""), root.path("\x1b[31m")).unwrap();
    let load = |name| load_seeds(&root.path(name), &SeedLimits::default()).unwrap_err();
    assert!(matches!(load("file").source, DirectoryError::NotDirectory));
    assert!(matches!(load("no").source, DirectoryError::System { .. }));
    let error = load("\x1b[31m");
    assert!(matches!(error.source, DirectoryError::Link));
    let text = chain(&error);
    assert!(text.starts_with("cannot read the seeds in /"), "{text}");
    assert!(
        text.ends_with(r"/\x1b[31m: it is a symbolic link, which is not followed"),
        "{text}"
    );
}
