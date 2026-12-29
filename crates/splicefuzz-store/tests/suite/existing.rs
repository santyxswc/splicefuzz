/*
 * @file existing.rs
 * @brief Going on in the directory of a campaign: what is removed, and what is refused.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.8.0
 * @copyright Apache-2.0
 */

//! @brief Going on in the directory of a campaign: what is removed, and what is refused.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write as _;
use std::os::unix::fs::symlink;
use std::path::Path;

use splicefuzz_core::Signal;
use splicefuzz_core::lineage::EntryId;
use splicefuzz_engine::{
    CheckpointSink as _, Corpus as _, Finding, FindingCounts, FindingKind, TakenBack,
};
use splicefuzz_store::{Campaign, Entries, Existing, Kept, StoreError, StoreLimits};

use crate::support::{Temporary, abort, campaign, chain, record_jello, seed, set_first, tree};

/// @brief Saves a finding of any kind.
///
/// @param campaign The campaign.
///
/// @param kind The kind.
///
/// @param input The input. It is stored as if it came from the first seed.
fn record(campaign: &mut Campaign, kind: FindingKind, input: &[u8]) {
    let earlier = [b"one".to_vec(), b"two".to_vec()];
    let earlier = match kind {
        FindingKind::NotReproduced { .. } => &earlier[..],
        _ => &[],
    };
    let finding = Finding {
        kind,
        execution: 1,
        input,
        lineage: &set_first(0, input[0]),
        diagnostics: b"text",
        earlier,
    };
    campaign.save(&finding).unwrap();
}

/// @brief A crash that was not reproduced.
///
/// @return The kind.
fn doubtful() -> FindingKind {
    FindingKind::NotReproduced {
        signal: Signal::new(11).unwrap(),
    }
}

/// @brief Counts recorded findings as a checkpoint does.
///
/// @param kinds The kinds, with how many of each.
///
/// @return The counts.
fn counts(kinds: &[(FindingKind, u64)]) -> BTreeMap<FindingKind, FindingCounts> {
    let count = |recorded| FindingCounts {
        recorded,
        ..FindingCounts::default()
    };
    kinds
        .iter()
        .map(|(kind, recorded)| (*kind, count(*recorded)))
        .collect()
}

/// @brief Opens a directory to go on in it.
///
/// @param path The directory.
///
/// @return It.
fn existing(path: &Path) -> Existing {
    Existing::open(path).unwrap()
}

/// @brief Says why a directory cannot be opened.
///
/// @param path The directory.
///
/// @return The error with its causes.
fn refused(path: &Path) -> String {
    chain(&Existing::open(path).unwrap_err())
}

#[test]
fn what_is_newer_is_removed_and_the_rest_is_not_touched() {
    let root = Temporary::new("take-back");
    let out = root.path("out");
    let mut first = campaign(&out);
    let mut log = first.create_log().unwrap();
    first.queue().add(b"Hello", &set_first(0, b'H')).unwrap();
    record_jello(&mut first);
    record(&mut first, doubtful(), b"Yello");
    log.write_all(b"one\n").unwrap();
    first.checkpoint(b"where it was").unwrap();
    let before = tree(&out);

    first.queue().add(b"Cello", &set_first(0, b'C')).unwrap();
    first.queue().add(b"Dello", &set_first(2, b'D')).unwrap();
    record(&mut first, abort(), b"Aello");
    let segv = FindingKind::Crashed {
        signal: Signal::new(11).unwrap(),
    };
    record(&mut first, segv, b"Bello");
    record(&mut first, FindingKind::TimedOut, b"Eello");
    record(&mut first, doubtful(), b"Fello");
    first.save_dictionary("\"word\"\n").unwrap();
    log.write_all(b"two\nthr").unwrap();
    drop((first, log));
    // What a process that was killed was writing.
    for folder in [
        "",
        "queue",
        "crashes",
        "splicefuzz",
        "splicefuzz/lineage/queue",
    ] {
        fs::write(out.join(folder).join(".splicefuzz-tmp-1-1"), "half").unwrap();
    }

    let found = existing(&out);
    assert_eq!(found.checkpoint().unwrap(), b"where it was");
    let kept = Kept::new(3, &counts(&[(abort(), 1), (doubtful(), 1)]), 4).unwrap();
    let mut entries = found.entries(kept.entries).unwrap();
    assert_eq!(entries.entry_count(), 3);
    for (entry, expected) in [&b"hello"[..], b"", b"Hello"].into_iter().enumerate() {
        let mut bytes = Vec::new();
        let entry = EntryId::new(entry.try_into().unwrap());
        entries.read(entry, &mut bytes).unwrap();
        assert_eq!(bytes, expected);
    }
    let error = entries.read(EntryId::new(3), &mut Vec::new()).unwrap_err();
    assert!(matches!(error, StoreError::UnknownEntry { .. }));
    assert!(entries.add(b"", &set_first(0, 0)).is_err());
    let findings = found.findings(&kept).unwrap();
    let expected = [
        (abort(), b"Jello".to_vec()),
        (doubtful(), b"Yello".to_vec()),
    ];
    assert_eq!(findings, expected);

    let (mut second, mut log, taken) = found.take_back(&kept, entries).unwrap();
    let expected = TakenBack {
        entries: 2,
        findings: 4,
        log_bytes: 7,
    };
    assert_eq!(taken, expected);
    assert_eq!(tree(&out), before);

    // The numbers go on where they were.
    let entry = second.queue().add(b"Zello", &set_first(0, b'Z')).unwrap();
    assert_eq!(entry.number(), 3);
    record(&mut second, abort(), b"Xello");
    record(&mut second, FindingKind::TimedOut, b"Wello");
    record(&mut second, doubtful(), b"Vello");
    log.write_all(b"new\n").unwrap();
    for file in [
        "crashes/id:000001,sig:06",
        "hangs/id:000000",
        "not-reproduced/id:000001,sig:11",
    ] {
        assert!(out.join(file).exists(), "{file}");
    }
    assert_eq!(fs::read(out.join("events.jsonl")).unwrap(), b"one\nnew\n");
}

#[test]
fn only_names_of_a_campaign_are_removed_and_no_link_is_followed() {
    let root = Temporary::new("take-back-names");
    let out = root.path("out");
    drop(campaign(&out).create_log().unwrap());
    fs::write(root.path("outside"), "untouched").unwrap();
    for name in ["notes", "id:9", "id:0000009", "id:000009,x"] {
        fs::write(out.join("queue").join(name), "mine").unwrap();
    }
    fs::write(out.join("splicefuzz/lineage/queue/7"), "mine").unwrap();
    symlink(root.path("outside"), out.join("queue/id:000009")).unwrap();
    let kept = Kept::new(2, &BTreeMap::new(), 0).unwrap();
    let found = existing(&out);
    let entries = found.entries(2).unwrap();
    let (_, _, taken) = found.take_back(&kept, entries).unwrap();
    assert_eq!(taken.entries, 1);
    assert!(!out.join("queue/id:000009").is_symlink());
    assert_eq!(fs::read(root.path("outside")).unwrap(), b"untouched");
    for name in ["notes", "id:9", "id:0000009", "id:000009,x"] {
        assert!(out.join("queue").join(name).exists(), "{name}");
    }
    assert!(out.join("splicefuzz/lineage/queue/7").exists());
}

#[test]
fn a_link_that_somebody_planted_is_removed_or_refused_and_never_followed() {
    let root = Temporary::new("take-back-links");
    let outside = root.path("outside");
    fs::create_dir(&outside).unwrap();
    for name in ["file", "id:000009", "id:000009,sig:06", "9", "id:000000"] {
        fs::write(outside.join(name), "untouched").unwrap();
    }
    let untouched = tree(&outside);
    let kept = Kept::new(2, &BTreeMap::new(), 0).unwrap();

    // With the names of later files, in every directory: the links go.
    let out = root.path("later");
    drop(campaign(&out).create_log().unwrap());
    let links = [
        "queue/id:000009",
        "crashes/id:000009,sig:06",
        "hangs/id:000009",
        "not-reproduced/id:000009,sig:06",
        "not-reproduced/id:000009,sig:06,before:01",
        "splicefuzz/auto-dictionary",
        "queue/.splicefuzz-tmp-1-1",
    ];
    for link in links {
        symlink(outside.join("file"), out.join(link)).unwrap();
    }
    symlink(&outside, out.join("crashes/id:000010,sig:06")).unwrap();
    let found = existing(&out);
    let entries = found.entries(2).unwrap();
    let (_, _, taken) = found.take_back(&kept, entries).unwrap();
    assert_eq!((taken.entries, taken.findings), (1, 4));
    for link in links {
        assert!(!out.join(link).is_symlink(), "{link}");
    }
    assert_eq!(tree(&outside), untouched);

    // With the name of something that is read, it is an error.
    let out = root.path("read");
    drop(campaign(&out).create_log().unwrap());
    for name in [
        "queue/id:000000",
        "events.jsonl",
        "splicefuzz/parameters",
        "splicefuzz/checkpoint",
    ] {
        let _ = fs::remove_file(out.join(name));
        symlink(outside.join("file"), out.join(name)).unwrap();
    }
    symlink(outside.join("file"), out.join("crashes/id:000000,sig:06")).unwrap();
    let found = existing(&out);
    assert!(found.entries(1).is_err());
    assert!(found.parameters().is_err());
    assert!(matches!(found.checkpoint(), Err(StoreError::Read { .. })));
    let one = Kept::new(2, &counts(&[(abort(), 1)]), 0).unwrap();
    assert!(found.findings(&one).is_err());
    assert!(found.take_back(&kept, Entries::default()).is_err());

    // So is a directory that is a link, before anything is looked at.
    for folder in ["queue", "crashes", "splicefuzz/lineage/queue", "splicefuzz"] {
        let out = root.path("folder");
        drop(campaign(&out).create_log().unwrap());
        fs::remove_dir_all(out.join(folder)).unwrap();
        symlink(&outside, out.join(folder)).unwrap();
        refused(&out);
        fs::remove_dir_all(&out).unwrap();
    }
    assert_eq!(tree(&outside), untouched);
}

#[test]
fn one_process_at_a_time_works_in_a_directory() {
    let root = Temporary::new("in-use");
    let out = root.path("out");
    let first = campaign(&out);
    let queue = first.queue();
    let message = format!("{} is in use by another process", out.display());
    assert_eq!(refused(&out), message);
    // Whoever can still write has it.
    drop(first);
    assert_eq!(refused(&out), message);
    drop(queue);
    let second = existing(&out);
    assert_eq!(refused(&out), message);
    // Reading needs no lock.
    assert!(splicefuzz_store::OutputDirectory::open(&out, StoreLimits::default()).is_ok());
    drop(second);
    drop(existing(&out));
}

#[test]
fn a_directory_that_cannot_go_on_says_why() {
    let root = Temporary::new("no-resume");
    let out = root.path("out");
    fs::create_dir(&out).unwrap();
    let message = format!(
        "{} is not the output directory of a campaign",
        out.display()
    );
    assert_eq!(refused(&out), message);
    drop(campaign(&out));
    let found = existing(&out);
    let error = found.checkpoint().unwrap_err();
    assert!(matches!(error, StoreError::NoCheckpoint));
    let error = chain(&found.parameters().unwrap_err());
    assert!(
        error.starts_with("cannot read splicefuzz/parameters: "),
        "{error}"
    );
    fs::write(out.join("splicefuzz/parameters"), b"\xff").unwrap();
    let error = found.parameters().unwrap_err();
    assert_eq!(error.to_string(), "splicefuzz/parameters is not a text");
    fs::write(out.join("splicefuzz/parameters"), "text").unwrap();
    assert_eq!(found.parameters().unwrap(), "text");
    fs::create_dir(out.join("splicefuzz/checkpoint")).unwrap();
    let error = found.checkpoint().unwrap_err();
    assert!(matches!(error, StoreError::Read { .. }), "{error:?}");
    let error = found.entries(3).unwrap_err();
    assert!(error.to_string().starts_with("cannot read queue/id:000002"));

    // Nothing is removed if the log is not what it was.
    fs::write(out.join("queue/id:000002"), "newer").unwrap();
    let kept = Kept::new(2, &BTreeMap::new(), 5).unwrap();
    let error = chain(&found.take_back(&kept, Entries::default()).unwrap_err());
    assert!(error.starts_with("cannot read events.jsonl: "), "{error}");
    fs::write(out.join("events.jsonl"), "four").unwrap();
    let error = chain(
        &existing(&out)
            .take_back(&kept, Entries::default())
            .unwrap_err(),
    );
    let expected = "cannot go on with the log events.jsonl: it has less than 5 bytes";
    assert_eq!(error, expected);
    assert!(out.join("queue/id:000002").exists());
    // A directory with the name of an entry is not one that a campaign made.
    fs::create_dir(out.join("queue/id:000003")).unwrap();
    fs::write(out.join("events.jsonl"), "five.").unwrap();
    let error = chain(
        &existing(&out)
            .take_back(&kept, Entries::default())
            .unwrap_err(),
    );
    let expected = "cannot take back what queue has after the checkpoint: \
                    the system could not remove the file: ";
    assert!(error.starts_with(expected), "{error}");

    fs::remove_dir_all(out.join("hangs")).unwrap();
    assert!(refused(&out).starts_with("cannot use the directory hangs"));
}

#[test]
fn a_checkpoint_replaces_the_one_before() {
    let root = Temporary::new("checkpoint");
    let out = root.path("out");
    let seeds = vec![seed(b"a", b"hello")];
    let mut campaign = Campaign::create(&out, seeds, StoreLimits::default()).unwrap();
    for text in [&b"first"[..], b"2", b""] {
        campaign.checkpoint(text).unwrap();
        assert_eq!(fs::read(out.join("splicefuzz/checkpoint")).unwrap(), text);
    }
    // More findings than numbers is something that no campaign says.
    let many = u64::from(u32::MAX);
    assert!(Kept::new(1, &counts(&[(abort(), many)]), 0).is_some());
    assert!(Kept::new(1, &counts(&[(abort(), many + 1)]), 0).is_none());
    let segv = FindingKind::Crashed {
        signal: Signal::new(11).unwrap(),
    };
    assert!(Kept::new(1, &counts(&[(abort(), many), (segv, 1)]), 0).is_none());
}
