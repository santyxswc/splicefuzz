/*
 * @file queue.rs
 * @brief Tests of a queue that grows.
 * @author Santiago Caicedo
 * @date 2026-12-26
 * @since 0.3.0
 * @copyright Apache-2.0
 */

//! @brief Tests of a queue that grows.

use std::fs;

use splicefuzz_core::lineage::{self, EntryId, Lineage};
use splicefuzz_engine::{Corpus as _, Finding};
use splicefuzz_store::{
    Campaign, DirectoryError, OutputDirectory, SavedInput, StoreError, StoreLimits,
};

use crate::support::{Temporary, abort, campaign, chain, seed, set_first, tree, unchanged};

#[test]
fn an_entry_is_on_the_disk_with_its_lineage() {
    let root = Temporary::new("queue-add");
    let out = root.path("out");
    let campaign = campaign(&out);
    let lineage = set_first(0, b'J');
    let entry = campaign.queue().add(b"Jello", &lineage).unwrap();
    assert_eq!(entry, EntryId::new(2), "after the two seeds");
    assert_eq!(fs::read(out.join("queue/id:000002")).unwrap(), b"Jello");
    let record = fs::read(out.join("splicefuzz/lineage/queue/000002")).unwrap();
    assert_eq!(record, lineage::encode(&lineage).as_bytes());
    // The list of the seeds is about the seeds.
    let names = fs::read_to_string(out.join("splicefuzz/seeds")).unwrap();
    assert_eq!(names.lines().count(), 2);

    // Another process sees it too.
    let output = OutputDirectory::open(&out, StoreLimits::default()).unwrap();
    let rebuilt = output.rebuild(SavedInput::Queue(entry)).unwrap();
    assert_eq!((rebuilt.bytes, rebuilt.chain.len()), (b"Jello".to_vec(), 2));
}

#[test]
fn every_copy_is_the_same_queue_and_its_entries_can_be_parents() {
    let root = Temporary::new("queue-copies");
    let mut campaign = campaign(&root.path("out"));
    let (mut one, mut two) = (campaign.queue(), campaign.queue());
    let crash = |parent| {
        let lineage = set_first(parent, b'H');
        move |campaign: &mut Campaign| {
            campaign.save(&Finding {
                kind: abort(),
                execution: 1,
                input: b"Hello",
                lineage: &lineage,
                diagnostics: b"",
                earlier: &[],
            })
        }
    };
    let error = crash(2)(&mut campaign).unwrap_err();
    assert!(matches!(error, StoreError::UnknownParent { .. }));

    assert_eq!(one.add(b"Jello", &set_first(0, b'J')).unwrap().number(), 2);
    assert_eq!(two.add(b"Yello", &set_first(2, b'Y')).unwrap().number(), 3);
    assert_eq!((one.entry_count(), two.entry_count()), (4, 4));
    let mut input = Vec::new();
    one.read(EntryId::new(3), &mut input).unwrap();
    assert_eq!(input, b"Yello");

    let saved = crash(3)(&mut campaign).unwrap();
    let rebuilt = campaign.output().rebuild(saved).unwrap();
    let steps: Vec<_> = rebuilt
        .chain
        .iter()
        .map(|step| step.input.to_string())
        .collect();
    assert_eq!(
        steps,
        [
            "queue/id:000000",
            "queue/id:000002",
            "queue/id:000003",
            "crashes/id:000000,sig:06"
        ]
    );
}

#[test]
fn an_entry_that_could_not_be_read_back_is_refused_and_nothing_is_written() {
    let root = Temporary::new("queue-refused");
    let out = root.path("out");
    let limits = StoreLimits {
        max_input_len: 4,
        lineage: lineage::Limits {
            max_operations: 0,
            ..lineage::Limits::default()
        },
        ..StoreLimits::default()
    };
    let campaign = Campaign::create(&out, vec![seed(b"a", b"")], limits).unwrap();
    let mut queue = campaign.queue();
    let before = tree(&out);
    for (input, lineage, message) in [
        (
            &b"12345"[..],
            unchanged(0),
            "queue/id:000001 would have more than 4 bytes",
        ),
        (
            b"",
            unchanged(1),
            "queue/id:000001 comes from entry 1 of the queue, which is not there",
        ),
        (
            b"",
            set_first(0, 0),
            "the lineage record of queue/id:000001 is not valid: \
             line 3: more operations than the limit of 0",
        ),
        (
            b"",
            Lineage::Seed,
            "queue/id:000001 is not a seed, and its lineage names no parent",
        ),
    ] {
        let error = queue.add(input, &lineage).unwrap_err();
        assert_eq!(chain(&error), message);
        assert_eq!(queue.entry_count(), 1);
    }
    assert_eq!(tree(&out), before);
    assert_eq!(queue.add(b"", &unchanged(0)).unwrap().number(), 1);
}

#[test]
fn a_name_that_is_taken_is_not_overwritten_and_the_queue_stays_as_it_was() {
    for taken in ["splicefuzz/lineage/queue/000002", "queue/id:000002"] {
        let root = Temporary::new(&format!("queue-taken-{}", taken.len()));
        let out = root.path("out");
        let campaign = campaign(&out);
        let mut queue = campaign.queue();
        fs::write(out.join(taken), "not ours").unwrap();
        // The second time it is not better.
        for _ in 0..2 {
            let error = queue.add(b"Jello", &set_first(0, b'J')).unwrap_err();
            assert!(
                matches!(
                    error,
                    StoreError::Write {
                        source: DirectoryError::Exists,
                        ..
                    }
                ),
                "{error:?}"
            );
            assert_eq!(queue.entry_count(), 2);
            let error = queue.read(EntryId::new(2), &mut Vec::new()).unwrap_err();
            assert!(matches!(error, StoreError::UnknownEntry { .. }));
        }
        assert_eq!(fs::read(out.join(taken)).unwrap(), b"not ours");
    }
}

#[test]
fn a_folder_that_was_replaced_gets_no_entries() {
    let root = Temporary::new("queue-replaced");
    let out = root.path("out");
    let campaign = campaign(&out);
    fs::rename(out.join("queue"), root.path("moved")).unwrap();
    fs::create_dir(out.join("queue")).unwrap();
    let error = campaign
        .queue()
        .add(b"Jello", &set_first(0, b'J'))
        .unwrap_err();
    assert!(
        matches!(&error, StoreError::Replaced { folder } if folder == "queue"),
        "{error:?}"
    );
    assert_eq!(fs::read_dir(out.join("queue")).unwrap().count(), 0);
}
