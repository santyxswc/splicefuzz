/*
 * @file rebuild.rs
 * @brief Tests of rebuilding saved inputs from directories that were edited.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

//! @brief Tests of rebuilding saved inputs from directories that were edited.

use std::fs;
use std::path::Path;

use splicefuzz_core::lineage::{self, DecodeError, EntryId, Lineage};
use splicefuzz_core::mutation::{CarriedBytes, MutationOp};
use splicefuzz_engine::{Corpus as _, Finding};
use splicefuzz_store::{OutputDirectory, SavedInput, Step, StoreError, StoreLimits};

use crate::support::{Temporary, abort, campaign, chain, record_jello, set_first, unchanged};

/// @brief Names an entry of the queue.
///
/// @param number Its number.
///
/// @return The entry.
fn queue(number: u32) -> SavedInput {
    SavedInput::Queue(EntryId::new(number))
}

/// @brief Writes an entry of the queue by hand, as somebody who edits the
/// directory does. Nothing checks it.
///
/// @param out The output directory.
///
/// @param number Its number.
///
/// @param bytes Its bytes.
///
/// @param lineage Where it says that it comes from.
fn plant(out: &Path, number: u32, bytes: &[u8], lineage: &Lineage) {
    fs::write(out.join(format!("queue/id:{number:06}")), bytes).unwrap();
    let record = out.join(format!("splicefuzz/lineage/queue/{number:06}"));
    fs::write(record, lineage::encode(lineage)).unwrap();
}

/// @brief Creates a campaign whose queue is 0 `hello`, 1 empty, 2 `Jello` from 0
/// and 3 `Jell` from 2, and whose crash is `Bell` from 3.
///
/// @param out The output directory.
///
/// @return The directory for reading, and the crash.
fn long_chain(out: &Path) -> (OutputDirectory, SavedInput) {
    let mut campaign = campaign(out);
    let crash = record_jello(&mut campaign);
    plant(out, 2, b"Jello", &set_first(0, b'J'));
    plant(out, 3, b"Jell", &cut_last());
    fs::write(out.join(crash.to_string()), "Bell").unwrap();
    let record = lineage::encode(&set_first(3, b'B'));
    fs::write(out.join("splicefuzz/lineage/crashes/000000"), record).unwrap();
    let output = OutputDirectory::open(out, StoreLimits::default()).unwrap();
    (output, crash)
}

/// @brief Describes entry 3, which is entry 2 without its last byte.
///
/// @return Where it comes from.
fn cut_last() -> Lineage {
    Lineage::Derived {
        parent: EntryId::new(2),
        ops: vec![MutationOp::Delete {
            offset: 4,
            len: 1.try_into().unwrap(),
        }],
    }
}

/// @brief Gives the operations of a lineage.
///
/// @param lineage The lineage of an input that has a parent.
///
/// @return The operations.
fn ops(lineage: Lineage) -> Vec<MutationOp> {
    let Lineage::Derived { ops, .. } = lineage else {
        panic!("a seed has no operations");
    };
    ops
}

#[test]
fn a_finding_is_rebuilt_from_its_seed() {
    let root = Temporary::new("rebuild-one");
    let mut campaign = campaign(&root.path("out"));
    let saved = record_jello(&mut campaign);
    let rebuilt = campaign.output().rebuild(saved).unwrap();
    assert_eq!(rebuilt.bytes, b"Jello");
    assert_eq!(
        rebuilt.chain,
        [
            Step {
                input: queue(0),
                ops: vec![]
            },
            Step {
                input: saved,
                ops: ops(set_first(0, b'J'))
            },
        ]
    );
    let seed = campaign.output().rebuild(queue(1)).unwrap();
    assert_eq!(seed.bytes, b"");
    assert_eq!(seed.chain.len(), 1);
}

#[test]
fn a_chain_of_several_steps_is_followed_to_the_seed() {
    let root = Temporary::new("rebuild-chain");
    let (output, crash) = long_chain(&root.path("out"));
    let rebuilt = output.rebuild(crash).unwrap();
    assert_eq!(rebuilt.bytes, b"Bell");
    let steps: Vec<_> = rebuilt.chain.iter().map(|step| step.input).collect();
    assert_eq!(steps, [queue(0), queue(2), queue(3), crash]);
    assert_eq!(rebuilt.chain[2].ops, ops(cut_last()));
}

#[test]
fn a_very_long_chain_is_followed_without_recursion() {
    let root = Temporary::new("rebuild-long");
    let mut campaign = campaign(&root.path("out"));
    let mut queue_of_campaign = campaign.queue();
    // Entry 2 comes from entry 0, and each of the others from the one before.
    let last = 2 + 3000;
    for number in 2_u32..=last {
        let parent = if number == 2 { 0 } else { number - 1 };
        let value = number.to_le_bytes()[0];
        let input = [value, b'e', b'l', b'l', b'o'];
        let entry = queue_of_campaign.add(&input, &set_first(parent, value));
        assert_eq!(entry.unwrap().number(), number);
    }
    let saved = campaign
        .save(&Finding {
            kind: abort(),
            execution: 1,
            input: b"Jello",
            lineage: &set_first(last, b'J'),
            diagnostics: b"",
            earlier: &[],
        })
        .unwrap();
    let rebuilt = campaign.output().rebuild(saved).unwrap();
    assert_eq!(rebuilt.bytes, b"Jello");
    assert_eq!(rebuilt.chain.len(), 3003);
    assert_eq!(rebuilt.chain[0].input, queue(0));
}

#[test]
fn a_changed_file_is_named() {
    let root = Temporary::new("rebuild-changed");
    let out = root.path("out");
    let (output, crash) = long_chain(&out);
    // From the end to the start: the nearest to the seed is the one named.
    for (path, bytes, changed) in [
        ("crashes/id:000000,sig:06", "Belk", crash),
        ("queue/id:000003", "jell", queue(3)),
        ("queue/id:000002", "Jello!", queue(2)),
        // Nothing says what a seed was, so its first child is what differs.
        ("queue/id:000000", "hellO", queue(2)),
    ] {
        fs::write(out.join(path), bytes).unwrap();
        let error = output.rebuild(crash).unwrap_err();
        assert!(
            matches!(error, StoreError::Differs { input } if input == changed),
            "{error:?}"
        );
        assert_eq!(
            error.to_string(),
            format!("{changed} is not what its lineage gives")
        );
    }
}

#[test]
fn a_record_that_is_not_valid_is_refused() {
    let root = Temporary::new("rebuild-record");
    let out = root.path("out");
    let (output, crash) = long_chain(&out);
    fs::write(
        out.join("splicefuzz/lineage/queue/000002"),
        "splicefuzz-lineage 1\nparent 0\nset-byte 0\n",
    )
    .unwrap();
    let error = output.rebuild(crash).unwrap_err();
    assert!(
        matches!(
            error,
            StoreError::Lineage {
                input,
                source: DecodeError::Line { line: 3, .. }
            } if input == queue(2)
        ),
        "{error:?}"
    );
    // Beyond the limit, which leaves room for an input that it carries, it is not
    // even read whole.
    let huge = fs::File::create(out.join("splicefuzz/lineage/queue/000002")).unwrap();
    huge.set_len(10_000_000_000).unwrap();
    let error = output.lineage(queue(2)).unwrap_err();
    assert_eq!(
        chain(&error),
        "cannot read splicefuzz/lineage/queue/000002: it has more than 2359296 bytes"
    );
}

#[test]
fn operations_that_do_not_fit_are_refused() {
    let root = Temporary::new("rebuild-apply");
    let out = root.path("out");
    let (output, _) = long_chain(&out);
    plant(&out, 2, b"x", &set_first(1, b'x'));
    let error = output.rebuild(queue(2)).unwrap_err();
    assert!(matches!(error, StoreError::Apply { input, .. } if input == queue(2)));
    assert_eq!(
        chain(&error),
        "the lineage of queue/id:000002 does not fit its parent: operation 0 of the list was \
         refused: 1 bytes at offset 0 are not inside an input of 0 bytes"
    );
}

#[test]
fn a_parent_that_is_not_there_is_named_with_its_child() {
    let root = Temporary::new("rebuild-parent");
    let out = root.path("out");
    let (output, crash) = long_chain(&out);
    let missing = |child, number| {
        let error = output.rebuild(crash).unwrap_err();
        assert!(
            matches!(
                error,
                StoreError::UnknownParent { input, parent }
                    if input == child && parent.number() == number
            ),
            "{error:?}"
        );
    };
    fs::remove_file(out.join("queue/id:000002")).unwrap();
    missing(queue(3), 2);
    fs::remove_file(out.join("splicefuzz/lineage/queue/000003")).unwrap();
    missing(crash, 3);
    // The input that was asked for is not the parent of anything.
    fs::remove_file(out.join(crash.to_string())).unwrap();
    plant(&out, 3, b"Hello", &set_first(0, b'H'));
    let error = output.rebuild(crash).unwrap_err();
    assert!(matches!(error, StoreError::Read { .. }), "{error:?}");
    let error = output.rebuild(SavedInput::Hang(0)).unwrap_err();
    assert!(matches!(error, StoreError::Read { .. }), "{error:?}");
}

#[test]
fn a_parent_is_always_an_earlier_entry() {
    let root = Temporary::new("rebuild-cycle");
    let out = root.path("out");
    let (output, crash) = long_chain(&out);
    // Entries 2 and 3 name each other, and then entry 2 names itself.
    for parent in [3, 2, u32::MAX] {
        plant(&out, 2, b"Jello", &set_first(parent, b'J'));
        let error = output.rebuild(crash).unwrap_err();
        assert!(
            matches!(
                error,
                StoreError::ParentNotEarlier { input, parent: named }
                    if input == queue(2) && named.number() == parent
            ),
            "{error:?}"
        );
        assert!(error.to_string().contains("which is not an earlier one"));
    }
}

#[test]
fn a_seed_that_is_a_finding_is_compared_with_its_entry() {
    let root = Temporary::new("rebuild-seed");
    let out = root.path("out");
    let mut campaign = campaign(&out);
    let saved = campaign
        .save(&Finding {
            kind: abort(),
            execution: 1,
            input: b"hello",
            lineage: &unchanged(0),
            diagnostics: b"",
            earlier: &[],
        })
        .unwrap();
    let rebuilt = campaign.output().rebuild(saved).unwrap();
    assert_eq!(rebuilt.bytes, b"hello");
    let steps = [queue(0), saved].map(|input| Step { input, ops: vec![] });
    assert_eq!(rebuilt.chain, steps);

    let file = out.join(saved.to_string());
    fs::write(&file, "hallo").unwrap();
    let error = campaign.output().rebuild(saved).unwrap_err();
    assert!(matches!(error, StoreError::Differs { input } if input == saved));

    // A record that says that the finding is a seed would have nothing to
    // compare, so it is not believed.
    let record = out.join("splicefuzz/lineage/crashes/000000");
    fs::write(record, lineage::encode(&Lineage::Seed)).unwrap();
    let error = campaign.output().rebuild(saved).unwrap_err();
    assert!(
        matches!(error, StoreError::NoParent { input } if input == saved),
        "{error:?}"
    );
}

#[test]
fn an_input_that_carries_another_one_is_rebuilt_without_it() {
    let root = Temporary::new("rebuild-carried");
    let out = root.path("out");
    let mut campaign = campaign(&out);
    let maximum = usize::try_from(StoreLimits::default().max_input_len).unwrap();
    // The largest one that a campaign can join: all but one byte come from the
    // other input.
    let mut joined = vec![0xa5; maximum];
    joined[0] = b'h';
    let lineage = Lineage::Derived {
        parent: EntryId::new(0),
        ops: vec![
            MutationOp::Delete {
                offset: 1,
                len: 4.try_into().unwrap(),
            },
            MutationOp::InsertBytes {
                offset: 1,
                bytes: CarriedBytes::new(&joined[1..]).unwrap(),
            },
            MutationOp::OverwriteBytes {
                offset: 7,
                bytes: CarriedBytes::new(*b"token").unwrap(),
            },
        ],
    };
    joined[7..12].copy_from_slice(b"token");
    let saved = campaign
        .save(&Finding {
            kind: abort(),
            execution: 1,
            input: &joined,
            lineage: &lineage,
            diagnostics: b"",
            earlier: &[],
        })
        .unwrap();
    let output = OutputDirectory::open(&out, StoreLimits::default()).unwrap();
    assert_eq!(output.lineage(saved).unwrap(), lineage);
    assert_eq!(output.rebuild(saved).unwrap().bytes, joined);
}
