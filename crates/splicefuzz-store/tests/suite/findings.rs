/*
 * @file findings.rs
 * @brief Tests of storing findings and reading them back.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

//! @brief Tests of storing findings and reading them back.

use std::fs;
use std::path::Path;

use splicefuzz_core::Signal;
use splicefuzz_core::lineage::{self, Lineage};
use splicefuzz_engine::{Finding, FindingKind};
use splicefuzz_store::{
    Campaign, DirectoryError, OutputDirectory, SavedInput, StoreError, StoreLimits,
};

use crate::support::{
    Temporary, abort, campaign, chain, record_jello, seed, set_first, tree, unchanged,
};

/// @brief Describes a hang whose input is the empty seed.
///
/// @param lineage Where it comes from.
///
/// @return The finding.
fn hang(lineage: &Lineage) -> Finding<'_> {
    Finding {
        kind: FindingKind::TimedOut,
        execution: 1,
        input: b"",
        lineage,
        diagnostics: b"",
        earlier: &[],
    }
}

#[test]
fn a_finding_is_read_back_as_it_was_given() {
    let root = Temporary::new("findings-read");
    let out = root.path("out");
    let mut campaign = campaign(&out);
    let lineage = set_first(0, b'J');
    let kinds = [
        (abort(), "crashes/id:000000,sig:06"),
        (FindingKind::TimedOut, "hangs/id:000000"),
        (
            FindingKind::Crashed {
                signal: Signal::new(11).unwrap(),
            },
            "crashes/id:000001,sig:11",
        ),
        (FindingKind::TimedOut, "hangs/id:000001"),
    ];
    for (kind, path) in kinds {
        let saved = campaign
            .save(&Finding {
                kind,
                execution: 1,
                input: b"Jello",
                lineage: &lineage,
                diagnostics: b"\x1b[31mreport\0",
                earlier: &[],
            })
            .unwrap();
        assert_eq!(saved.to_string(), path);
        assert_eq!(fs::read(out.join(path)).unwrap(), b"Jello");
        // Another process sees the same.
        let output = OutputDirectory::open(&out, StoreLimits::default()).unwrap();
        for output in [campaign.output(), &output] {
            let mut bytes = Vec::new();
            output.input(saved, &mut bytes).unwrap();
            assert_eq!(bytes, b"Jello");
            assert_eq!(output.lineage(saved).unwrap(), lineage);
            assert_eq!(output.diagnostics(saved).unwrap(), b"\x1b[31mreport\0");
        }
    }
    let record = fs::read(out.join("splicefuzz/lineage/crashes/000001")).unwrap();
    assert_eq!(record, lineage::encode(&lineage).as_bytes());
}

#[test]
fn diagnostics_are_cut_and_the_finding_is_kept() {
    let root = Temporary::new("findings-cut");
    let limits = StoreLimits {
        max_diagnostics_len: 4,
        ..StoreLimits::default()
    };
    let mut campaign = Campaign::create(&root.path("out"), vec![seed(b"a", b"")], limits).unwrap();
    for (given, kept) in [("1234", "1234"), ("12345", "1234"), ("", "")] {
        let saved = campaign
            .save(&Finding {
                diagnostics: given.as_bytes(),
                ..hang(&unchanged(0))
            })
            .unwrap();
        let read = campaign.output().diagnostics(saved).unwrap();
        assert_eq!(read, kept.as_bytes());
    }
}

#[test]
fn a_finding_that_could_not_be_read_back_is_refused_and_takes_no_number() {
    let root = Temporary::new("findings-refused");
    let limits = StoreLimits {
        max_input_len: 4,
        lineage: lineage::Limits {
            max_operations: 0,
            ..lineage::Limits::default()
        },
        ..StoreLimits::default()
    };
    let mut campaign = Campaign::create(&root.path("out"), vec![seed(b"a", b"")], limits).unwrap();
    let before = tree(&root.path("out"));

    let lineage = unchanged(0);
    let long = Finding {
        input: b"12345",
        ..hang(&lineage)
    };
    let error = campaign.save(&long).unwrap_err();
    assert_eq!(
        error.to_string(),
        "hangs/id:000000 would have more than 4 bytes"
    );
    let error = campaign.save(&hang(&set_first(1, 0))).unwrap_err();
    assert!(matches!(error, StoreError::UnknownParent { .. }));
    assert_eq!(
        error.to_string(),
        "hangs/id:000000 comes from entry 1 of the queue, which is not there"
    );
    let error = campaign.save(&hang(&set_first(0, 0))).unwrap_err();
    assert!(matches!(error, StoreError::Lineage { .. }));
    assert_eq!(
        chain(&error),
        "the lineage record of hangs/id:000000 is not valid: \
         line 3: more operations than the limit of 0"
    );

    // Only an entry of the queue is a seed.
    let error = campaign.save(&hang(&Lineage::Seed)).unwrap_err();
    assert!(matches!(error, StoreError::NoParent { .. }));
    assert_eq!(
        error.to_string(),
        "hangs/id:000000 is not a seed, and its lineage names no parent"
    );

    assert_eq!(tree(&root.path("out")), before);
    let saved = campaign.save(&hang(&unchanged(0))).unwrap();
    assert_eq!(saved, SavedInput::Hang(0));
}

#[test]
fn a_name_that_is_taken_is_not_overwritten_and_the_next_finding_goes_on() {
    let root = Temporary::new("findings-taken");
    let out = root.path("out");
    let mut campaign = campaign(&out);
    fs::write(out.join("hangs/id:000000"), "not ours").unwrap();
    let error = campaign.save(&hang(&unchanged(0))).unwrap_err();
    assert!(matches!(
        error,
        StoreError::Write {
            source: DirectoryError::Exists,
            ..
        }
    ));
    assert_eq!(
        chain(&error),
        "cannot write hangs/id:000000: the name already exists"
    );
    assert_eq!(fs::read(out.join("hangs/id:000000")).unwrap(), b"not ours");
    let saved = campaign.save(&hang(&unchanged(0))).unwrap();
    assert_eq!(saved, SavedInput::Hang(1));
    assert_eq!(fs::read_dir(out.join("hangs")).unwrap().count(), 2);
}

#[test]
fn two_equal_campaigns_give_equal_trees() {
    let root = Temporary::new("findings-equal");
    let trees = ["one", "two"].map(|name| {
        let out = root.path(name);
        let mut campaign = campaign(&out);
        for value in 0..20 {
            let kind = if value % 3 == 0 {
                FindingKind::TimedOut
            } else {
                abort()
            };
            campaign
                .save(&Finding {
                    kind,
                    execution: u64::from(value) + 1,
                    input: &[value, b'e', b'l', b'l', b'o'],
                    lineage: &set_first(0, value),
                    // The part that is different each time.
                    diagnostics: format!("=={name}{value}==").as_bytes(),
                    earlier: &[],
                })
                .unwrap();
        }
        let mut tree = tree(&out);
        tree.retain(|path, _| !path.starts_with("splicefuzz/diagnostics"));
        tree
    });
    assert_eq!(trees[0], trees[1]);
    let files = trees[0].values().filter(|(_, file)| file.is_some()).count();
    // Two seeds and 20 findings with their lineage, the version and the names.
    assert_eq!(files, 2 * 22 + 2);
    assert!(trees[0].contains_key(Path::new("crashes/id:000012,sig:06")));
}

#[test]
fn an_entry_of_the_queue_has_no_diagnostics() {
    let root = Temporary::new("findings-queue");
    let mut campaign = campaign(&root.path("out"));
    let saved = record_jello(&mut campaign);
    let queue = OutputDirectory::resolve(&root.path("out/queue/id:000000"), StoreLimits::default())
        .unwrap()
        .1;
    campaign.output().diagnostics(saved).unwrap();
    campaign.output().diagnostics(queue).unwrap_err();
}

#[test]
fn a_finding_that_was_not_reproduced_has_the_earlier_inputs_next_to_it() {
    let root = Temporary::new("findings-doubtful");
    let out = root.path("out");
    let mut campaign = campaign(&out);
    let kind = FindingKind::NotReproduced {
        signal: Signal::new(11).unwrap(),
    };
    let lineage = set_first(0, b'J');
    let many: Vec<Vec<u8>> = (0..70).map(|number| vec![number; 3]).collect();
    for (number, given, kept) in [
        (0, vec![b"first".to_vec(), Vec::new()], 0),
        (1, Vec::new(), 0),
        // No more than 64, and the last ones.
        (2, many, 6),
    ] {
        let saved = campaign
            .save(&Finding {
                kind,
                input: b"Jello",
                earlier: &given,
                ..hang(&lineage)
            })
            .unwrap();
        let path = format!("not-reproduced/id:{number:06},sig:11");
        assert_eq!(saved.to_string(), path);
        assert_eq!(fs::read(out.join(&path)).unwrap(), b"Jello");
        let (output, found) =
            OutputDirectory::resolve(&out.join(&path), StoreLimits::default()).unwrap();
        assert_eq!(found, saved);
        assert_eq!(output.earlier(saved).unwrap(), given[kept..]);
        assert_eq!(output.rebuild(saved).unwrap().bytes, b"Jello");
    }
    let folder = out.join("not-reproduced");
    let read = |name: &str| fs::read(folder.join(name)).unwrap();
    assert_eq!(read("id:000000,sig:11,before:01"), b"");
    assert_eq!(read("id:000000,sig:11,before:02"), b"first");
    assert_eq!(fs::read_dir(&folder).unwrap().count(), 3 + 2 + 64);

    // One that is too long is refused before anything is written.
    let limits = StoreLimits {
        max_input_len: 4,
        ..StoreLimits::default()
    };
    let small = root.path("small");
    let mut campaign = Campaign::create(&small, vec![seed(b"a", b"")], limits).unwrap();
    let before = tree(&small);
    let error = campaign
        .save(&Finding {
            kind,
            earlier: &[b"12345".to_vec()],
            ..hang(&unchanged(0))
        })
        .unwrap_err();
    assert!(matches!(error, StoreError::InputTooLong { .. }));
    assert_eq!(tree(&small), before);
}
