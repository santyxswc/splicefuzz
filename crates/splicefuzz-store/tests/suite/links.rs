/*
 * @file links.rs
 * @brief Tests of an output directory that somebody changes during the campaign.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

//! @brief Tests of an output directory that somebody changes during the campaign.

use std::fs;
use std::os::unix::fs::symlink;

use splicefuzz_core::lineage::{EntryId, Lineage};
use splicefuzz_engine::{Finding, FindingKind};
use splicefuzz_store::{DirectoryError, ReadError, SavedInput, StoreError};

use crate::support::{Temporary, abort, campaign, chain, record_jello, tree, unchanged};

const ENTRY_1: Lineage = unchanged(1);

const FINDING: Finding<'static> = Finding {
    kind: FindingKind::TimedOut,
    execution: 1,
    input: b"",
    lineage: &ENTRY_1,
    diagnostics: b"",
    earlier: &[],
};

#[test]
fn a_link_in_the_place_of_a_directory_gets_nothing() {
    let root = Temporary::new("links-directory");
    fs::create_dir(root.path("outside")).unwrap();
    let out = root.path("out");
    let mut campaign = campaign(&out);
    let saved = record_jello(&mut campaign);
    for folder in ["crashes", "splicefuzz/lineage", "splicefuzz"] {
        fs::rename(out.join(folder), root.path("moved")).unwrap();
        symlink(root.path("outside"), out.join(folder)).unwrap();
        let error = campaign
            .save(&Finding {
                kind: abort(),
                ..FINDING
            })
            .unwrap_err();
        assert!(
            matches!(
                error,
                StoreError::Folder {
                    source: DirectoryError::Link,
                    ..
                }
            ),
            "{error:?}"
        );
        assert_eq!(
            chain(&error),
            format!(
                "cannot use the directory {folder} of the campaign: \
                 it is a symbolic link, which is not followed"
            )
        );
        // Nothing is read through it either.
        campaign.output().rebuild(saved).unwrap_err();
        fs::remove_file(out.join(folder)).unwrap();
        fs::rename(root.path("moved"), out.join(folder)).unwrap();
    }
    assert!(tree(&root.path("outside")).is_empty());
    campaign.output().rebuild(saved).unwrap();
}

#[test]
fn another_directory_in_the_place_of_ours_gets_nothing() {
    let root = Temporary::new("links-replaced");
    let out = root.path("out");
    let mut campaign = campaign(&out);
    fs::rename(out.join("hangs"), root.path("moved")).unwrap();
    fs::create_dir(out.join("hangs")).unwrap();
    let error = campaign.save(&FINDING).unwrap_err();
    assert!(matches!(error, StoreError::Replaced { .. }), "{error:?}");
    assert_eq!(
        error.to_string(),
        "the directory hangs of the campaign was replaced"
    );
    assert!(tree(&out.join("hangs")).is_empty());
    assert!(tree(&root.path("moved")).is_empty());
}

#[test]
fn a_link_in_the_place_of_a_file_is_neither_written_nor_read() {
    let root = Temporary::new("links-file");
    let out = root.path("out");
    fs::write(root.path("outside"), "splicefuzz-lineage 1\nseed\n").unwrap();
    let mut campaign = campaign(&out);
    let record = out.join("splicefuzz/lineage/hangs/000000");
    symlink(root.path("outside"), &record).unwrap();
    let error = campaign.save(&FINDING).unwrap_err();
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
    // The input comes after its lineage, so it was not written.
    assert!(tree(&out.join("hangs")).is_empty());
    assert_eq!(
        fs::read(root.path("outside")).unwrap(),
        b"splicefuzz-lineage 1\nseed\n"
    );

    let queue = SavedInput::Queue(EntryId::new(0));
    let record = out.join("splicefuzz/lineage/queue/000000");
    fs::remove_file(&record).unwrap();
    symlink(root.path("outside"), &record).unwrap();
    let error = campaign.output().rebuild(queue).unwrap_err();
    assert!(
        matches!(
            error,
            StoreError::Read {
                source: ReadError::Link,
                ..
            }
        ),
        "{error:?}"
    );
}

#[test]
fn a_campaign_that_is_moved_goes_on() {
    let root = Temporary::new("links-moved");
    let mut campaign = campaign(&root.path("out"));
    fs::rename(root.path("out"), root.path("renamed")).unwrap();
    record_jello(&mut campaign);
    let written = root.path("renamed/crashes/id:000000,sig:06");
    assert_eq!(fs::read(written).unwrap(), b"Jello");
}
