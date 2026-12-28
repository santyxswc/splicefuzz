/*
 * @file create.rs
 * @brief Tests of creating and opening an output directory.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

//! @brief Tests of creating and opening an output directory.

use std::fs;
use std::io::Write as _;
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::path::Path;

use splicefuzz_core::lineage::{EntryId, Lineage};
use splicefuzz_engine::Corpus as _;
use splicefuzz_store::{
    Campaign, DirectoryError, OutputDirectory, SavedInput, SeedLimits, StoreError, StoreLimits,
    load_seeds,
};

use crate::support::{Temporary, campaign, chain, record_jello, seed, tree};

/// @brief Creates a campaign without seeds.
///
/// @param path The output directory.
///
/// @return Nothing.
///
/// @retval `Err(_)` It was refused.
fn create(path: &Path) -> Result<(), StoreError> {
    Campaign::create(path, vec![], StoreLimits::default()).map(drop)
}

/// @brief Opens an output directory that is expected to be refused.
///
/// @param path The directory.
///
/// @return The error.
fn refused(path: &Path) -> StoreError {
    OutputDirectory::open(path, StoreLimits::default()).unwrap_err()
}

#[test]
fn the_seeds_become_the_queue() {
    let root = Temporary::new("create-queue");
    fs::create_dir(root.path("seeds")).unwrap();
    fs::write(root.path("seeds/b b"), "second").unwrap();
    fs::write(root.path("seeds/a\n\u{202e}"), "").unwrap();
    let corpus = load_seeds(&root.path("seeds"), &SeedLimits::default()).unwrap();
    let out = root.path("out");
    let campaign = Campaign::create(&out, corpus.seeds, StoreLimits::default()).unwrap();

    assert_eq!(campaign.queue().entry_count(), 2);
    let mut bytes = b"something else".to_vec();
    for (number, expected) in [(0, b"".as_slice()), (1, b"second")] {
        let entry = SavedInput::Queue(EntryId::new(number));
        campaign.output().input(entry, &mut bytes).unwrap();
        assert_eq!(bytes, expected);
        assert_eq!(campaign.output().lineage(entry).unwrap(), Lineage::Seed);
    }
    assert_eq!(fs::read(out.join("queue/id:000001")).unwrap(), b"second");
    assert_eq!(
        fs::read_to_string(out.join("splicefuzz/seeds")).unwrap(),
        "000000 0 a\\x0a\\xe2\\x80\\xae\n000001 6 b b\n"
    );
    assert_eq!(
        fs::read(out.join("splicefuzz/format")).unwrap(),
        b"splicefuzz-output 1\n"
    );
}

#[test]
fn everything_is_only_for_the_owner() {
    let root = Temporary::new("create-modes");
    let mut campaign = campaign(&root.path("out"));
    record_jello(&mut campaign);
    let tree = tree(&root.path(""));
    assert_eq!(tree.len(), 15 + 9);
    for (path, (mode, contents)) in tree {
        let expected = if contents.is_some() { 0o600 } else { 0o700 };
        assert_eq!(mode, expected, "{}", path.display());
    }
}

#[test]
fn an_empty_directory_is_used_and_keeps_its_permissions() {
    let root = Temporary::new("create-empty");
    fs::create_dir(root.path("out")).unwrap();
    fs::set_permissions(root.path("out"), fs::Permissions::from_mode(0o750)).unwrap();
    create(&root.path("out")).unwrap();
    let modes = tree(&root.path(""));
    assert_eq!(modes[Path::new("out")].0, 0o750);
    assert_eq!(modes[Path::new("out/crashes")].0, 0o700);
}

#[test]
fn a_directory_with_something_in_it_is_left_as_it_is() {
    let root = Temporary::new("create-full");
    fs::create_dir(root.path("hidden")).unwrap();
    fs::write(root.path("hidden/.file"), "mine").unwrap();
    create(&root.path("campaign")).unwrap();
    for name in ["hidden", "campaign"] {
        let before = tree(&root.path(name));
        let error = create(&root.path(name)).unwrap_err();
        assert!(matches!(error, StoreError::NotEmpty { .. }), "{error:?}");
        assert!(error.to_string().contains("does not write over"));
        assert_eq!(tree(&root.path(name)), before);
    }
}

#[test]
fn a_link_or_a_file_is_not_an_output_directory() {
    let root = Temporary::new("create-link");
    fs::create_dir(root.path("real")).unwrap();
    fs::write(root.path("file"), "").unwrap();
    symlink("real", root.path("link")).unwrap();
    symlink("nowhere", root.path("dangling")).unwrap();
    for (name, expected) in [
        ("file", "it is not a directory"),
        ("link", "it is a symbolic link, which is not followed"),
        ("link/", "it is a symbolic link, which is not followed"),
        ("dangling", "it is a symbolic link, which is not followed"),
        (
            "missing/out",
            "the system could not open the directory: No such file or directory (os error 2)",
        ),
    ] {
        let error = create(&root.path(name)).unwrap_err();
        assert!(matches!(error, StoreError::Directory { .. }), "{error:?}");
        assert!(chain(&error).ends_with(expected), "{}", chain(&error));
    }
    assert_eq!(fs::read_dir(root.path("real")).unwrap().count(), 0);
    assert!(!root.path("nowhere").exists());
}

#[test]
fn a_seed_beyond_the_limit_is_refused_before_anything_is_created() {
    let root = Temporary::new("create-long");
    let limits = StoreLimits {
        max_input_len: 4,
        ..StoreLimits::default()
    };
    let seeds = vec![seed(b"a", b"1234"), seed(b"b", b"12345")];
    let error = Campaign::create(&root.path("out"), seeds, limits).unwrap_err();
    assert_eq!(
        error.to_string(),
        "queue/id:000001 would have more than 4 bytes"
    );
    assert!(!root.path("out").exists());
}

#[test]
fn only_a_finished_campaign_of_this_version_is_opened() {
    let root = Temporary::new("open");
    let out = root.path("out");
    create(&out).unwrap();
    OutputDirectory::open(&out, StoreLimits::default()).unwrap();

    let format = out.join("splicefuzz/format");
    fs::write(&format, "splicefuzz-output 2\n").unwrap();
    let error = refused(&out);
    assert!(matches!(error, StoreError::UnknownFormat { .. }));
    assert!(error.to_string().contains("another version"));
    for other in ["", "splicefuzz-output", "something else\n"] {
        fs::write(&format, other).unwrap();
        let error = refused(&out);
        assert!(matches!(error, StoreError::NotACampaign { .. }), "{other}");
    }
    fs::write(&format, [b'x'; 100]).unwrap();
    assert!(matches!(refused(&out), StoreError::Read { .. }));
    // A campaign that was killed while it was being created has no version yet.
    fs::remove_file(&format).unwrap();
    let error = refused(&out);
    assert!(matches!(error, StoreError::NotACampaign { .. }));
    assert!(error.to_string().contains("is not the output directory"));
    assert!(matches!(
        refused(&root.path("")),
        StoreError::NotACampaign { .. }
    ));
    symlink("out", root.path("link")).unwrap();
    assert!(matches!(
        refused(&root.path("link")),
        StoreError::Directory {
            source: DirectoryError::Link,
            ..
        }
    ));
}

#[test]
fn a_path_leads_to_its_campaign_and_its_input() {
    let root = Temporary::new("resolve");
    let out = root.path("out");
    let mut campaign = campaign(&out);
    let saved = record_jello(&mut campaign);
    let resolve = |path: &str| OutputDirectory::resolve(&out.join(path), StoreLimits::default());

    let (output, input) = resolve("crashes/id:000000,sig:06").unwrap();
    assert_eq!(input, saved);
    let mut bytes = Vec::new();
    output.input(input, &mut bytes).unwrap();
    assert_eq!(bytes, b"Jello");
    let (_, input) = resolve("queue/id:000001").unwrap();
    assert_eq!(input, SavedInput::Queue(EntryId::new(1)));
    // It has the form, and there is no such input.
    let (output, input) = resolve("hangs/id:000007").unwrap();
    assert!(matches!(
        output.input(input, &mut bytes).unwrap_err(),
        StoreError::Read { .. }
    ));

    for path in [
        "crashes/id:000000",
        "crashes/id:000000,sig:6",
        "crashes/.splicefuzz-tmp-1-0",
        "splicefuzz/lineage/queue/000000",
        "crashes",
        "crashes/id:000000,sig:06/..",
    ] {
        let error = resolve(path).unwrap_err();
        assert!(
            matches!(error, StoreError::NotASavedInput { .. }),
            "{path}: {error:?}"
        );
    }
    for path in ["id:000000", "/", "", "\x1b[2J"] {
        let error = OutputDirectory::resolve(path.as_ref(), StoreLimits::default()).unwrap_err();
        assert!(matches!(error, StoreError::NotASavedInput { .. }));
        assert!(!error.to_string().contains('\x1b'));
    }
    // The directory is the current one, which is not a campaign.
    let error = OutputDirectory::resolve("queue/id:000000".as_ref(), StoreLimits::default());
    assert!(matches!(
        error.unwrap_err(),
        StoreError::NotACampaign { path } if path == Path::new(".")
    ));
}

#[test]
fn the_parameters_are_stored_as_they_are_given() {
    let root = Temporary::new("create-parameters");
    let out = root.path("out");
    let text = "seed 7\nmax-len 64\n";
    Campaign::create_with_parameters(&out, vec![], StoreLimits::default(), text).unwrap();
    assert_eq!(
        fs::read_to_string(out.join("splicefuzz/parameters")).unwrap(),
        text
    );
    // Without them there is no such file, and the campaign is still one.
    create(&root.path("other")).unwrap();
    assert!(!root.path("other/splicefuzz/parameters").exists());
    OutputDirectory::open(&root.path("other"), StoreLimits::default()).unwrap();
}

#[test]
fn the_log_is_created_once_and_never_through_a_link() {
    let root = Temporary::new("create-log");
    let first = campaign(&root.path("first"));
    first.create_log().unwrap().write_all(b"line\n").unwrap();
    let log = root.path("first/events.jsonl");
    assert_eq!(fs::read(&log).unwrap(), b"line\n");
    let mode = fs::metadata(&log).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);

    // Somebody plants a link after the campaign was created.
    let second = campaign(&root.path("second"));
    symlink(root.path("elsewhere"), root.path("second/events.jsonl")).unwrap();
    for campaign in [first, second] {
        let error = campaign.create_log().unwrap_err();
        assert_eq!(
            chain(&error),
            "cannot write events.jsonl: the name already exists"
        );
    }
    assert!(!root.path("elsewhere").exists());
}

#[test]
fn the_words_of_a_target_are_stored_once_and_never_through_a_link() {
    let root = Temporary::new("create-words");
    let first = campaign(&root.path("first"));
    let path = root.path("first/splicefuzz/auto-dictionary");
    assert!(!path.exists());
    first.save_dictionary("\"word\"\n").unwrap();
    assert_eq!(fs::read_to_string(&path).unwrap(), "\"word\"\n");
    let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);

    // Somebody plants a link after the campaign was created.
    let second = campaign(&root.path("second"));
    let planted = root.path("second/splicefuzz/auto-dictionary");
    symlink(root.path("elsewhere"), &planted).unwrap();
    for campaign in [&first, &second] {
        let error = campaign.save_dictionary("\"other\"\n").unwrap_err();
        assert_eq!(
            chain(&error),
            "cannot write splicefuzz/auto-dictionary: the name already exists"
        );
    }
    assert!(!root.path("elsewhere").exists());
    assert_eq!(fs::read_to_string(&path).unwrap(), "\"word\"\n");
    // Nothing is left of the ones that were refused, and it is still a campaign.
    for name in ["first", "second"] {
        let own = fs::read_dir(root.path(name).join("splicefuzz")).unwrap();
        let names = own.map(|entry| entry.unwrap().file_name());
        let hidden = names.filter(|name| name.as_encoded_bytes().starts_with(b"."));
        assert_eq!(hidden.count(), 0);
    }
    OutputDirectory::open(&root.path("first"), StoreLimits::default()).unwrap();

    // The directory is not the one of the campaign any more.
    let third = campaign(&root.path("third"));
    fs::rename(root.path("third/splicefuzz"), root.path("moved")).unwrap();
    fs::create_dir(root.path("third/splicefuzz")).unwrap();
    assert!(third.save_dictionary("\"word\"\n").is_err());
    assert!(!root.path("third/splicefuzz/auto-dictionary").exists());
}
