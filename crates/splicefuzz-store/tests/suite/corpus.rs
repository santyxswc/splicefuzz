/*
 * @file corpus.rs
 * @brief Tests of a directory of inputs that is written, and of its names.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.5.0
 * @copyright Apache-2.0
 */

//! @brief Tests of a directory of inputs that is written, and of its names.

use std::fs;
use std::os::unix::fs::{PermissionsExt as _, symlink};

use splicefuzz_store::{
    CorpusDirectory, CorpusError, FileName, Seed, SeedLimits, StoreError, is_plain, load_seeds,
};

use crate::support::{Temporary, chain, seed};

/// @brief Writes inputs in a new directory.
///
/// @param corpus The directory.
///
/// @param inputs The inputs.
///
/// @return The names of the files, as they are displayed.
fn write(corpus: &CorpusDirectory, inputs: &[Seed]) -> Vec<String> {
    let inputs: Vec<&Seed> = inputs.iter().collect();
    let names = corpus.write(&inputs).unwrap();
    names.iter().map(ToString::to_string).collect()
}

#[test]
fn the_files_are_the_inputs_and_nothing_else() {
    let root = Temporary::new("corpus-files");
    let corpus = CorpusDirectory::create(&root.path("few")).unwrap();
    let inputs = [seed(b"id:000001", b"one"), seed(b"empty", b"")];
    assert_eq!(write(&corpus, &inputs), ["id:000001", "empty"]);
    let found = load_seeds(&root.path("few"), &SeedLimits::default()).unwrap();
    assert_eq!(
        found.seeds,
        [seed(b"empty", b""), seed(b"id:000001", b"one")]
    );
    assert!(found.skipped.is_empty());
    let mode = |path| fs::metadata(root.path(path)).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode("few"), 0o700);
    assert_eq!(mode("few/empty") & 0o077, 0, "only for this user");
}

#[test]
fn a_name_that_is_not_plain_is_replaced_and_never_takes_another_one() {
    let root = Temporary::new("corpus-names");
    let corpus = CorpusDirectory::create(&root.path("few")).unwrap();
    let inputs = [
        seed(b"-rf", b"0"),
        seed(b"\x1b[2J", b"1"),
        seed(b"renamed-000001", b"2"),
        seed(b".hidden", b"3"),
        seed(b"a b", b"4"),
        seed(b"plain.txt", b"5"),
        seed(b"plain.txt", b"6"),
    ];
    let names = [
        "renamed-000000",
        "renamed-000002",
        "renamed-000001",
        "renamed-000003",
        "renamed-000004",
        "plain.txt",
        "renamed-000005",
    ];
    assert_eq!(write(&corpus, &inputs), names);
    for (at, name) in names.iter().enumerate() {
        let contents = fs::read_to_string(root.path("few").join(name)).unwrap();
        assert_eq!(contents, at.to_string());
    }
}

#[test]
fn a_plain_name_is_one_that_nothing_interprets() {
    let name = |bytes: &[u8]| FileName::new(bytes).unwrap();
    let long = [b'a'; 129];
    for plain in [
        &b"a"[..],
        b"7",
        b"id:000000,sig:06",
        b"A_b-c+d.e=f@g",
        &long[1..],
    ] {
        assert!(is_plain(&name(plain)), "{}", plain.escape_ascii());
    }
    for odd in [
        &b"-a"[..],
        b".a",
        b"_a",
        b"a b",
        b"a\n",
        b"a\x1b",
        b"a$b",
        b"a*",
        b"a'",
        b"a\\",
        b"\xc3\xa9",
        b".splicefuzz-tmp-1-0",
        &long,
    ] {
        assert!(!is_plain(&name(odd)), "{}", odd.escape_ascii());
    }
}

#[test]
fn only_a_new_or_empty_directory_is_used() {
    let root = Temporary::new("corpus-create");
    fs::create_dir(root.path("empty")).unwrap();
    CorpusDirectory::create(&root.path("empty")).unwrap();
    fs::create_dir_all(root.path("full/inner")).unwrap();
    let error = CorpusDirectory::create(&root.path("full")).unwrap_err();
    assert!(matches!(error, StoreError::NotEmpty { .. }));
    symlink("empty", root.path("link")).unwrap();
    fs::write(root.path("file"), "").unwrap();
    for name in ["link", "file", "missing/inner"] {
        let error = CorpusDirectory::create(&root.path(name)).unwrap_err();
        assert!(matches!(error, StoreError::Directory { .. }), "{name}");
    }
}

#[test]
fn a_file_that_is_already_there_is_not_overwritten() {
    let root = Temporary::new("corpus-taken");
    let corpus = CorpusDirectory::create(&root.path("few")).unwrap();
    fs::write(root.path("few/b"), "of somebody else").unwrap();
    let error = corpus
        .write(&[&seed(b"a", b"1"), &seed(b"b", b"2")])
        .unwrap_err();
    assert!(matches!(error, CorpusError::Write { .. }));
    let text = chain(&error);
    assert!(text.starts_with("cannot write b in "), "{text}");
    let contents = fs::read_to_string(root.path("few/b")).unwrap();
    assert_eq!(contents, "of somebody else");
}
