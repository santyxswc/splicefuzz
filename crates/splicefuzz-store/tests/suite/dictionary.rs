/*
 * @file dictionary.rs
 * @brief Tests of a dictionary on disk, and of the traps in its place.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.5.0
 * @copyright Apache-2.0
 */

//! @brief Tests of a dictionary on disk, and of the traps in its place.

use std::fs::{self, File};
use std::os::unix::fs::symlink;
use std::path::PathBuf;
use std::process::Command;
use std::sync::mpsc;
use std::time::Duration;

use splicefuzz_core::dictionary::{Dictionary, DictionaryLimits};
use splicefuzz_store::{DictionaryLoadError, load_dictionary};

use crate::support::{Temporary, chain};

/// @brief Loads a dictionary with the default limits, and fails if it blocks.
///
/// @param path The file.
///
/// @return The dictionary.
///
/// @retval `Err(_)` It was not loaded.
fn load(path: PathBuf) -> Result<Dictionary, DictionaryLoadError> {
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || {
        sender.send(load_dictionary(&path, 0, &DictionaryLimits::default()))
    });
    receiver.recv_timeout(Duration::from_secs(60)).unwrap()
}

#[test]
fn a_dictionary_is_read_from_its_file() {
    let root = Temporary::new("dictionary-good");
    fs::write(root.path("png.dict"), "# PNG\na=\"IHDR\"\nb@2=\"IEND\"\n").unwrap();
    let found = load(root.path("png.dict")).unwrap();
    assert_eq!(found.tokens().len(), 1);
    assert_eq!(found.above_level(), 1);
    let all = load_dictionary(&root.path("png.dict"), 2, &DictionaryLimits::default());
    assert_eq!(all.unwrap().tokens().len(), 2);
}

#[test]
fn a_line_that_is_wrong_is_named_with_the_file() {
    let root = Temporary::new("dictionary-wrong");
    let path = root.path("\x1b[2J.dict");
    fs::write(&path, "\"good\"\nbad\n").unwrap();
    let text = chain(&load(path).unwrap_err());
    assert!(
        text.ends_with(r"/\x1b[2J.dict is not a dictionary: line 2: no value in quotes"),
        "{text}"
    );
}

#[test]
fn traps_are_refused_without_waiting() {
    let root = Temporary::new("dictionary-traps");
    fs::write(root.path("real"), "\"a\"").unwrap();
    fs::create_dir(root.path("directory")).unwrap();
    symlink("real", root.path("link")).unwrap();
    symlink("/dev/zero", root.path("device")).unwrap();
    let status = Command::new("mkfifo").arg(root.path("fifo")).status();
    assert!(status.unwrap().success());
    // It takes no space, and does not fit in the memory of the container.
    let huge = File::create(root.path("huge")).unwrap();
    huge.set_len(10_000_000_000).unwrap();

    let link = "it is a symbolic link, which is not followed";
    let other = "it is not a regular file";
    for (name, reason) in [
        ("directory", other),
        ("fifo", other),
        ("link", link),
        ("device", link),
        ("huge", "it has more than 1048576 bytes"),
    ] {
        let error = load(root.path(name)).unwrap_err();
        assert!(matches!(error, DictionaryLoadError::Read { .. }));
        let text = chain(&error);
        assert!(text.starts_with("cannot read the dictionary "), "{text}");
        assert!(text.ends_with(reason), "{text}");
    }
    let error = load(root.path("missing")).unwrap_err();
    assert!(matches!(error, DictionaryLoadError::Read { .. }));
}
