/*
 * @file support.rs
 * @brief Temporary directories, and a small campaign.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

//! @brief Temporary directories, and a small campaign.

use std::collections::BTreeMap;
use std::error::Error;
use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use splicefuzz_core::Signal;
use splicefuzz_core::lineage::{EntryId, Lineage};
use splicefuzz_core::mutation::MutationOp;
use splicefuzz_engine::{Finding, FindingKind};
use splicefuzz_store::{Campaign, FileName, SavedInput, Seed, StoreLimits};

/// @brief A directory that is removed at the end of its test.
pub struct Temporary(PathBuf);

impl Temporary {
    /// @brief Creates an empty directory.
    ///
    /// @param name A name that is unique among the tests.
    ///
    /// @return The directory.
    pub fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!("store-{name}-{}", std::process::id()));
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    /// @brief Gives a path inside it.
    ///
    /// @param path The path.
    ///
    /// @return The whole path.
    pub fn path(&self, path: &str) -> PathBuf {
        self.0.join(path)
    }
}

impl Drop for Temporary {
    /// @brief Removes the directory. A test that failed is not made worse.
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// @brief Builds a seed.
///
/// @param name Name of its file.
///
/// @param bytes Its contents.
///
/// @return The seed.
pub fn seed(name: &[u8], bytes: &[u8]) -> Seed {
    Seed {
        name: FileName::new(name).unwrap(),
        bytes: bytes.to_vec(),
    }
}

/// @brief Creates a campaign with the seeds `hello` and an empty one.
///
/// @param path The output directory.
///
/// @return The campaign.
pub fn campaign(path: &Path) -> Campaign {
    let seeds = vec![seed(b"a", b"hello"), seed(b"b", b"")];
    Campaign::create(path, seeds, StoreLimits::default()).unwrap()
}

/// @brief Gives a crash with SIGABRT.
///
/// @return What it did.
pub fn abort() -> FindingKind {
    FindingKind::Crashed {
        signal: Signal::new(6).unwrap(),
    }
}

/// @brief Describes an input that is equal to an entry.
///
/// @param parent The entry.
///
/// @return Where the input comes from.
pub const fn unchanged(parent: u32) -> Lineage {
    Lineage::Derived {
        parent: EntryId::new(parent),
        ops: Vec::new(),
    }
}

/// @brief Describes an input that writes a byte over the start of an entry.
///
/// @param parent The entry.
///
/// @param value The byte.
///
/// @return Where the input comes from.
pub fn set_first(parent: u32, value: u8) -> Lineage {
    Lineage::Derived {
        parent: EntryId::new(parent),
        ops: vec![MutationOp::SetByte { offset: 0, value }],
    }
}

/// @brief Stores `Jello`, made from the first seed, as a crash.
///
/// @param campaign The campaign.
///
/// @return The input.
pub fn record_jello(campaign: &mut Campaign) -> SavedInput {
    campaign
        .save(&Finding {
            kind: abort(),
            execution: 1,
            input: b"Jello",
            lineage: &set_first(0, b'J'),
            diagnostics: b"==1==ERROR",
            earlier: &[],
        })
        .unwrap()
}

/// @brief Reads a whole tree.
///
/// @param root The directory.
///
/// @return For each path inside it, the permissions, and the contents of a file.
pub fn tree(root: &Path) -> BTreeMap<PathBuf, (u32, Option<Vec<u8>>)> {
    let mut found = BTreeMap::new();
    let mut pending = vec![root.to_owned()];
    while let Some(directory) = pending.pop() {
        for entry in fs::read_dir(directory).unwrap() {
            let entry = entry.unwrap();
            let kind = entry.file_type().unwrap();
            assert!(kind.is_file() || kind.is_dir());
            let contents = kind.is_file().then(|| fs::read(entry.path()).unwrap());
            if kind.is_dir() {
                pending.push(entry.path());
            }
            let mode = entry.metadata().unwrap().permissions().mode() & 0o777;
            let path = entry.path().strip_prefix(root).unwrap().to_owned();
            found.insert(path, (mode, contents));
        }
    }
    found
}

/// @brief Writes an error with its causes.
///
/// @param error The error.
///
/// @return One line.
pub fn chain(error: &dyn Error) -> String {
    let mut text = error.to_string();
    let mut cause = error.source();
    while let Some(error) = cause {
        text = format!("{text}: {error}");
        cause = error.source();
    }
    text
}
