/*
 * @file lib.rs
 * @brief What the tests share with the programs that they start.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

//! @brief What the tests share with the programs that they start.

pub mod store;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use splicefuzz_exec::Landlock;

/// @brief The symbolizer that belongs to the compiler of the programs.
pub const SYMBOLIZER: &str = env!("SPLICEFUZZ_SYMBOLIZER");

/// @brief Gives the path of a test program.
///
/// @param name Its name in the table of `build.rs`.
///
/// @return The path.
#[must_use]
pub fn program(name: &str) -> PathBuf {
    Path::new(env!("SPLICEFUZZ_PROGRAMS")).join(name)
}

/// @brief Tells whether somebody promises that namespaces are allowed here, with
/// `SPLICEFUZZ_TEST_NAMESPACES=available`.
///
/// @return Whether a test that needs them can go on. If not, the reason is printed.
#[must_use]
pub fn namespaces_are_promised() -> bool {
    let promise = std::env::var("SPLICEFUZZ_TEST_NAMESPACES");
    let there = promise.as_deref() == Ok("available");
    if !there {
        eprintln!("skipped: SPLICEFUZZ_TEST_NAMESPACES is not `available`");
    }
    there
}

/// @brief Finds the Landlock of this kernel, for the tests that need it.
///
/// @return `None` if there is none. The reason is printed, and the test is skipped.
///
/// # Panics
///
/// There is none, and somebody promises one with `SPLICEFUZZ_TEST_LANDLOCK=available`.
#[must_use]
pub fn landlock() -> Option<Landlock> {
    let found = Landlock::of_this_kernel();
    let promise = std::env::var("SPLICEFUZZ_TEST_LANDLOCK");
    if found.is_none() {
        assert_ne!(
            promise.as_deref(),
            Ok("available"),
            "Landlock was promised and is not there"
        );
        eprintln!("skipped: this kernel has no Landlock that can be used");
    }
    found
}

/// @brief How many planted bugs the manifest has.
pub const BUGS: usize = 11;

/// @brief A planted bug of `targets/manifest.toml`.
#[derive(Debug, Clone)]
pub struct Bug {
    /// @brief Its keys and values.
    values: BTreeMap<String, String>,
}

impl Bug {
    /// @brief Reads all of them.
    ///
    /// @return The bugs, in the order of the file.
    ///
    /// # Panics
    ///
    /// The manifest cannot be read, or has another number of bugs.
    #[must_use]
    pub fn all() -> Vec<Self> {
        let targets = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../targets");
        let text = std::fs::read_to_string(targets.join("manifest.toml"))
            .expect("the manifest is in the repository");
        let bugs: Vec<Self> = text
            .split("[[bug]]\n")
            .skip(1)
            .map(|entry| Self {
                values: entry
                    .lines()
                    .take_while(|line| !line.starts_with('['))
                    .filter_map(|line| line.split_once(" = "))
                    .map(|(key, value)| (key.to_owned(), value.trim_matches('"').to_owned()))
                    .collect(),
            })
            .collect();
        assert_eq!(bugs.len(), BUGS, "the bugs of the manifest");
        bugs
    }

    /// @brief Gives a value.
    ///
    /// @param key Its key.
    ///
    /// @return The value.
    ///
    /// # Panics
    ///
    /// The bug has no such key.
    #[must_use]
    pub fn get(&self, key: &str) -> &str {
        &self.values[key]
    }

    /// @brief Gives the name of its program.
    ///
    /// @param variant What follows the name in `build.rs`.
    ///
    /// @return The name.
    ///
    /// # Panics
    ///
    /// Its source has no name.
    #[must_use]
    pub fn program(&self, variant: &str) -> String {
        let source = Path::new(self.get("source")).file_stem();
        let source = source.and_then(|name| name.to_str());
        format!("bug-{}{variant}", source.expect("a source has a name"))
    }
}
