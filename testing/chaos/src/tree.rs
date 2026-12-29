/*
 * @file tree.rs
 * @brief Reads what a campaign left, and compares it with another one.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.8.0
 * @copyright Apache-2.0
 */

//! @brief Reads what a campaign left, and compares it with another one.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde_json::Value;

/// @brief The files that are not compared byte by byte: the log has times, and a
/// checkpoint has them too, and how often the campaign went on.
const APART: [&str; 2] = ["events.jsonl", "splicefuzz/checkpoint"];

/// @brief What a campaign left.
#[derive(Debug, Clone, PartialEq)]
pub struct Tree {
    /// @brief The bytes of each file, and nothing for a directory.
    files: BTreeMap<PathBuf, Option<Vec<u8>>>,
    /// @brief The lines of the log, without what a clock decides and without those that say
    /// that the campaign went on.
    events: Vec<Value>,
}

impl Tree {
    /// @brief Compares two campaigns.
    ///
    /// @param other The other one.
    ///
    /// @note It panics and names the first difference if there is one.
    pub fn is_the_same(&self, other: &Self) {
        let names = |tree: &Self| tree.files.keys().cloned().collect::<Vec<_>>();
        assert_eq!(names(self), names(other));
        for (path, bytes) in &self.files {
            assert_eq!(bytes, &other.files[path], "{}", path.display());
        }
        for (line, (one, two)) in self.events.iter().zip(&other.events).enumerate() {
            assert_eq!(one, two, "event {line}");
        }
        assert_eq!(self.events.len(), other.events.len());
    }

    /// @brief Counts the files.
    ///
    /// @return How many there are, without the log and the checkpoint.
    #[must_use]
    pub fn len(&self) -> usize {
        self.files.values().flatten().count()
    }

    /// @brief Tells whether there is no file.
    ///
    /// @return Whether there is none.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// @brief Reads what a campaign left.
///
/// @param out Its output directory.
///
/// @return Every file and directory in it, at any depth.
///
/// @note It panics if there is no checkpoint, or if a line of the log is not whole: the
/// campaign got to its end.
#[must_use]
pub fn tree(out: &Path) -> Tree {
    let mut files = BTreeMap::new();
    let mut left = vec![out.to_owned()];
    while let Some(directory) = left.pop() {
        for entry in fs::read_dir(&directory).expect("a directory of a campaign can be read") {
            let path = entry.expect("it can be listed").path();
            let bytes = if path.is_dir() {
                left.push(path.clone());
                None
            } else {
                Some(fs::read(&path).expect("a file of a campaign can be read"))
            };
            let name = path.strip_prefix(out).expect("it is inside").to_owned();
            files.insert(name, bytes);
        }
    }
    let [log, _] = APART.map(|name| {
        let bytes = files.remove(Path::new(name)).flatten();
        bytes.unwrap_or_else(|| panic!("there is no {name}"))
    });
    let log = String::from_utf8(log).expect("the log is text");
    assert!(log.ends_with('\n'), "the last line of the log is cut");
    let events = log.lines().map(event).collect::<Vec<_>>();
    Tree {
        files,
        events: events.into_iter().flatten().collect(),
    }
}

/// @brief Reads a line of the log.
///
/// @param line The line.
///
/// @return It without its times, or `None` if it is about how the campaign was run and not
/// about what it did.
fn event(line: &str) -> Option<Value> {
    let mut event: Value = serde_json::from_str(line).expect("a line of the log is JSON");
    let fields = event
        .as_object_mut()
        .expect("a line of the log is an object");
    fields.retain(|name, _| !name.ends_with("_us"));
    let name = fields.get("event").and_then(Value::as_str);
    let is_about_the_run = matches!(name, Some("resumed" | "executor_chosen"));
    (!is_about_the_run).then_some(event)
}
