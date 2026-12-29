/*
 * @file layout.rs
 * @brief The names of the files in an output directory.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

//! @brief The names of the files in an output directory.
//!
//! No part of a name comes from the target or from the name of a seed, and none
//! is a time: two identical campaigns have identical names.

use std::fmt;

use splicefuzz_core::Signal;
use splicefuzz_core::lineage::EntryId;
use splicefuzz_os::directory::FileName;

/// @brief The directory of what only splicefuzz reads.
pub(crate) const OWN: &str = "splicefuzz";

/// @brief Every directory, each one after the one it is in.
pub(crate) const FOLDERS: [&str; 14] = [
    "queue",
    "crashes",
    "hangs",
    "not-reproduced",
    OWN,
    "splicefuzz/lineage",
    "splicefuzz/lineage/queue",
    "splicefuzz/lineage/crashes",
    "splicefuzz/lineage/hangs",
    "splicefuzz/lineage/not-reproduced",
    "splicefuzz/diagnostics",
    "splicefuzz/diagnostics/crashes",
    "splicefuzz/diagnostics/hangs",
    "splicefuzz/diagnostics/not-reproduced",
];

/// @brief Most earlier inputs that are stored with a finding.
pub(crate) const MAX_EARLIER: u8 = 64;

/// @brief The contents of the file with the version of the layout.
pub(crate) const FORMAT: &str = "splicefuzz-output 1\n";

/// @brief How that file starts in every version.
pub(crate) const FORMAT_START: &str = "splicefuzz-output ";

/// @brief Builds a name that this crate chose.
///
/// @param text The name.
///
/// @return The name.
///
/// @pre The text is a constant of the layout, or was formatted from numbers.
pub(crate) fn own_name(text: &str) -> FileName {
    FileName::new(text.as_bytes()).expect("the names of the layout are valid")
}

/// @brief An input that an output directory has.
///
/// It is displayed as the path of its file inside the directory.
///
/// @example
///
/// ```
/// use splicefuzz_store::SavedInput;
///
/// assert_eq!(SavedInput::Hang(12).to_string(), "hangs/id:000012");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SavedInput {
    /// @brief An entry of the queue, which other inputs can come from.
    Queue(EntryId),
    /// @brief An input that made the target crash.
    Crash {
        /// @brief Its number among the crashes, counted from 0.
        number: u32,
        /// @brief The signal that ended the target.
        signal: Signal,
    },
    /// @brief An input that timed out, by its number among the hangs, counted
    /// from 0.
    Hang(u32),
    /// @brief An input with which a process of the target died, and with which a
    /// new process did not.
    NotReproduced {
        /// @brief Its number among these inputs, counted from 0.
        number: u32,
        /// @brief The signal that ended the process.
        signal: Signal,
    },
}

impl SavedInput {
    /// @brief Gives the number.
    ///
    /// @return The number. The inputs of each directory are counted apart.
    #[must_use]
    pub const fn number(self) -> u32 {
        match self {
            Self::Queue(id) => id.number(),
            Self::Crash { number, .. }
            | Self::Hang(number)
            | Self::NotReproduced { number, .. } => number,
        }
    }

    /// @brief Reads the path of an input inside an output directory.
    ///
    /// @param folder Name of the directory the file is in.
    ///
    /// @param name Name of the file.
    ///
    /// @return The input, or `None` unless its path is exactly this one.
    pub(crate) fn parse(folder: &[u8], name: &[u8]) -> Option<Self> {
        let text = std::str::from_utf8(name).ok()?.strip_prefix("id:")?;
        let input = match folder {
            b"queue" => Self::Queue(EntryId::new(text.parse().ok()?)),
            b"crashes" | b"not-reproduced" => {
                let (number, signal) = text.split_once(",sig:")?;
                let number = number.parse().ok()?;
                let signal = Signal::new(signal.parse().ok()?)?;
                if folder == b"crashes" {
                    Self::Crash { number, signal }
                } else {
                    Self::NotReproduced { number, signal }
                }
            }
            b"hangs" => Self::Hang(text.parse().ok()?),
            _ => return None,
        };
        // One input has one name. Whatever else the parsing let through, such
        // as a sign or a missing zero, is not written like that.
        (StoredFile::Input(input).name().as_bytes() == name).then_some(input)
    }

    /// @brief Gives the name of the directory for this kind of input.
    ///
    /// @return The name.
    const fn kind(self) -> &'static str {
        match self {
            Self::Queue(_) => "queue",
            Self::Crash { .. } => "crashes",
            Self::Hang(_) => "hangs",
            Self::NotReproduced { .. } => "not-reproduced",
        }
    }
}

impl fmt::Display for SavedInput {
    /// @brief Writes the path of the file.
    ///
    /// @param f Destination.
    ///
    /// @return The result of writing.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        StoredFile::Input(*self).fmt(f)
    }
}

/// @brief A file of an output directory.
///
/// It is displayed as its path inside the directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum StoredFile {
    /// @brief The version of the layout.
    Format,
    /// @brief The list of the names that the seeds had.
    Seeds,
    /// @brief What decides the campaign, as its user gave it.
    Parameters,
    /// @brief The log of what happened in the campaign.
    Events,
    /// @brief Where the campaign was the last time that it was written down.
    Checkpoint,
    /// @brief The words that the target compared, as a dictionary.
    Dictionary,
    /// @brief The bytes of an input.
    Input(SavedInput),
    /// @brief An input that the same process had run before a finding. It says how
    /// many inputs before: 1 is the last one.
    Before(SavedInput, u8),
    /// @brief The record that says where an input comes from.
    Lineage(SavedInput),
    /// @brief What the target wrote on its standard error with an input. An
    /// entry of the queue has none.
    Diagnostics(SavedInput),
}

impl StoredFile {
    /// @brief Gives the directory that the file is in.
    ///
    /// @return Its path inside the output directory, or an empty text for a file
    /// that is directly in it.
    pub(crate) fn folder(self) -> String {
        match self {
            Self::Events => String::new(),
            Self::Format | Self::Seeds | Self::Parameters | Self::Checkpoint | Self::Dictionary => {
                OWN.to_owned()
            }
            Self::Input(input) | Self::Before(input, _) => input.kind().to_owned(),
            Self::Lineage(input) => format!("{OWN}/lineage/{}", input.kind()),
            Self::Diagnostics(input) => format!("{OWN}/diagnostics/{}", input.kind()),
        }
    }

    /// @brief Gives the name of the file.
    ///
    /// @return The name.
    pub(crate) fn name(self) -> FileName {
        own_name(&match self {
            Self::Format => "format".to_owned(),
            Self::Seeds => "seeds".to_owned(),
            Self::Parameters => "parameters".to_owned(),
            Self::Checkpoint => "checkpoint".to_owned(),
            Self::Events => "events.jsonl".to_owned(),
            Self::Dictionary => "auto-dictionary".to_owned(),
            Self::Input(
                SavedInput::Crash { number, signal } | SavedInput::NotReproduced { number, signal },
            ) => format!("id:{number:06},sig:{:02}", signal.number()),
            Self::Before(input, distance) => {
                format!("{},before:{distance:02}", Self::Input(input).name())
            }
            Self::Input(input) => format!("id:{:06}", input.number()),
            Self::Lineage(input) | Self::Diagnostics(input) => format!("{:06}", input.number()),
        })
    }
}

impl fmt::Display for StoredFile {
    /// @brief Writes the path of the file.
    ///
    /// @param f Destination.
    ///
    /// @return The result of writing.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let folder = self.folder();
        if !folder.is_empty() {
            write!(f, "{folder}/")?;
        }
        self.name().fmt(f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_exact_name_is_an_input() {
        for (folder, name) in [
            ("queue", "id:000000"),
            ("queue", "id:4294967295"),
            ("queue", "id:1000000"),
            ("crashes", "id:000012,sig:06"),
            ("crashes", "id:000000,sig:64"),
            ("hangs", "id:000001"),
            ("not-reproduced", "id:000003,sig:11"),
        ] {
            let input = SavedInput::parse(folder.as_bytes(), name.as_bytes()).unwrap();
            assert_eq!(input.to_string(), format!("{folder}/{name}"));
        }
        for (folder, name) in [
            ("queue", ""),
            ("queue", "id:"),
            ("queue", "000000"),
            ("queue", "id:0"),
            ("queue", "id:0000000"),
            ("queue", "id:+00000"),
            ("queue", "id:-00001"),
            ("queue", "id:4294967296"),
            ("queue", "id:000000,sig:06"),
            ("queue", "id:000000 "),
            ("queue", "ID:000000"),
            ("hangs", "id:000000,sig:06"),
            ("hangs", "id:00000a"),
            ("crashes", "id:000000"),
            ("crashes", "id:000000,sig:6"),
            ("crashes", "id:000000,sig:006"),
            ("crashes", "id:000000,sig:00"),
            ("crashes", "id:000000,sig:65"),
            ("crashes", "id:x,sig:06"),
            ("crashes", "id:000000,sig:x"),
            ("crashes", "id:000000,sig:06,op:havoc"),
            ("not-reproduced", "id:000000"),
            ("not-reproduced", "id:000000,sig:6"),
            ("not-reproduced", "id:000000,sig:06,before:01"),
            ("other", "id:000000"),
            ("Queue", "id:000000"),
        ] {
            assert_eq!(
                SavedInput::parse(folder.as_bytes(), name.as_bytes()),
                None,
                "{folder}/{name}"
            );
        }
        assert_eq!(SavedInput::parse(b"queue", b"id:000000\xff"), None);
    }

    #[test]
    fn every_file_is_in_a_folder_that_is_created() {
        let id = SavedInput::Queue(EntryId::new(0));
        let doubtful = SavedInput::NotReproduced {
            number: 0,
            signal: Signal::new(6).unwrap(),
        };
        for file in [
            StoredFile::Format,
            StoredFile::Seeds,
            StoredFile::Parameters,
            StoredFile::Checkpoint,
            StoredFile::Dictionary,
            StoredFile::Input(id),
            StoredFile::Lineage(id),
            StoredFile::Input(SavedInput::Hang(0)),
            StoredFile::Lineage(SavedInput::Hang(0)),
            StoredFile::Diagnostics(SavedInput::Hang(0)),
            StoredFile::Input(doubtful),
            StoredFile::Before(doubtful, 1),
            StoredFile::Lineage(doubtful),
            StoredFile::Diagnostics(doubtful),
        ] {
            assert!(FOLDERS.contains(&file.folder().as_str()), "{file}");
        }
        let before = StoredFile::Before(doubtful, 8).to_string();
        assert_eq!(before, "not-reproduced/id:000000,sig:06,before:08");
        // Except the log, which is next to the first of them.
        assert_eq!(StoredFile::Events.to_string(), "events.jsonl");
    }
}
