/*
 * @file findings.rs
 * @brief Lists the findings of an output directory that nobody trusts.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.7.0
 * @copyright Apache-2.0
 */

//! @brief Lists the findings of an output directory that nobody trusts.

use splicefuzz_os::directory::FileName;

use crate::error::StoreError;
use crate::layout::{SavedInput, StoredFile};
use crate::{OutputDirectory, SkipReason, Skipped};

/// @brief Most entries of a directory of findings, whatever they are.
///
/// More are an error, as in a directory of seeds: the kernel lists them in no particular
/// order, so a part of them would not be the same part each time.
pub const MAX_ENTRIES: usize = 1 << 16;

/// @brief A directory of findings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FindingsFolder {
    /// @brief `crashes`.
    Crashes,
    /// @brief `hangs`.
    Hangs,
    /// @brief `not-reproduced`.
    NotReproduced,
}

impl FindingsFolder {
    /// @brief Gives the name of the directory.
    ///
    /// @return The name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Crashes => "crashes",
            Self::Hangs => "hangs",
            Self::NotReproduced => "not-reproduced",
        }
    }
}

/// @brief What a directory of findings has.
#[derive(Debug, Default)]
pub struct Findings {
    /// @brief The inputs, the smallest one first, and then by their numbers. The size is
    /// what the file system said, and it can change until the file is read.
    pub inputs: Vec<(SavedInput, u64)>,
    /// @brief The entries that are not a finding that can be read, by their names.
    pub skipped: Vec<Skipped>,
}

impl OutputDirectory {
    /// @brief Lists the inputs of a directory of findings. No file is opened.
    ///
    /// @param folder The directory.
    ///
    /// @param maximum Most entries that it may have. See [`MAX_ENTRIES`].
    ///
    /// @return The inputs and what was skipped. The inputs that were run before one of
    /// `not-reproduced` belong to it, and are in neither list.
    ///
    /// @retval `Err(StoreError::Folder { .. })` The directory is missing, is a link, or
    /// has more entries.
    pub fn findings(&self, folder: FindingsFolder, maximum: usize) -> Result<Findings, StoreError> {
        let directory = self.folder(folder.name())?;
        let names = directory
            .names(maximum)
            .map_err(|source| StoreError::Folder {
                folder: folder.name().to_owned(),
                source,
            })?;
        let mut findings = Findings::default();
        for name in names {
            let reason = match finding(folder, &name) {
                Entry::Input(input) => match directory.file_size(&name) {
                    Ok(size) => {
                        findings.inputs.push((input, size));
                        continue;
                    }
                    Err(error) => SkipReason::Unusable(error),
                },
                Entry::Before => continue,
                Entry::Other if name.is_temporary() => SkipReason::Temporary,
                Entry::Other => SkipReason::OtherName,
            };
            findings.skipped.push(Skipped { name, reason });
        }
        findings
            .inputs
            .sort_by_key(|(input, size)| (*size, input.number()));
        Ok(findings)
    }
}

/// @brief What the name of an entry says.
enum Entry {
    /// @brief It is a finding.
    Input(SavedInput),
    /// @brief It is an input that was run before a finding.
    Before,
    /// @brief It is something else.
    Other,
}

/// @brief Reads the name of an entry.
///
/// @param folder The directory it is in.
///
/// @param name The name.
///
/// @return What it is.
fn finding(folder: FindingsFolder, name: &FileName) -> Entry {
    let parse = |name: &[u8]| SavedInput::parse(folder.name().as_bytes(), name);
    if let Some(input) = parse(name.as_bytes()) {
        return Entry::Input(input);
    }
    let before = || {
        let (input, distance) = std::str::from_utf8(name.as_bytes())
            .ok()?
            .split_once(",before:")?;
        let file = StoredFile::Before(parse(input.as_bytes())?, distance.parse().ok()?);
        (folder == FindingsFolder::NotReproduced && file.name() == *name).then_some(())
    };
    before().map_or(Entry::Other, |()| Entry::Before)
}
