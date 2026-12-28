/*
 * @file report.rs
 * @brief Writes the directory with the report of a triage.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.7.0
 * @copyright Apache-2.0
 */

//! @brief Writes the directory with the report of a triage.

use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};

use splicefuzz_core::Escaped;
use splicefuzz_os::directory::{Directory, DirectoryError, FileName, NameError};
use thiserror::Error;

use crate::StoreError;
use crate::error::SHOWN;
use crate::layout::own_name;
use crate::output::{PRIVATE, create_empty};

/// @brief The directory of the groups.
const GROUPS: &str = "groups";

/// @brief A form of the report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportFile {
    /// @brief The page for people.
    Markdown,
    /// @brief The object for programs.
    Json,
    /// @brief The log for code scanning.
    Sarif,
}

impl ReportFile {
    /// @brief Gives the name of the file.
    ///
    /// @return The name.
    const fn name(self) -> &'static str {
        match self {
            Self::Markdown => "report.md",
            Self::Json => "report.json",
            Self::Sarif => "report.sarif",
        }
    }
}

/// @brief A new directory for the report of a triage.
///
/// Each group has a directory with an example, which is written as soon as the group is
/// known. The report is written at the end, so a directory without it is of a triage
/// that did not finish.
#[derive(Debug)]
pub struct ReportDirectory {
    /// @brief Where it is.
    path: PathBuf,
    /// @brief The directory.
    root: Directory,
    /// @brief The directory of the groups.
    groups: Directory,
}

/// @brief Why a part of a report was not written.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ReportError {
    /// @brief The name of a group cannot be the name of a directory.
    #[error("a group cannot have the name {}", Escaped::truncated(name.as_bytes(), SHOWN))]
    Name {
        /// @brief The name.
        name: String,
        /// @brief The reason.
        source: NameError,
    },
    /// @brief The file or the directory was not created.
    #[error("cannot write {file} in {}", Escaped::truncated(path.as_os_str().as_bytes(), SHOWN))]
    Write {
        /// @brief The directory of the report.
        path: PathBuf,
        /// @brief The path of the file in it.
        file: String,
        /// @brief The reason.
        source: DirectoryError,
    },
}

impl ReportDirectory {
    /// @brief Creates the directory.
    ///
    /// @param path The directory. It must not exist, or be empty. An empty one keeps its
    /// permissions, and a new one is only for this user.
    ///
    /// @return The directory.
    ///
    /// @retval `Err(StoreError::NotEmpty { .. })` It has something in it.
    ///
    /// @retval `Err(StoreError::Directory { .. })` The path is a link or a file, or it
    /// cannot be created.
    ///
    /// @retval `Err(StoreError::Folder { .. })` The directory of the groups cannot be
    /// created.
    pub fn create(path: &Path) -> Result<Self, StoreError> {
        let root = create_empty(path)?;
        let groups = root
            .create_directory(&own_name(GROUPS), PRIVATE)
            .map_err(|source| StoreError::Folder {
                folder: GROUPS.to_owned(),
                source,
            })?;
        Ok(Self {
            path: path.to_owned(),
            root,
            groups,
        })
    }

    /// @brief Writes the example of a group. Each file is there whole or not at all.
    ///
    /// @param id The name of the group. It must not come from the target.
    ///
    /// @param input The input.
    ///
    /// @param diagnostics What the target wrote with it.
    ///
    /// @param page How to run it again.
    ///
    /// @return Nothing.
    ///
    /// @retval `Err(ReportError::Name { .. })` The name has a slash, or is not a name.
    ///
    /// @retval `Err(ReportError::Write { .. })` There is a group with that name, or a
    /// file was not written. The ones before it stay.
    pub fn package(
        &self,
        id: &str,
        input: &[u8],
        diagnostics: &[u8],
        page: &str,
    ) -> Result<(), ReportError> {
        let name = FileName::new(id.as_bytes()).map_err(|source| ReportError::Name {
            name: id.to_owned(),
            source,
        })?;
        let folder = format!("{GROUPS}/{name}");
        let group = self
            .groups
            .create_directory(&name, PRIVATE)
            .map_err(|source| self.failed(folder.clone(), source))?;
        let files = [
            ("input", input),
            ("stderr", diagnostics),
            ("README.md", page.as_bytes()),
        ];
        for (file, contents) in files {
            group
                .create_file(&own_name(file), contents)
                .map_err(|source| self.failed(format!("{folder}/{file}"), source))?;
        }
        Ok(())
    }

    /// @brief Writes a form of the report.
    ///
    /// @param file The form.
    ///
    /// @param contents Its contents.
    ///
    /// @return Nothing. The file is on the disk.
    ///
    /// @retval `Err(ReportError::Write { .. })` It exists or cannot be written.
    pub fn write(&self, file: ReportFile, contents: &[u8]) -> Result<(), ReportError> {
        self.root
            .create_file(&own_name(file.name()), contents)
            .map_err(|source| self.failed(file.name().to_owned(), source))
    }

    /// @brief Builds the error about a file.
    ///
    /// @param file Its path in the report.
    ///
    /// @param source The reason.
    ///
    /// @return The error.
    fn failed(&self, file: String, source: DirectoryError) -> ReportError {
        ReportError::Write {
            path: self.path.clone(),
            file,
            source,
        }
    }
}
