/*
 * @file existing.rs
 * @brief Opens the output directory of a campaign that ended or was cut, to go on in it.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.8.0
 * @copyright Apache-2.0
 */

//! @brief Opens the output directory of a campaign that ended or was cut, to go on in it.
//!
//! A checkpoint says how many files of each kind the campaign had. Whatever has a later
//! number was saved after it, will be saved again, and is removed here. Only names that a
//! campaign gives are looked at: anything else in the directory stays.
//!
//! Nothing is removed before the caller has read all of the checkpoint and accepted it.

use std::collections::BTreeMap;
use std::fs::File;
use std::path::Path;
use std::str;
use std::sync::{Arc, Mutex};

use splicefuzz_core::lineage::{EntryId, Lineage};
use splicefuzz_engine::{Corpus, FindingCounts, FindingKind, TakenBack};
use splicefuzz_os::directory::{Directory, DirectoryError, FileName};

use crate::campaign::{Campaign, Files, Next, Queue, copy, count};
use crate::error::StoreError;
use crate::layout::{FOLDERS, SavedInput, StoredFile};
use crate::output::{OutputDirectory, StoreLimits};

/// @brief Largest checkpoint that is read, in bytes. One of ten thousand entries has less
/// than a thousandth of this.
const MAX_CHECKPOINT: u64 = 1 << 28;

/// @brief Longest text of `splicefuzz/parameters` that is read, in bytes.
const MAX_PARAMETERS: u64 = 1 << 24;

/// @brief Most names in a directory that is cleaned. More are an error.
const MAX_NAMES: usize = 1 << 22;

/// @brief The directories of findings, with the kinds that are saved in each one.
const FINDINGS: [&str; 3] = ["crashes", "hangs", "not-reproduced"];

/// @brief How many files a campaign had when its checkpoint was made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Kept {
    /// @brief Entries of the queue.
    pub entries: u32,
    /// @brief The findings.
    findings: Next,
    /// @brief Bytes of the log.
    pub log_len: u64,
}

impl Kept {
    /// @brief Adds up what a checkpoint says.
    ///
    /// @param entries Entries of the queue.
    ///
    /// @param findings The findings of each kind. Those that were recorded have files.
    ///
    /// @param log_len Bytes of the log.
    ///
    /// @return The numbers, or `None` if there are more findings than numbers.
    #[must_use]
    pub fn new(
        entries: u32,
        findings: &BTreeMap<FindingKind, FindingCounts>,
        log_len: u64,
    ) -> Option<Self> {
        let mut next = Next::default();
        for (kind, counts) in findings {
            let of_kind = next.of(*kind);
            *of_kind = of_kind.checked_add(u32::try_from(counts.recorded).ok()?)?;
        }
        Some(Self {
            entries,
            findings: next,
            log_len,
        })
    }

    /// @brief Says how many files of a directory of inputs stay.
    ///
    /// @param kind The name of the directory.
    ///
    /// @return The number that the first one that goes has.
    fn of(&self, kind: &str) -> u32 {
        match kind {
            "queue" => self.entries,
            "crashes" => self.findings.crash,
            "hangs" => self.findings.hang,
            _ => self.findings.not_reproduced,
        }
    }
}

/// @brief The first entries of a queue, in memory.
///
/// As a [`Corpus`] it can only be read.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Entries(Vec<Vec<u8>>);

impl Corpus for Entries {
    type Error = StoreError;

    /// @brief Counts the entries.
    ///
    /// @return How many there are.
    fn entry_count(&self) -> u32 {
        count(&self.0)
    }

    /// @brief Copies an entry.
    ///
    /// @param entry The entry.
    ///
    /// @param\[out\] input Receives its bytes, after what it already has.
    ///
    /// @return Nothing.
    ///
    /// @retval `Err(StoreError::UnknownEntry { .. })` There is no such entry.
    fn read(&mut self, entry: EntryId, input: &mut Vec<u8>) -> Result<(), StoreError> {
        copy(&self.0, entry, input)
    }

    /// @brief Refuses: nothing is added before the campaign goes on.
    ///
    /// @param _input Not used.
    ///
    /// @param _lineage Not used.
    ///
    /// @return Never.
    ///
    /// @retval `Err(StoreError::Full)` Always.
    fn add(&mut self, _input: &[u8], _lineage: &Lineage) -> Result<EntryId, StoreError> {
        Err(StoreError::Full)
    }
}

/// @brief The output directory of a campaign that nobody else is working in.
///
/// It has the lock of the directory, and so does the [`Campaign`] that comes from it.
#[derive(Debug)]
pub struct Existing {
    /// @brief The directory.
    files: Files,
}

impl Existing {
    /// @brief Opens the directory and takes its lock. Nothing in it changes.
    ///
    /// @param path The directory.
    ///
    /// @return The directory, with the limits of [`StoreLimits::default`].
    ///
    /// @retval `Err(StoreError::NotACampaign { .. })` No campaign was created there, or it
    /// was cut before its directory was whole.
    ///
    /// @retval `Err(StoreError::InUse { .. })` Another process works in it.
    ///
    /// @retval `Err(_)` The errors of [`OutputDirectory::open`], or a directory of the
    /// layout is missing or is a link.
    pub fn open(path: &Path) -> Result<Self, StoreError> {
        let output = OutputDirectory::open(path, StoreLimits::default())?;
        let lock = output.lock(path)?;
        let folders = FOLDERS
            .into_iter()
            .map(|folder| Ok((folder, output.folder(folder)?)))
            .collect::<Result<_, StoreError>>()?;
        Ok(Self {
            files: Files {
                output,
                folders,
                _lock: lock,
            },
        })
    }

    /// @brief Changes how large the files can be. What decided the campaign says it, and
    /// has to be read first.
    ///
    /// @param limits The limits, for reading and for what is written later.
    pub fn set_limits(&mut self, limits: StoreLimits) {
        self.files.output.set_limits(limits);
    }

    /// @brief Reads what decided the campaign.
    ///
    /// @return The text of `splicefuzz/parameters`. Anybody can have written it.
    ///
    /// @retval `Err(StoreError::Read { .. })` It is missing, too long, or no text.
    pub fn parameters(&self) -> Result<String, StoreError> {
        let mut bytes = Vec::new();
        let file = StoredFile::Parameters;
        self.files.output.read(file, MAX_PARAMETERS, &mut bytes)?;
        String::from_utf8(bytes).map_err(|_| StoreError::NotText { file })
    }

    /// @brief Reads the last checkpoint.
    ///
    /// @return Its bytes. Nobody has looked at them.
    ///
    /// @retval `Err(StoreError::NoCheckpoint)` There is none.
    ///
    /// @retval `Err(StoreError::Read { .. })` It cannot be read.
    pub fn checkpoint(&self) -> Result<Vec<u8>, StoreError> {
        let mut bytes = Vec::new();
        self.files
            .output
            .read(StoredFile::Checkpoint, MAX_CHECKPOINT, &mut bytes)
            .map_err(|error| {
                if error.is_missing() {
                    StoreError::NoCheckpoint
                } else {
                    error
                }
            })?;
        Ok(bytes)
    }

    /// @brief Reads the first entries of the queue.
    ///
    /// @param entries How many.
    ///
    /// @return They, to be compared with a checkpoint and given to [`Existing::take_back`].
    ///
    /// @retval `Err(StoreError::Read { .. })` One of them is missing or too long.
    pub fn entries(&self, entries: u32) -> Result<Entries, StoreError> {
        let mut read = Vec::new();
        for entry in (0..entries).map(EntryId::new) {
            let mut bytes = Vec::new();
            self.files
                .output
                .input(SavedInput::Queue(entry), &mut bytes)?;
            read.push(bytes);
        }
        Ok(Entries(read))
    }

    /// @brief Reads the findings that a checkpoint speaks of.
    ///
    /// @param kept The numbers of the checkpoint.
    ///
    /// @return Each one with its kind. If some are missing they are not here, and it is the
    /// engine that says so.
    ///
    /// @retval `Err(_)` A directory cannot be listed, or a file cannot be read.
    pub fn findings(&self, kept: &Kept) -> Result<Vec<(FindingKind, Vec<u8>)>, StoreError> {
        let mut found = Vec::new();
        for folder in FINDINGS {
            for name in self.names(folder)? {
                let input = SavedInput::parse(folder.as_bytes(), name.as_bytes());
                let input = input.filter(|input| input.number() < kept.of(folder));
                let kind = match input {
                    Some(SavedInput::Crash { signal, .. }) => FindingKind::Crashed { signal },
                    Some(SavedInput::Hang(_)) => FindingKind::TimedOut,
                    Some(SavedInput::NotReproduced { signal, .. }) => {
                        FindingKind::NotReproduced { signal }
                    }
                    Some(SavedInput::Queue(_)) | None => continue,
                };
                let mut bytes = Vec::new();
                if let Some(input) = input {
                    self.files.output.input(input, &mut bytes)?;
                }
                found.push((kind, bytes));
            }
        }
        Ok(found)
    }

    /// @brief Removes what is newer than a checkpoint, and gives the campaign as it was.
    ///
    /// If it is killed in the middle, or fails, it can be done again: the checkpoint is
    /// still there, and everything that it speaks of.
    ///
    /// @param kept The numbers of the checkpoint.
    ///
    /// @param entries What [`Existing::entries`] gave for it.
    ///
    /// @return The campaign, its log, open for writing at its end, and what was removed.
    ///
    /// @pre The checkpoint was read whole and accepted.
    ///
    /// @retval `Err(StoreError::Log { .. })` The log is missing, or is shorter than it was.
    /// Nothing was removed.
    ///
    /// @retval `Err(StoreError::TakeBack { .. })` A file cannot be removed.
    pub fn take_back(
        self,
        kept: &Kept,
        entries: Entries,
    ) -> Result<(Campaign, File, TakenBack), StoreError> {
        let output = &self.files.output;
        output.check_log(kept.log_len)?;
        let mut taken = TakenBack {
            entries: self.clean("queue", kept)?,
            ..TakenBack::default()
        };
        for folder in FINDINGS {
            taken.findings = taken.findings.saturating_add(self.clean(folder, kept)?);
        }
        // Only the end of a campaign writes it.
        let own = StoredFile::Dictionary.folder();
        self.folder(&own, |folder| {
            for name in folder.names(MAX_NAMES)? {
                if name.is_temporary() || name == StoredFile::Dictionary.name() {
                    folder.remove_file(&name)?;
                }
            }
            folder.sync()
        })?;
        let (log, more) = output.continue_log(kept.log_len)?;
        taken.log_bytes = more;
        let files = Arc::new(self.files);
        let queue = Queue {
            entries: Arc::new(Mutex::new(entries.0)),
            files: Arc::clone(&files),
        };
        let campaign = Campaign {
            files,
            queue,
            next: kept.findings,
        };
        Ok((campaign, log, taken))
    }

    /// @brief Removes the later files of one kind of input, and what a killed process was
    /// writing.
    ///
    /// @param kind The name of the directory with the inputs.
    ///
    /// @param kept The numbers of the checkpoint.
    ///
    /// @return How many inputs there were.
    ///
    /// @retval `Err(StoreError::TakeBack { .. })` A directory cannot be listed, or a file
    /// cannot be removed.
    fn clean(&self, kind: &str, kept: &Kept) -> Result<u64, StoreError> {
        let first = kept.of(kind);
        let mut inputs: u64 = 0;
        // The input goes first, as it came last: one that is there has its lineage.
        self.folder(kind, |folder| {
            for name in folder.names(MAX_NAMES)? {
                let input = SavedInput::parse(kind.as_bytes(), name.as_bytes());
                let is_input = input.is_some_and(|input| input.number() >= first);
                let is_later = is_input
                    || before(kind, &name).is_some_and(|input| input.number() >= first)
                    || name.is_temporary();
                if is_later && folder.remove_file(&name)? {
                    inputs = inputs.saturating_add(u64::from(is_input));
                }
            }
            folder.sync()
        })?;
        for records in ["lineage", "diagnostics"] {
            let path = format!("splicefuzz/{records}/{kind}");
            if !FOLDERS.contains(&path.as_str()) {
                continue;
            }
            self.folder(&path, |folder| {
                for name in folder.names(MAX_NAMES)? {
                    let is_later = number(&name).is_some_and(|number| number >= first);
                    if is_later || name.is_temporary() {
                        folder.remove_file(&name)?;
                    }
                }
                folder.sync()
            })?;
        }
        Ok(inputs)
    }

    /// @brief Does something in a directory of the layout.
    ///
    /// @param path The directory, inside the output directory.
    ///
    /// @param work What is done.
    ///
    /// @return Nothing.
    ///
    /// @retval `Err(StoreError::TakeBack { .. })` It failed.
    fn folder(
        &self,
        path: &str,
        work: impl FnOnce(&Directory) -> Result<(), DirectoryError>,
    ) -> Result<(), StoreError> {
        let folder = self.files.output.folder(path)?;
        work(&folder).map_err(|source| StoreError::TakeBack {
            folder: path.to_owned(),
            source,
        })
    }

    /// @brief Lists a directory of the layout.
    ///
    /// @param path The directory.
    ///
    /// @return The names, in the order of their bytes.
    ///
    /// @retval `Err(StoreError::Folder { .. })` It cannot be listed.
    fn names(&self, path: &str) -> Result<Vec<FileName>, StoreError> {
        let folder = self.files.output.folder(path)?;
        folder
            .names(MAX_NAMES)
            .map_err(|source| StoreError::Folder {
                folder: path.to_owned(),
                source,
            })
    }
}

/// @brief Reads the name of a lineage record or of the diagnostics of an input.
///
/// @param name The name.
///
/// @return The number, or `None` unless this is exactly how it is written.
fn number(name: &FileName) -> Option<u32> {
    let number = str::from_utf8(name.as_bytes()).ok()?.parse().ok()?;
    let own = StoredFile::Lineage(SavedInput::Hang(number)).name();
    (own == *name).then_some(number)
}

/// @brief Reads the name of an input that was run before a finding.
///
/// @param kind The name of the directory it is in.
///
/// @param name The name.
///
/// @return The finding, or `None` if it is something else.
pub(crate) fn before(kind: &str, name: &FileName) -> Option<SavedInput> {
    let (input, distance) = str::from_utf8(name.as_bytes())
        .ok()?
        .split_once(",before:")?;
    let input = SavedInput::parse(kind.as_bytes(), input.as_bytes())?;
    let file = StoredFile::Before(input, distance.parse().ok()?);
    (file.name() == *name).then_some(input)
}
