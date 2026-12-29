/*
 * @file campaign.rs
 * @brief Creates the output directory of a campaign and writes in it.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

//! @brief Creates the output directory of a campaign and writes in it.

use std::fmt::Write as _;
use std::fs::File;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use splicefuzz_core::lineage::{self, EntryId, Lineage};
use splicefuzz_engine::{CheckpointSink, Corpus, Finding, FindingKind, FindingSink};
use splicefuzz_os::directory::{Directory, DirectoryError, FileName, Lock};

use crate::error::StoreError;
use crate::layout::{FOLDERS, FORMAT, MAX_EARLIER, SavedInput, StoredFile};
use crate::output::{OutputDirectory, StoreLimits, create_empty};
use crate::seeds::Seed;

/// @brief The queue of a campaign: the [`Corpus`] of the engine.
///
/// An entry is read each time it is mutated, so it does not come from the disk,
/// where somebody could also change it during the campaign: the bytes of every
/// entry stay in memory. One that is added is also written to the disk.
///
/// A copy of this value is the same queue, and so is the one that the
/// [`Campaign`] has. It does not borrow the campaign, which the engine needs at
/// the same time to store findings.
#[derive(Debug, Clone)]
pub struct Queue {
    /// @brief The bytes of each entry. There are at most `u32::MAX`.
    pub(crate) entries: Arc<Mutex<Vec<Vec<u8>>>>,
    /// @brief Where the entries are written.
    pub(crate) files: Arc<Files>,
}

impl Queue {
    /// @brief Takes the entries.
    ///
    /// @return The entries. No change can leave them half done, so it does not
    /// matter whether another thread ended while it had them.
    fn entries(&self) -> MutexGuard<'_, Vec<Vec<u8>>> {
        self.entries.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Corpus for Queue {
    type Error = StoreError;

    /// @brief Counts the entries.
    ///
    /// @return How many there are.
    fn entry_count(&self) -> u32 {
        count(&self.entries())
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
        copy(&self.entries(), entry, input)
    }

    /// @brief Stores an input as an entry.
    ///
    /// The lineage is written before the input, as for a finding. Both are on
    /// the disk when this returns.
    ///
    /// @param input The bytes.
    ///
    /// @param lineage Where they come from.
    ///
    /// @return Its identifier, which is also the number of its files.
    ///
    /// @retval `Err(StoreError::Full)` There are no numbers left.
    ///
    /// @retval `Err(StoreError::InputTooLong { .. })` The input is longer than
    /// the maximum.
    ///
    /// @retval `Err(StoreError::NoParent { .. })` The lineage is
    /// [`Lineage::Seed`]. The seeds are given when the campaign is created.
    ///
    /// @retval `Err(StoreError::UnknownParent { .. })` The parent is not in the
    /// queue.
    ///
    /// @retval `Err(StoreError::Lineage { .. })` The record would not be read
    /// back with the limits of the campaign.
    ///
    /// @retval `Err(_)` A file cannot be written, as in [`Campaign::save`].
    ///
    /// @post After an error the queue has the same entries. If it was an error of
    /// writing, a file can be left, and then its name is taken: the queue cannot
    /// grow any more, because an entry never has a number that is not the next
    /// one.
    fn add(&mut self, input: &[u8], lineage: &Lineage) -> Result<EntryId, StoreError> {
        let mut entries = self.entries();
        let entry = next_entry(entries.len())?;
        let saved = SavedInput::Queue(entry);
        let record = self.files.record(saved, input, lineage, count(&entries))?;
        self.files
            .write(StoredFile::Lineage(saved), record.as_bytes())?;
        self.files.write(StoredFile::Input(saved), input)?;
        entries.push(input.to_vec());
        Ok(entry)
    }
}

/// @brief Copies an entry.
///
/// @param entries All of them.
///
/// @param entry The entry.
///
/// @param\[out\] input Receives its bytes, after what it already has.
///
/// @return Nothing.
///
/// @retval `Err(StoreError::UnknownEntry { .. })` There is no such entry.
pub(crate) fn copy(
    entries: &[Vec<u8>],
    entry: EntryId,
    input: &mut Vec<u8>,
) -> Result<(), StoreError> {
    let bytes = usize::try_from(entry.number())
        .ok()
        .and_then(|index| entries.get(index))
        .ok_or(StoreError::UnknownEntry { entry })?;
    input.extend_from_slice(bytes);
    Ok(())
}

/// @brief Counts entries.
///
/// @param entries The entries.
///
/// @return How many there are. [`next_entry`] sees to it that they fit.
pub(crate) fn count(entries: &[Vec<u8>]) -> u32 {
    u32::try_from(entries.len()).unwrap_or(u32::MAX)
}

/// @brief Gives the identifier of the entry that follows the last one.
///
/// @param entries How many there are.
///
/// @return The identifier.
///
/// @retval `Err(StoreError::Full)` With one more, their number would not fit in
/// 32 bits.
fn next_entry(entries: usize) -> Result<EntryId, StoreError> {
    match u32::try_from(entries) {
        Ok(number) if number < u32::MAX => Ok(EntryId::new(number)),
        _ => Err(StoreError::Full),
    }
}

/// @brief The open directories of a campaign, in which its [`Queue`] and its
/// [`Campaign`] write.
#[derive(Debug)]
pub(crate) struct Files {
    /// @brief The same directory, for reading.
    pub(crate) output: OutputDirectory,
    /// @brief The directories of the layout, with their paths.
    pub(crate) folders: Folders,
    /// @brief Keeps every other campaign out for as long as somebody can write here.
    pub(crate) _lock: Lock,
}

/// @brief The open directories of the layout, with their paths.
type Folders = Vec<(&'static str, Directory)>;

/// @brief The numbers that the next findings get.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct Next {
    /// @brief The number of the next crash.
    pub(crate) crash: u32,
    /// @brief The number of the next hang.
    pub(crate) hang: u32,
    /// @brief The number of the next crash that was not reproduced.
    pub(crate) not_reproduced: u32,
}

impl Next {
    /// @brief Gives the number for a kind.
    ///
    /// @param kind The kind. All the signals share the numbers.
    ///
    /// @return Where it is.
    pub(crate) const fn of(&mut self, kind: FindingKind) -> &mut u32 {
        match kind {
            FindingKind::Crashed { .. } => &mut self.crash,
            FindingKind::TimedOut => &mut self.hang,
            FindingKind::NotReproduced { .. } => &mut self.not_reproduced,
        }
    }
}

impl Files {
    /// @brief Writes the lineage record of an input that is about to be stored,
    /// and checks that both could be read back.
    ///
    /// @param input The input it would be.
    ///
    /// @param bytes Its bytes.
    ///
    /// @param lineage Where it comes from.
    ///
    /// @param entries How many entries the queue has.
    ///
    /// @return The record.
    ///
    /// @retval `Err(StoreError::InputTooLong { .. })` It is too long.
    ///
    /// @retval `Err(StoreError::NoParent { .. })` It says that it is a seed.
    ///
    /// @retval `Err(StoreError::UnknownParent { .. })` The queue does not have
    /// its parent.
    ///
    /// @retval `Err(StoreError::Lineage { .. })` The limits do not allow the
    /// record.
    fn record(
        &self,
        input: SavedInput,
        bytes: &[u8],
        lineage: &Lineage,
        entries: u32,
    ) -> Result<String, StoreError> {
        let limits = self.output.limits();
        check_length(input, bytes, limits.max_input_len)?;
        let Lineage::Derived { parent, .. } = *lineage else {
            return Err(StoreError::NoParent { input });
        };
        if parent.number() >= entries {
            return Err(StoreError::UnknownParent { input, parent });
        }
        let record = lineage::encode(lineage);
        lineage::decode(record.as_bytes(), &limits.record())
            .map_err(|source| StoreError::Lineage { input, source })?;
        Ok(record)
    }

    /// @brief Creates a file that is on the disk when this returns.
    ///
    /// @param file The file.
    ///
    /// @param contents Its contents.
    ///
    /// @return Nothing.
    ///
    /// @retval `Err(_)` The same as [`Files::write_with`].
    fn write(&self, file: StoredFile, contents: &[u8]) -> Result<(), StoreError> {
        self.write_with(file, contents, Directory::create_file)
    }

    /// @brief Creates a file.
    ///
    /// @param file The file.
    ///
    /// @param contents Its contents.
    ///
    /// @param create Creates it in its directory.
    ///
    /// @return Nothing.
    ///
    /// @retval `Err(StoreError::Folder { .. })` Its directory cannot be opened.
    ///
    /// @retval `Err(StoreError::Replaced { .. })` Its directory is not the one
    /// that was created.
    ///
    /// @retval `Err(StoreError::Write { .. })` It cannot be created.
    fn write_with(
        &self,
        file: StoredFile,
        contents: &[u8],
        create: fn(&Directory, &FileName, &[u8]) -> Result<(), DirectoryError>,
    ) -> Result<(), StoreError> {
        write_in(&self.output, &self.folders, file, contents, create)
    }
}

/// @brief Creates a file of an output directory.
///
/// @param output The directory.
///
/// @param folders The directories of the layout.
///
/// @param file The file.
///
/// @param contents Its contents.
///
/// @param create Creates it in its directory.
///
/// @return Nothing.
///
/// @retval `Err(_)` The same as [`Files::write_with`].
fn write_in(
    output: &OutputDirectory,
    folders: &Folders,
    file: StoredFile,
    contents: &[u8],
    create: fn(&Directory, &FileName, &[u8]) -> Result<(), DirectoryError>,
) -> Result<(), StoreError> {
    let folder = file.folder();
    // Writing through the handle alone would be safe, but after a change of
    // the path the findings would go where nobody looks for them.
    let found = output.folder(&folder)?;
    let ours = folders
        .iter()
        .any(|(path, held)| *path == folder && held.is_same(&found));
    if !ours {
        return Err(StoreError::Replaced { folder });
    }
    create(&found, &file.name(), contents).map_err(|source| StoreError::Write { file, source })
}

/// @brief The output directory of a campaign that is running.
///
/// It is the [`FindingSink`] of the engine, and [`Campaign::queue`] gives the
/// [`Corpus`]. Only these two write in the directory. They hold the directories
/// that were created open, so nothing is written if another one, or a link, takes the
/// place of one of them.
#[derive(Debug)]
pub struct Campaign {
    /// @brief Where everything is written.
    pub(crate) files: Arc<Files>,
    /// @brief The queue, whose entries can be parents.
    pub(crate) queue: Queue,
    /// @brief The numbers of the next findings.
    pub(crate) next: Next,
}

impl Campaign {
    /// @brief Creates an output directory and puts the seeds in its queue.
    ///
    /// The files are written without waiting for the disk one by one. When all
    /// of them are there, the whole file system is synced once, and only then the
    /// file with the version of the layout is written. If this is killed or fails
    /// in the middle, or the power does, what is left is not taken for a campaign,
    /// and has to be removed before the path is used again.
    ///
    /// @param path The directory. It must not exist, or be empty. An empty one
    /// keeps its permissions, and the ones inside are only for this user. Other
    /// users should not be able to write in it.
    ///
    /// @param seeds The seeds. They become the entries from 0, in this order.
    /// There can be none. Their bytes stay in memory for [`Campaign::queue`].
    ///
    /// @param limits How large the files can be.
    ///
    /// @return The campaign.
    ///
    /// @retval `Err(StoreError::Directory { .. })` The path is a link or a file,
    /// or it cannot be created.
    ///
    /// @retval `Err(StoreError::NotEmpty { .. })` The directory has something in
    /// it.
    ///
    /// @retval `Err(StoreError::InputTooLong { .. })` A seed is longer than
    /// [`StoreLimits::max_input_len`]. Nothing was created.
    ///
    /// @retval `Err(StoreError::Full)` There are more seeds than numbers.
    /// Nothing was created.
    ///
    /// @retval `Err(StoreError::Sync { .. })` The files may not be on the disk.
    ///
    /// @retval `Err(StoreError::InUse { .. })` Another process took the directory as soon as
    /// it was one.
    ///
    /// @retval `Err(_)` A directory or a file cannot be created, as in
    /// [`Campaign::save`].
    pub fn create(path: &Path, seeds: Vec<Seed>, limits: StoreLimits) -> Result<Self, StoreError> {
        Self::create_with(path, seeds, limits, None)
    }

    /// @brief Creates an output directory, as [`Campaign::create`], that also
    /// says what decides the campaign.
    ///
    /// @param path The directory.
    ///
    /// @param seeds The seeds.
    ///
    /// @param limits How large the files can be.
    ///
    /// @param parameters The text of `splicefuzz/parameters`, for people. It is
    /// stored as it is, and nothing here reads it. Whoever writes it escapes
    /// what comes from outside. A campaign that can be opened has it whole.
    ///
    /// @return The campaign.
    ///
    /// @retval `Err(_)` The same as [`Campaign::create`].
    pub fn create_with_parameters(
        path: &Path,
        seeds: Vec<Seed>,
        limits: StoreLimits,
        parameters: &str,
    ) -> Result<Self, StoreError> {
        Self::create_with(path, seeds, limits, Some(parameters))
    }

    /// @brief Creates an output directory.
    ///
    /// @param path The directory.
    ///
    /// @param seeds The seeds.
    ///
    /// @param limits How large the files can be.
    ///
    /// @param parameters What decides the campaign, if it is known.
    ///
    /// @return The campaign.
    ///
    /// @retval `Err(_)` The same as [`Campaign::create`].
    fn create_with(
        path: &Path,
        seeds: Vec<Seed>,
        limits: StoreLimits,
        parameters: Option<&str>,
    ) -> Result<Self, StoreError> {
        let queue_len = u32::try_from(seeds.len()).map_err(|_| StoreError::Full)?;
        let entries = || (0..queue_len).map(|number| SavedInput::Queue(EntryId::new(number)));
        for (input, seed) in entries().zip(&seeds) {
            check_length(input, &seed.bytes, limits.max_input_len)?;
        }

        let output = OutputDirectory::new(create_empty(path)?, limits);
        let mut folders = Vec::with_capacity(FOLDERS.len());
        for folder in FOLDERS {
            folders.push((folder, output.create_folder(folder)?));
        }
        let (seed_names, bytes): (Vec<FileName>, Vec<Vec<u8>>) = seeds
            .into_iter()
            .map(|seed| (seed.name, seed.bytes))
            .unzip();
        let write = |file, contents: &[u8]| {
            let unsynced = Directory::create_file_unsynced;
            write_in(&output, &folders, file, contents, unsynced)
        };
        let record = lineage::encode(&Lineage::Seed);
        let mut names = String::new();
        let seeds = seed_names.iter().zip(&bytes);
        for (input, (name, bytes)) in entries().zip(seeds) {
            write(StoredFile::Lineage(input), record.as_bytes())?;
            write(StoredFile::Input(input), bytes)?;
            // Writing to a string does not fail.
            let _ = writeln!(names, "{:06} {} {name}", input.number(), bytes.len());
        }
        write(StoredFile::Seeds, names.as_bytes())?;
        if let Some(parameters) = parameters {
            write(StoredFile::Parameters, parameters.as_bytes())?;
        }
        output.sync()?;
        let format = FORMAT.as_bytes();
        let durable = Directory::create_file;
        write_in(&output, &folders, StoredFile::Format, format, durable)?;
        let lock = output.lock(path)?;
        let files = Arc::new(Files {
            output,
            folders,
            _lock: lock,
        });
        Ok(Self {
            queue: Queue {
                entries: Arc::new(Mutex::new(bytes)),
                files: Arc::clone(&files),
            },
            files,
            next: Next::default(),
        })
    }

    /// @brief Gives the directory for reading.
    ///
    /// @return The directory, with the limits of this campaign.
    #[must_use]
    pub fn output(&self) -> &OutputDirectory {
        &self.files.output
    }

    /// @brief Gives the queue, for the engine.
    ///
    /// @return The queue. An entry that is added through it can be the parent of
    /// what this campaign saves.
    #[must_use]
    pub fn queue(&self) -> Queue {
        self.queue.clone()
    }

    /// @brief Creates the log of the campaign, `events.jsonl`.
    ///
    /// @return The file, empty and open for writing at its end. Nothing here
    /// writes in it, and it is not synced.
    ///
    /// @retval `Err(StoreError::Write { .. })` It exists, also as a link, or it
    /// cannot be created.
    pub fn create_log(&self) -> Result<File, StoreError> {
        self.files.output.create_log(StoredFile::Events)
    }

    /// @brief Stores the words that the campaign learned, in
    /// `splicefuzz/auto-dictionary`.
    ///
    /// The file is there with all of its text, or it is not there.
    ///
    /// @param text A dictionary. It is stored as it is, so whoever writes it escapes
    /// the words.
    ///
    /// @return Nothing.
    ///
    /// @retval `Err(StoreError::Write { .. })` It was stored before, or it cannot be
    /// written.
    ///
    /// @retval `Err(_)` The directory is not the one that was created, as in
    /// [`Campaign::save`].
    pub fn save_dictionary(&self, text: &str) -> Result<(), StoreError> {
        self.files.write(StoredFile::Dictionary, text.as_bytes())
    }

    /// @brief Stores an input that made the target crash or time out, or one with
    /// which a process of the target died and a new one did not.
    ///
    /// The input itself is written last. Whoever sees it finds its lineage, the
    /// diagnostics, and the inputs that the process had run before.
    ///
    /// @param finding The input and what is known about it. The first
    /// [`StoreLimits::max_diagnostics_len`] bytes of the diagnostics are kept, and
    /// the last 64 of the earlier inputs.
    /// The number of the execution is not stored.
    ///
    /// @return The name under which it is stored.
    ///
    /// @retval `Err(StoreError::InputTooLong { .. })` The input, or an earlier one,
    /// is longer than the maximum.
    ///
    /// @retval `Err(StoreError::NoParent { .. })` Its lineage is
    /// [`Lineage::Seed`].
    ///
    /// @retval `Err(StoreError::UnknownParent { .. })` Its parent is not in the
    /// queue.
    ///
    /// @retval `Err(StoreError::Lineage { .. })` Its record would not be read
    /// back with the limits of this campaign.
    ///
    /// @retval `Err(StoreError::Full)` There are no numbers left.
    ///
    /// @retval `Err(StoreError::Folder { .. })` A directory of the layout cannot
    /// be opened, or is a link now.
    ///
    /// @retval `Err(StoreError::Replaced { .. })` A directory of the layout is
    /// another one now.
    ///
    /// @retval `Err(StoreError::Write { .. })` A file cannot be written, or its
    /// name is taken.
    ///
    /// @note Whether the lineage gives these bytes is not checked here.
    /// [`OutputDirectory::rebuild`] does it.
    ///
    /// @post After a failure to write, the number is not used again, so the next
    /// finding does not meet what this one left. After the other errors nothing
    /// was written and the number is free.
    pub fn save(&mut self, finding: &Finding<'_>) -> Result<SavedInput, StoreError> {
        let next = self.next.of(finding.kind);
        let number = *next;
        let input = match finding.kind {
            FindingKind::Crashed { signal } => SavedInput::Crash { number, signal },
            FindingKind::TimedOut => SavedInput::Hang(number),
            FindingKind::NotReproduced { signal } => SavedInput::NotReproduced { number, signal },
        };
        let entries = self.queue.entry_count();
        let record = self
            .files
            .record(input, finding.input, finding.lineage, entries)?;
        for earlier in finding.earlier {
            check_length(input, earlier, self.files.output.limits().max_input_len)?;
        }
        let maximum = self.files.output.limits().max_diagnostics_len;
        let diagnostics = finding
            .diagnostics
            .get(..maximum)
            .unwrap_or(finding.diagnostics);

        *next = next.checked_add(1).ok_or(StoreError::Full)?;
        self.files
            .write(StoredFile::Diagnostics(input), diagnostics)?;
        self.files
            .write(StoredFile::Lineage(input), record.as_bytes())?;
        for (distance, earlier) in (1..=MAX_EARLIER).zip(finding.earlier.iter().rev()) {
            self.files
                .write(StoredFile::Before(input, distance), earlier)?;
        }
        self.files.write(StoredFile::Input(input), finding.input)?;
        Ok(input)
    }
}

impl FindingSink for Campaign {
    type Error = StoreError;

    /// @brief Stores a finding, as [`Campaign::save`].
    ///
    /// @param finding The finding.
    ///
    /// @return Nothing. The finding is on the disk.
    ///
    /// @retval `Err(_)` The same as [`Campaign::save`]. Files of the finding can
    /// be left, and the input is not among them, unless only the last sync
    /// failed.
    fn record(&mut self, finding: &Finding<'_>) -> Result<(), StoreError> {
        self.save(finding).map(drop)
    }
}

impl CheckpointSink for Campaign {
    /// @brief Stores where the campaign is, in `splicefuzz/checkpoint`.
    ///
    /// The new file takes the place of the old one when it is whole and on the disk, so
    /// there is always one of the two.
    ///
    /// @param memento The bytes.
    ///
    /// @return Nothing. It is on the disk.
    ///
    /// @retval `Err(_)` It cannot be written, as in [`Campaign::save`].
    fn checkpoint(&mut self, memento: &[u8]) -> Result<(), StoreError> {
        let replace = Directory::replace_file;
        self.files
            .write_with(StoredFile::Checkpoint, memento, replace)
    }
}

/// @brief Checks that an input can be read back.
///
/// @param input The input it would be.
///
/// @param bytes Its bytes.
///
/// @param maximum The maximum length.
///
/// @return Nothing.
///
/// @retval `Err(StoreError::InputTooLong { .. })` It is longer.
fn check_length(input: SavedInput, bytes: &[u8], maximum: u32) -> Result<(), StoreError> {
    if u32::try_from(bytes.len()).is_ok_and(|length| length <= maximum) {
        Ok(())
    } else {
        Err(StoreError::InputTooLong { input, maximum })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_queue_has_as_many_entries_as_numbers() {
        assert_eq!(next_entry(0).unwrap(), EntryId::new(0));
        let last = u32::MAX - 1;
        let count = usize::try_from(last).unwrap();
        assert_eq!(next_entry(count).unwrap(), EntryId::new(last));
        for full in [count + 1, usize::MAX] {
            let error = next_entry(full).unwrap_err();
            assert!(matches!(error, StoreError::Full), "{error:?}");
        }
    }

    #[test]
    fn numbers_do_not_start_again() {
        let seed = Seed {
            name: FileName::new(b"a").unwrap(),
            bytes: vec![],
        };
        let path = std::env::temp_dir().join(format!("store-full-{}", std::process::id()));
        let mut campaign = Campaign::create(&path, vec![seed], StoreLimits::default()).unwrap();
        campaign.next.hang = u32::MAX;
        let error = campaign
            .save(&Finding {
                kind: FindingKind::TimedOut,
                execution: 1,
                input: b"",
                lineage: &Lineage::Derived {
                    parent: EntryId::new(0),
                    ops: vec![],
                },
                diagnostics: b"",
                earlier: &[],
            })
            .unwrap_err();
        assert!(matches!(error, StoreError::Full), "{error:?}");
        std::fs::remove_dir_all(path).unwrap();
    }
}
