/*
 * @file lineage.rs
 * @brief Rebuilds a saved input from its seed.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

//! @brief Rebuilds a saved input from its seed.

use std::io;
use std::os::unix::ffi::OsStrExt as _;
use std::path::Path;

use serde::{Serialize, Serializer};
use splicefuzz_os::directory::{Directory, DirectoryError, FileName, Operation};
use splicefuzz_store::{OutputDirectory, SavedInput, Step, StoreLimits};

use crate::Error;
use crate::fuzz::MAX_LEN;

/// @brief Name and version of the format.
const SCHEMA: &str = "splicefuzz.lineage/1";

/// @brief How a saved input was made.
///
/// `Serialize` writes the object that `docs/cli.md` describes, without the bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LineageReport {
    /// @brief The input.
    pub input: SavedInput,
    /// @brief Its bytes, made again from the seed. They are those of its file.
    pub bytes: Vec<u8>,
    /// @brief The steps, from the seed to the input. The first one is the seed
    /// and has no operations.
    pub chain: Vec<Step>,
}

/// @brief The whole object.
#[derive(Serialize)]
struct Document {
    /// @brief Name and version of the format.
    schema: &'static str,
    /// @brief The input, as its path inside the output directory.
    input: String,
    /// @brief Its size in bytes.
    size: usize,
    /// @brief The steps.
    steps: Vec<Stage>,
}

/// @brief A step.
#[derive(Serialize)]
struct Stage {
    /// @brief The input that it gives.
    input: String,
    /// @brief The operations, each in a line of a bounded length.
    operations: Vec<String>,
}

impl Serialize for LineageReport {
    /// @brief Writes the object that `docs/cli.md` describes.
    ///
    /// @param serializer Destination.
    ///
    /// @return The result of writing.
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let stage = |step: &Step| Stage {
            input: step.input.to_string(),
            operations: step.ops.iter().map(|op| op.shown().to_string()).collect(),
        };
        Document {
            schema: SCHEMA,
            input: self.input.to_string(),
            size: self.bytes.len(),
            steps: self.chain.iter().map(stage).collect(),
        }
        .serialize(serializer)
    }
}

/// @brief Rebuilds an input that a campaign saved, and checks that it is the
/// stored one. It runs nothing.
///
/// The maximum length that the campaign had is not needed. It only says when an
/// insertion is refused, and none of the stored ones was, so a larger limit
/// gives the same bytes. The limit here is [`MAX_LEN`], the largest one that a
/// campaign can have.
///
/// @param path The input, such as `out/crashes/id:000000,sig:06`. The output
/// directory is found from it.
///
/// @return The steps from the seed, and the bytes.
///
/// @retval `Err(Error::NotSaved(_))` The path does not have that form, there is
/// no such input, or it is not in the output directory of a campaign.
///
/// @retval `Err(Error::Rebuild { .. })` The input, its lineage or something that
/// it comes from was changed or is missing. The source names it.
///
/// @note The seed is taken from the queue as it is. Nothing tells whether
/// somebody changed it together with everything that was made from it.
pub fn lineage(path: &Path) -> Result<LineageReport, Error> {
    let limits = StoreLimits {
        max_input_len: MAX_LEN,
        ..StoreLimits::default()
    };
    let (output, input) = OutputDirectory::resolve(path, limits).map_err(Error::NotSaved)?;
    // Asked first, so that a path that leads nowhere is not taken for a
    // directory that contradicts itself.
    output
        .input(input, &mut Vec::new())
        .map_err(Error::NotSaved)?;
    let rebuilt = output
        .rebuild(input)
        .map_err(|source| Error::Rebuild { input, source })?;
    Ok(LineageReport {
        input,
        bytes: rebuilt.bytes,
        chain: rebuilt.chain,
    })
}

/// @brief Writes a file that does not exist yet.
///
/// It appears with all of its contents or not at all, and only this user can
/// read it, because an input can show a bug that is not fixed yet.
///
/// @param path The file. The directory it is in must exist.
///
/// @param contents Its contents.
///
/// @return Nothing.
///
/// @retval `Err(Error::NewFile { .. })` Something has that name, also a link,
/// or it cannot be written. Nothing is overwritten.
pub fn save_new(path: &Path, contents: &[u8]) -> Result<(), Error> {
    let failed = |operation| move |source| DirectoryError::System { operation, source };
    let write = || {
        // A path without a last name is a directory: the root, or one that
        // ends in dots.
        let name = path.file_name().ok_or(DirectoryError::Exists)?;
        let name = FileName::new(name.as_bytes())
            .map_err(|error| failed(Operation::CreateFile)(io::Error::other(error)))?;
        let parent = match path.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent,
            _ => Path::new("."),
        };
        // The links on the way are the ones of the user, and are followed.
        let parent = parent
            .canonicalize()
            .map_err(failed(Operation::OpenDirectory))?;
        Directory::open(&parent)?.create_file(&name, contents)
    };
    write().map_err(|source| Error::NewFile {
        path: path.to_owned(),
        source,
    })
}
