/*
 * @file json.rs
 * @brief The serialized form of a reduced corpus.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.5.0
 * @copyright Apache-2.0
 */

//! @brief The serialized form of a reduced corpus.
//!
//! The names of the fields are part of the interface. The name of a file is always a
//! value, escaped, and never the name of a field.

use serde::{Serialize, Serializer};
use splicefuzz_core::Verdict;
use splicefuzz_core::coverage::Buckets;
use splicefuzz_monitor::json::{Ending, escaped};

use super::CminReport;
use crate::fuzz::report::Guards;
use crate::limits::InPlace;
use crate::sandbox;
use crate::target::escaped_path;

/// @brief Name and version of the format.
const SCHEMA: &str = "splicefuzz.cmin/1";

/// @brief The whole object.
#[derive(Serialize)]
struct Document {
    /// @brief Name and version of the format.
    schema: &'static str,
    /// @brief The corpus.
    input: Folder,
    /// @brief The result.
    output: Folder,
    /// @brief The program.
    target: String,
    /// @brief What it said about its guards.
    guards: Guards,
    /// @brief The table of buckets.
    buckets: &'static str,
    /// @brief Positions that are reached.
    positions: usize,
    /// @brief Pairs of a position and a bucket that are reached.
    pairs: usize,
    /// @brief Runs of the target with a file.
    executions: u64,
    /// @brief The files of the result.
    kept: Vec<Kept>,
    /// @brief The files that did not complete.
    not_completed: Vec<NotCompleted>,
    /// @brief The files that do not reach the same each time.
    unstable: Vec<String>,
    /// @brief The entries that were not used.
    skipped: Vec<NotUsed>,
    /// @brief How much the target could use.
    limits: InPlace,
    /// @brief Where the target ran.
    sandbox: sandbox::InPlace,
    /// @brief Whether nothing of the target was left.
    cleanup_complete: bool,
    /// @brief Sentences for a person.
    warnings: Vec<String>,
}

/// @brief A directory of inputs.
#[derive(Serialize)]
struct Folder {
    /// @brief The directory.
    path: String,
    /// @brief How many files count.
    files: usize,
    /// @brief Their size in bytes, together.
    size: u64,
}

/// @brief A file of the result.
#[derive(Serialize)]
struct Kept {
    /// @brief Its name there.
    name: String,
    /// @brief Its name in the corpus.
    from: String,
    /// @brief Its size in bytes.
    size: usize,
}

/// @brief A file with which the target did not complete.
#[derive(Serialize)]
struct NotCompleted {
    /// @brief Its name.
    name: String,
    /// @brief How the target ended.
    verdict: Ending,
}

/// @brief An entry of the corpus that was not used.
#[derive(Serialize)]
struct NotUsed {
    /// @brief Its name.
    name: String,
    /// @brief The reason.
    reason: String,
}

impl Serialize for CminReport {
    /// @brief Writes the object that `docs/cli.md` describes.
    ///
    /// @param serializer Destination.
    ///
    /// @return The result of writing.
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let crashed = self.crashed.iter().map(|(name, signal)| NotCompleted {
            name: name.to_string(),
            verdict: Verdict::Crashed { signal: *signal }.into(),
        });
        let timed_out = self.timed_out.iter().map(|name| NotCompleted {
            name: name.to_string(),
            verdict: Verdict::TimedOut.into(),
        });
        let limited = self.limited.iter().map(|(name, resource)| NotCompleted {
            name: name.to_string(),
            verdict: (Verdict::LimitReached {
                resource: *resource,
            })
            .into(),
        });
        Document {
            schema: SCHEMA,
            input: Folder {
                path: escaped_path(&self.input),
                files: self.files,
                size: self.size,
            },
            output: Folder {
                path: escaped_path(&self.output),
                files: self.kept.len(),
                size: self.kept_size(),
            },
            target: escaped_path(&self.target),
            guards: self.guards.into(),
            buckets: match self.buckets {
                Buckets::Classic => "classic",
                Buckets::V5 => "v5",
            },
            positions: self.positions,
            pairs: self.pairs,
            executions: self.executions,
            kept: self
                .kept
                .iter()
                .map(|file| Kept {
                    name: file.name.to_string(),
                    from: file.from.to_string(),
                    size: file.size,
                })
                .collect(),
            not_completed: crashed.chain(timed_out).chain(limited).collect(),
            unstable: self.unstable.iter().map(ToString::to_string).collect(),
            skipped: self
                .skipped
                .iter()
                .map(|entry| NotUsed {
                    name: entry.name.to_string(),
                    reason: escaped(entry.reason.to_string().as_bytes()),
                })
                .collect(),
            limits: (&self.limits).into(),
            sandbox: (&self.sandbox).into(),
            cleanup_complete: self.cleanup_complete,
            warnings: self.warnings(),
        }
        .serialize(serializer)
    }
}
