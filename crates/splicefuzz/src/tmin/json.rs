/*
 * @file json.rs
 * @brief The serialized form of an input that was made smaller.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.7.0
 * @copyright Apache-2.0
 */

//! @brief The serialized form of an input that was made smaller.
//!
//! The names of the fields are part of the interface. What the target chose is always a
//! value, escaped, and never the name of a field.

use serde::{Serialize, Serializer};
use splicefuzz_monitor::json::Ending;

use super::{Kept, TminReport};
use crate::TminEnd;
use crate::limits::InPlace;
use crate::sandbox;
use crate::target::escaped_path;

/// @brief Name and version of the format.
const SCHEMA: &str = "splicefuzz.tmin/1";

/// @brief The whole object.
#[derive(Serialize)]
struct Document<'a> {
    /// @brief Name and version of the format.
    schema: &'static str,
    /// @brief The input.
    input: File,
    /// @brief The result.
    output: File,
    /// @brief The program.
    target: String,
    /// @brief How the input ends it.
    verdict: Ending,
    /// @brief What was kept.
    kept: What<'a>,
    /// @brief Runs of the input before the first smaller one.
    checks: u32,
    /// @brief Smaller or simpler inputs that were run.
    candidates: u64,
    /// @brief How many of them did the same.
    accepted: u64,
    /// @brief How many of them crashed or hung in another way.
    others: u64,
    /// @brief Most of them that could be run.
    budget: u64,
    /// @brief Whether nothing more can be removed or replaced alone.
    fixed_point: bool,
    /// @brief How much the target could use.
    limits: InPlace,
    /// @brief Where the target ran.
    sandbox: sandbox::InPlace,
    /// @brief Whether nothing of the target was left.
    cleanup_complete: bool,
    /// @brief Sentences for a person.
    warnings: Vec<String>,
}

/// @brief A file.
#[derive(Serialize)]
struct File {
    /// @brief Its path.
    path: String,
    /// @brief Its size in bytes.
    size: usize,
}

/// @brief What was kept.
#[derive(Serialize)]
#[serde(tag = "what", rename_all = "snake_case")]
enum What<'a> {
    /// @brief A signature.
    Signature {
        /// @brief Its 16 digits.
        signature: String,
        /// @brief How it was made.
        policy: String,
        /// @brief The kind of the error.
        kind: &'a str,
        /// @brief The frames.
        frames: &'a [String],
    },
    /// @brief The edges.
    Edges {
        /// @brief How many are reached each time.
        edges: usize,
        /// @brief How many are not, and do not count.
        unstable: usize,
    },
}

impl Serialize for TminReport {
    /// @brief Writes the object that `docs/cli.md` describes.
    ///
    /// @param serializer Destination.
    ///
    /// @return The result of writing.
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let result = &self.result;
        Document {
            schema: SCHEMA,
            input: File {
                path: escaped_path(&self.input),
                size: self.input_len,
            },
            output: File {
                path: escaped_path(&self.output),
                size: result.bytes.len(),
            },
            target: escaped_path(&self.target),
            verdict: result.verdict.into(),
            kept: match &result.kept {
                Kept::Signature { signature, policy } => What::Signature {
                    signature: signature.to_string(),
                    policy: policy.to_string(),
                    kind: signature.kind(),
                    frames: signature.frames(),
                },
                Kept::Edges(positions) => What::Edges {
                    edges: positions.always.len(),
                    unstable: positions.sometimes.len(),
                },
            },
            checks: result.checks,
            candidates: result.candidates,
            accepted: result.accepted,
            others: result.others,
            budget: self.budget,
            fixed_point: result.end == TminEnd::FixedPoint,
            limits: (&self.limits).into(),
            sandbox: (&self.sandbox).into(),
            cleanup_complete: self.cleanup_complete,
            warnings: self.warnings(),
        }
        .serialize(serializer)
    }
}
