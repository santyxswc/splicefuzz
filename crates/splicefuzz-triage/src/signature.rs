/*
 * @file signature.rs
 * @brief What two crashes have in common if they are the same bug.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.7.0
 * @copyright Apache-2.0
 */

//! @brief What two crashes have in common if they are the same bug.
//!
//! The rules are in `docs/triage.md`, and the reasons in the decision record 0014.

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString as _};
use alloc::vec::Vec;
use alloc::{borrow::ToOwned as _, format};
use core::fmt;

use splicefuzz_core::Escaped;

use crate::{AccessKind, Cause, ErrorKind, Frame, Stack, UbsanKind};

mod name;
mod own;

/// @brief Most frames that a signature can have, whatever the policy says.
const MOST_FRAMES: usize = 64;

/// @brief Most bytes that are kept of a part to show it. All of it is in the hash.
const SHOWN_PART: usize = 200;

/// @brief What the hash starts with. It has another number when the rules change, so
/// that the signatures of two versions are not compared by mistake.
const RULES: &[u8] = b"splicefuzz.signature/1\n";

/// @brief How exactly a frame is told from another one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Precision {
    /// @brief By its function. Two bugs of the same kind in one function are one.
    #[default]
    Function,
    /// @brief By its function and its line. One bug that is reached at two lines is
    /// two, and an edited file gives other signatures. A frame without a line has its
    /// function.
    Line,
}

/// @brief How signatures are made: the strategy that decides which crashes are the same
/// bug.
///
/// A policy is a value, so two of them can be applied to the same crashes and compared.
/// `Display` names it.
///
/// @example
///
/// ```
/// use splicefuzz_triage::{Precision, SignaturePolicy};
///
/// let policy = SignaturePolicy { frames: 5, ..SignaturePolicy::default() };
/// assert_eq!(policy.to_string(), "5-functions");
/// assert_eq!(SignaturePolicy::default().to_string(), "3-functions");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SignaturePolicy {
    /// @brief How many frames of the program take part. With 0 only the kind of error
    /// does. More than 64 are 64.
    pub frames: usize,
    /// @brief How a frame is told from another one.
    pub precision: Precision,
}

impl Default for SignaturePolicy {
    /// @brief Three frames by their function.
    ///
    /// One is not enough: a helper that copies bytes is where the errors of all its
    /// callers show. With many, each way to reach a bug is another bug. Three is what
    /// ClusterFuzz takes, and the usual numbers are 3 to 5 (G. Klees and others,
    /// "Evaluating Fuzz Testing", 2018). It was not measured here yet.
    ///
    /// @return The policy.
    fn default() -> Self {
        Self {
            frames: 3,
            precision: Precision::Function,
        }
    }
}

impl fmt::Display for SignaturePolicy {
    /// @brief Writes a name for tables.
    ///
    /// @param f Destination.
    ///
    /// @return The result of writing.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let what = match self.precision {
            Precision::Function => "functions",
            Precision::Line => "lines",
        };
        write!(f, "{}-{what}", self.frames)
    }
}

/// @brief What two crashes have in common if they are the same bug: the kind of error,
/// and the first frames of the program in the stack of the error.
///
/// `Display` writes 16 hexadecimal digits, which are safe as a part of a file name. Two
/// signatures are equal if all their parts are, and not only the digits.
///
/// All its text is printable ASCII, also what comes from the target.
///
/// **It can be wrong in both ways.** Two bugs with the same kind in the same functions
/// have one signature, and one bug that is reached through other functions has several.
/// A timeout only says `timeout`, so all the hangs of a target fall together. A signal
/// without a report only has its number, so all the crashes of a program without a
/// sanitizer that end with SIGSEGV do too.
///
/// @warning The target writes the report, so it chooses its signature.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Signature {
    /// @brief The hash of all the parts.
    hash: u64,
    /// @brief The kind of error, and the direction of the access.
    kind: String,
    /// @brief The frames, the inner one first.
    frames: Vec<String>,
}

impl Signature {
    /// @brief Makes a signature with a hash that is not the one of its parts.
    ///
    /// @param hash The hash.
    ///
    /// @param kind The kind of error.
    ///
    /// @return The signature, without frames.
    #[cfg(test)]
    pub(crate) fn forged(hash: u64, kind: &str) -> Self {
        Self {
            hash,
            kind: kind.into(),
            frames: Vec::new(),
        }
    }

    /// @brief Gives the kind of error, with the direction of the access if it is known.
    ///
    /// @return For example `heap-buffer-overflow write`, `signal 11` or `timeout`.
    #[must_use]
    pub fn kind(&self) -> &str {
        &self.kind
    }

    /// @brief Gives the frames that take part, to see why two crashes differ.
    ///
    /// @return The names, or modules with an offset. A long one is cut and says so. For
    /// a recursion, the functions that repeat, in the order of their names.
    #[must_use]
    pub fn frames(&self) -> &[String] {
        &self.frames
    }
}

impl fmt::Display for Signature {
    /// @brief Writes the short form.
    ///
    /// @param f Destination.
    ///
    /// @return The result of writing.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:016x}", self.hash)
    }
}

impl SignaturePolicy {
    /// @brief Makes the signature of a crash.
    ///
    /// Only the stack of the error takes part. Where a block was freed or allocated does
    /// not: one dangling pointer can be freed on several paths, and a block can come
    /// from anywhere, so they would split a bug more often than they tell two apart.
    ///
    /// @param cause What ended the run.
    ///
    /// @return The signature.
    ///
    /// @example
    ///
    /// ```
    /// use splicefuzz_core::{Signal, Verdict};
    /// use splicefuzz_triage::{Limits, SignaturePolicy, diagnose};
    ///
    /// let text = b"\
    /// /src/a.c:2:34: runtime error: division by zero
    ///     #0 0x55b8c87fc7d9 in ratio /src/a.c:2:34
    ///     #1 0x55b8c87fc81a in main /src/a.c:9:5
    ///     #2 0x7f8f2b180d64 in __libc_start_main (/lib/libc.so.6+0x29d64)
    /// ";
    /// let verdict = Verdict::Crashed { signal: Signal::new(6).unwrap() };
    /// let diagnosis = diagnose(verdict, text, &Limits::default());
    /// let signature = SignaturePolicy::default().sign(diagnosis.cause().unwrap());
    /// assert_eq!(signature.kind(), "divide-by-zero");
    /// assert_eq!(signature.frames(), ["ratio", "main"]);
    /// assert_eq!(signature.to_string().len(), 16);
    /// ```
    #[must_use]
    pub fn sign(&self, cause: Cause<'_>) -> Signature {
        let kind = kind(cause);
        let most = self.frames.min(MOST_FRAMES);
        let frames = match cause.error_stack() {
            None => Vec::new(),
            Some(stack) => {
                let labels = labels(stack, self.precision);
                let mut frames = if is_exhausted_stack(cause) {
                    repeated(&labels)
                } else {
                    Vec::new()
                };
                if frames.is_empty() {
                    frames = labels;
                    frames.dedup();
                }
                frames.truncate(most);
                frames
            }
        };
        let mut hash = Fnv::new();
        hash.write(RULES);
        // Every part is printable ASCII, so a line feed separates them.
        for part in [&kind].into_iter().chain(&frames) {
            hash.write(part.as_bytes());
            hash.write(b"\n");
        }
        Signature {
            hash: hash.0,
            kind: shorten(kind),
            frames: frames.into_iter().map(shorten).collect(),
        }
    }
}

/// @brief Tells whether the stack of a cause repeats a frame of the program.
///
/// @param stack The stack.
///
/// @return Whether some function calls itself, directly or not.
pub fn is_recursive(stack: &Stack) -> bool {
    !repeated(&labels(stack, Precision::Function)).is_empty()
}

/// @brief Finds the frames of the program in a stack.
///
/// @param stack The stack.
///
/// @return The frames, the inner one first, up to the harness.
pub fn own_frames(stack: &Stack) -> impl Iterator<Item = (&Frame, Option<Vec<u8>>)> {
    let mut ended = false;
    stack
        .frames
        .iter()
        .map(|frame| {
            let name = frame.function.as_ref();
            (frame, name.map(|name| name::normalize(name.as_bytes())))
        })
        .take_while(move |(_, name)| {
            let goes_on = !ended;
            ended = name.as_deref() == Some(own::HARNESS);
            goes_on
        })
        .filter(|(frame, name)| own::is_own(frame, name.as_deref()))
}

/// @brief Gives a text to each frame of the program.
///
/// @param stack The stack.
///
/// @param precision How exact it is.
///
/// @return The texts, in printable ASCII, the inner frame first.
fn labels(stack: &Stack, precision: Precision) -> Vec<String> {
    let mut labels = Vec::new();
    for (frame, name) in own_frames(stack) {
        if let Some(name) = name {
            let mut label = Escaped::new(&name).to_string();
            if let Some(source) = &frame.source
                && precision == Precision::Line
                && source.line > 0
            {
                label.push(':');
                label.push_str(&source.line.to_string());
            }
            labels.push(label);
        } else if let (Some(module), Some(offset)) = (&frame.module, frame.module_offset) {
            let file = Escaped::new(own::base(module.as_bytes()));
            labels.push(format!("{file}+{offset:#x}"));
        } else if labels.is_empty() {
            // The program was somewhere without code. The address changes from one run
            // to the next, and that it happened does not. Further down such a frame
            // only says that the stack is damaged.
            labels.push("?".to_owned());
        }
    }
    labels
}

/// @brief Finds the frames that are there more than once.
///
/// At which one of the functions of a recursion the stack ends depends on the input,
/// and so does the one that it called last. Which functions repeat does not.
///
/// @param labels The texts of the frames.
///
/// @return Each one once, in alphabetical order.
fn repeated(labels: &[String]) -> Vec<String> {
    let mut seen = BTreeMap::<&str, bool>::new();
    for label in labels {
        seen.entry(label)
            .and_modify(|again| *again = true)
            .or_insert(false);
    }
    seen.into_iter()
        .filter(|(_, again)| *again)
        .map(|(label, _)| label.to_owned())
        .collect()
}

/// @brief Tells whether the program used all of its stack.
///
/// @param cause What ended the run.
///
/// @return Whether a sanitizer says so.
fn is_exhausted_stack(cause: Cause<'_>) -> bool {
    match cause {
        Cause::Asan(report) => report.kind == ErrorKind::StackOverflow,
        Cause::Ubsan(report) => report.kind == UbsanKind::Signal(ErrorKind::StackOverflow),
        Cause::Signal(_) | Cause::Timeout => false,
    }
}

/// @brief Writes the kind of error, with the direction of the access.
///
/// @param cause What ended the run.
///
/// @return Printable ASCII.
fn kind(cause: Cause<'_>) -> String {
    let (mut kind, access, hints) = match cause {
        Cause::Asan(report) => (report.kind.to_string(), report.access, report.hints),
        Cause::Ubsan(report) => (report.kind.to_string(), report.access, report.hints),
        Cause::Signal(signal) => return format!("signal {}", signal.number()),
        Cause::Timeout => return "timeout".to_owned(),
    };
    // The processor does not tell the direction of an access to an address that is not
    // canonical, and the runtime calls it a read.
    if let Some(access) = access.filter(|_| !hints.high_address) {
        kind.push_str(match access.kind {
            AccessKind::Read => " read",
            AccessKind::Write => " write",
        });
    }
    kind
}

/// @brief Cuts a part so that it can be shown.
///
/// @param part The part, in printable ASCII.
///
/// @return About 200 bytes of it, and how many are missing.
fn shorten(mut part: String) -> String {
    if part.len() <= SHOWN_PART {
        return part;
    }
    // Not between the characters of an escape, which has at most four.
    let mut end = 0_usize;
    let mut rest = part.as_bytes();
    while end < SHOWN_PART && !rest.is_empty() {
        let width = match rest {
            [b'\\', b'x', ..] => 4,
            [b'\\', ..] => 2,
            _ => 1,
        };
        end = end.saturating_add(width);
        rest = rest.get(width..).unwrap_or_default();
    }
    let missing = part.len().saturating_sub(end);
    if missing > 0 {
        part.truncate(end);
        // Escaping gives no single backslash before a bracket, so the target cannot
        // write this mark.
        part.push_str("\\[");
        part.push_str(&missing.to_string());
        part.push_str(" bytes omitted]");
    }
    part
}

/// @brief The hash FNV-1a of 64 bits (G. Fowler, L. C. Noll and K.-P. Vo).
///
/// It is not made to resist somebody who looks for collisions. Nothing here needs that:
/// a target that wants two crashes to look the same writes the same report twice.
struct Fnv(u64);

impl Fnv {
    /// @brief Starts a hash.
    ///
    /// @return The hash of no bytes.
    const fn new() -> Self {
        Self(0xcbf2_9ce4_8422_2325)
    }

    /// @brief Adds bytes.
    ///
    /// @param bytes The bytes.
    fn write(&mut self, bytes: &[u8]) {
        for byte in bytes {
            self.0 = (self.0 ^ u64::from(*byte)).wrapping_mul(0x0000_0100_0000_01b3);
        }
    }
}
