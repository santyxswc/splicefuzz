/*
 * @file table.rs
 * @brief What the target of the contract does with each input.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

//! @brief What the target of the contract does with each input.
//!
//! The letters are explained in `testing/programs/contract.c`, which does what
//! this table says.

use splicefuzz_core::{Resource, Signal, Verdict};

use crate::{Limits, Point};

/// @brief Exit code for an input that is not in the table of the target.
pub const UNKNOWN: u8 = 97;

/// @brief The target writes its diagnostics in blocks of this size, so an
/// executor that is full has lost less than one of them.
pub(crate) const BLOCK: usize = 4096;

/// @brief What the target writes when it has prepared everything and is about to
/// hang, or to leave its child alone.
const READY: &[u8] = b"ready\n";

/// @brief One input and everything that an executor has to say about it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    /// @brief The point of the contract that it is about.
    pub point: Point,
    /// @brief What the target does.
    pub name: String,
    /// @brief The input.
    pub input: Vec<u8>,
    /// @brief How the execution ends.
    pub verdict: Verdict,
    /// @brief What the target writes to its standard error, without any limit.
    pub diagnostics: Vec<u8>,
    /// @brief Whether it only means something if the target is a process.
    pub needs_process: bool,
}

impl Row {
    /// @brief Creates a row about a target that writes nothing and need not be a
    /// process.
    ///
    /// @param point The point of the contract.
    ///
    /// @param name What the target does.
    ///
    /// @param input The input.
    ///
    /// @param verdict How it ends.
    ///
    /// @return The row.
    fn new(
        point: Point,
        name: impl Into<String>,
        input: impl Into<Vec<u8>>,
        verdict: Verdict,
    ) -> Self {
        Self {
            point,
            name: name.into(),
            input: input.into(),
            verdict,
            diagnostics: Vec::new(),
            needs_process: false,
        }
    }

    /// @brief Says what the target writes.
    ///
    /// @param diagnostics The bytes.
    ///
    /// @return The row.
    fn writing(mut self, diagnostics: impl Into<Vec<u8>>) -> Self {
        self.diagnostics = diagnostics.into();
        self
    }

    /// @brief Marks the row as one that needs a process.
    ///
    /// @return The row.
    fn with_process(mut self) -> Self {
        self.needs_process = true;
        self
    }
}

/// @brief Gives the whole table.
///
/// @param limits The limits of the executor. The longest input and the longest
/// text depend on them.
///
/// @return The rows. No two have the same input.
///
/// # Panics
///
/// The limits do not leave room for an input that asks for more diagnostics than
/// are kept.
#[must_use]
pub fn table(limits: &Limits) -> Vec<Row> {
    let mut rows: Vec<Row> = [0, 1, 134, 139, 255].map(exits).into();
    rows.extend([6, 9, 11, 15, 64].map(raises));
    rows.extend([
        Row::new(Point::Verdicts, "calls abort", "A", crashed(6)),
        Row::new(
            Point::Verdicts,
            "writes through a bad pointer",
            "P",
            crashed(11),
        )
        .with_process(),
        Row::new(
            Point::Verdicts,
            "gets an unknown input",
            "?",
            completed(UNKNOWN),
        ),
        Row::new(
            Point::Verdicts,
            "gets half an input",
            "E",
            completed(UNKNOWN),
        ),
    ]);
    if limits.file_size.is_some() {
        rows.extend([fills(), exceeds()]);
    }
    rows.extend([0, 1, 2, 4096, limits.input].map(sums));
    rows.extend([
        hangs(),
        Row {
            name: "hangs and ignores SIGTERM".into(),
            input: b"T".into(),
            ..hangs()
        }
        .with_process(),
        writes_text(),
        writes_bytes(),
        writes_nothing(),
        reports(),
        floods(limits),
        tampers(),
    ]);
    for (how, child) in [('p', "a child"), ('s', "a child in its own session")] {
        for (end, name, verdict) in [
            ('e', "exits", completed(0)),
            ('c', "aborts", crashed(6)),
            ('h', "hangs", Verdict::TimedOut),
        ] {
            rows.push(
                Row::new(
                    Point::Cleanup,
                    format!("leaves {child} and {name}"),
                    format!("D{how}{end}"),
                    verdict,
                )
                .writing(READY)
                .with_process(),
            );
        }
    }
    rows
}

/// @brief The target exits with a code.
///
/// @param code The code. Some are what a shell shows for a signal.
///
/// @return The row.
pub(crate) fn exits(code: u8) -> Row {
    let name = format!("exits with {code}");
    Row::new(Point::Verdicts, name, [b'E', code], completed(code))
}

/// @brief The target ends by a signal that it raises.
///
/// @param signal The number. SIGKILL is also what an executor sends at the
/// deadline, and here it is a crash.
///
/// @return The row.
pub(crate) fn raises(signal: u8) -> Row {
    let name = format!("raises signal {signal}");
    Row::new(Point::Verdicts, name, [b'S', signal], crashed(signal))
}

/// @brief The end of a target that writes more to a file than it may.
const OVER: Verdict = Verdict::LimitReached {
    resource: Resource::FileSize,
};

/// @brief The target writes to a file until it cannot.
///
/// @return The row, for an executor that limits the size of a file.
pub(crate) fn fills() -> Row {
    Row::new(Point::Verdicts, "fills a file", "F", OVER)
}

/// @brief The target sends itself the signal of that limit, which nobody can tell from
/// the one of the kernel.
///
/// @return The row, for the same executors.
fn exceeds() -> Row {
    Row::new(
        Point::Verdicts,
        "raises the signal of a limit",
        [b'S', 25],
        OVER,
    )
}

/// @brief The target says which bytes it received.
///
/// @param length Length of the input.
///
/// @return The row. The input has every byte value if it is long enough, and
/// the second one is a zero.
pub(crate) fn sums(length: usize) -> Row {
    let input = filled(b'C', length);
    let hash = input.iter().fold(2_166_136_261_u32, |hash, byte| {
        (hash ^ u32::from(*byte)).wrapping_mul(16_777_619)
    });
    let length = u32::try_from(length).expect("an input has less than 4 GiB");
    let code = (hash ^ length)
        .to_le_bytes()
        .into_iter()
        .fold(0, |code, byte| code ^ byte);
    Row::new(
        Point::Input,
        format!("sums {length} bytes"),
        input,
        completed(code),
    )
    .writing(format!("{length} {hash:08x}\n"))
}

/// @brief The target never ends.
///
/// @return The row.
pub(crate) fn hangs() -> Row {
    Row::new(Point::Deadline, "hangs", "H", Verdict::TimedOut).writing(READY)
}

/// @brief The target writes a text.
///
/// @return The row.
pub(crate) fn writes_text() -> Row {
    says("writes a text", 'W', b"first line\nsecond line\n")
}

/// @brief The target writes bytes that are not text.
///
/// @return The row. The last byte is a zero, which can be lost: see
/// [`Point::Diagnostics`].
pub(crate) fn writes_bytes() -> Row {
    says("writes bytes", 'W', b"\0\x1b[31m\xff\0\r\n\0")
}

/// @brief The target is asked to write and there is nothing to write.
///
/// @return The row.
pub(crate) fn writes_nothing() -> Row {
    says("writes nothing", 'W', b"")
}

/// @brief The target writes a text and aborts, as a sanitizer does.
///
/// @return The row.
pub(crate) fn reports() -> Row {
    Row {
        verdict: crashed(6),
        ..says("writes a report and aborts", 'R', b"a report\n")
    }
}

/// @brief The target writes more than the executor keeps.
///
/// @param limits The limits of the executor.
///
/// @return The row.
fn floods(limits: &Limits) -> Row {
    let length = limits.diagnostics + 2 * BLOCK + 1;
    assert!(
        length < limits.input,
        "{limits:?} leave no room for a flood"
    );
    says("writes more than fits", 'W', &filled(b'>', length))
}

/// @brief The target tries to change its input.
///
/// @return The row. The input is as long as the one of `sums(4096)`.
pub(crate) fn tampers() -> Row {
    Row::new(
        Point::Untouched,
        "tries to change its input",
        filled(b'M', 4096),
        completed(0),
    )
}

/// @brief The target writes the rest of its input.
///
/// @param name What the target does.
///
/// @param letter The first byte of the input.
///
/// @param text The rest.
///
/// @return The row. The target exits with 0.
fn says(name: &str, letter: char, text: &[u8]) -> Row {
    let mut input = letter.to_string().into_bytes();
    input.extend_from_slice(text);
    Row::new(Point::Diagnostics, name, input, completed(0)).writing(text)
}

/// @brief Makes an input without a short period, so that a block that is lost,
/// repeated or moved changes it.
///
/// @param first The first byte.
///
/// @param length The length.
///
/// @return The bytes. Empty if the length is zero.
fn filled(first: u8, length: usize) -> Vec<u8> {
    let rest = (0..=u32::MAX).map(|index| {
        let [a, b, c, d] = index.to_le_bytes();
        a ^ b ^ c ^ d
    });
    std::iter::once(first).chain(rest).take(length).collect()
}

/// @brief Exited with this code.
///
/// @param exit_code The code.
///
/// @return The verdict.
fn completed(exit_code: u8) -> Verdict {
    Verdict::Completed { exit_code }
}

/// @brief Ended by this signal.
///
/// @param signal The number.
///
/// @return The verdict.
fn crashed(signal: u8) -> Verdict {
    let signal = Signal::new(signal).expect("the table has signals from 1 to 64");
    Verdict::Crashed { signal }
}
