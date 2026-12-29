/*
 * @file memento.rs
 * @brief A campaign as bytes: what is written down, and how it is read again.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.8.0
 * @copyright Apache-2.0
 */

//! @brief A campaign as bytes: what is written down, and how it is read again.
//!
//! The form, in which every number of the frame has 64 bits, the lowest byte first:
//!
//! ```text
//! "splicefuzz-checkpoint 1\n"
//! the lengths of the five parts
//! the parts: head, campaign, feedback, scheduler, stages
//! the hash of everything before it
//! ```
//!
//! Inside a part, a number takes 7 bits of each byte, the lowest ones first, and the
//! highest bit says that another byte follows. Bytes have their length before them. A map
//! is a list of zeros that are only counted and of other bytes that are there.
//!
//! **A memento is read as a hostile file.** Whoever gives an output directory to somebody
//! gives them one. The hash only finds accidents: who writes a false memento writes its
//! hash too. So every length is compared with what is left before it is used, and every
//! number with what it has to be below.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::fmt;
use core::time::Duration;

use splicefuzz_core::{Fnv, Signal};

use crate::{Budget, FindingCounts, FindingKind};

/// @brief How a memento of any version starts.
const START: &[u8] = b"splicefuzz-checkpoint ";

/// @brief How one of this version starts.
const MAGIC: &[u8] = b"splicefuzz-checkpoint 1\n";

/// @brief Bytes of a number of the frame.
const NUMBER: usize = 8;

/// @brief The parts, with their names in the errors.
const PARTS: [&str; 5] = ["head", "campaign", "feedback", "scheduler", "stages"];

/// @brief Why a memento is not used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum MementoError {
    /// @brief It does not start as a memento.
    NotAMemento,
    /// @brief It is of a version that this program does not know.
    UnknownVersion,
    /// @brief The lengths of its parts are not the one of the whole.
    Lengths,
    /// @brief Its hash is another one: it was cut or changed.
    Damaged,
    /// @brief A part says something that cannot be so.
    Invalid {
        /// @brief The name of the part.
        part: &'static str,
    },
    /// @brief It is about a map of another length than the one of the target.
    OtherMap {
        /// @brief Positions that the target has.
        expected: usize,
        /// @brief Positions of the memento.
        found: usize,
    },
    /// @brief The entries of the queue are not the ones that it was made with.
    OtherQueue,
    /// @brief The saved findings are not the ones that it was made with.
    OtherFindings,
}

impl fmt::Display for MementoError {
    /// @brief Writes the reason as one line.
    ///
    /// @param f Destination.
    ///
    /// @return The result of writing.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotAMemento => f.write_str("it is not a checkpoint"),
            Self::UnknownVersion => f.write_str("it is of another version of splicefuzz"),
            Self::Lengths => f.write_str("the lengths of its parts do not add up"),
            Self::Damaged => f.write_str("it was damaged: its hash is another one"),
            Self::Invalid { part } => write!(f, "its part `{part}` says something impossible"),
            Self::OtherMap { expected, found } => write!(
                f,
                "it is about {found} positions of coverage, and the target has {expected}"
            ),
            Self::OtherQueue => {
                f.write_str("the queue does not have the entries that it was made with")
            }
            Self::OtherFindings => {
                f.write_str("the saved findings are not the ones that it was made with")
            }
        }
    }
}

impl core::error::Error for MementoError {}

/// @brief Writes one part of a memento.
///
/// @example
///
/// ```
/// use splicefuzz_engine::{Reader, Writer};
///
/// let mut writer = Writer::default();
/// writer.number(300);
/// writer.map(&[0, 0, 7, 0]);
/// let bytes = writer.into_bytes();
/// let mut reader = Reader::new(&bytes, "example");
/// assert_eq!(reader.number()?, 300);
/// assert_eq!(reader.map(4)?, [0, 0, 7, 0]);
/// reader.end()?;
/// # Ok::<(), splicefuzz_engine::MementoError>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Writer {
    /// @brief What was written.
    bytes: Vec<u8>,
}

impl Writer {
    /// @brief Gives what was written.
    ///
    /// @return The bytes.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }

    /// @brief Writes a number. A small one takes one byte.
    ///
    /// @param number The number.
    pub fn number(&mut self, number: u64) {
        let mut left = number;
        loop {
            let [low, ..] = left.to_le_bytes();
            left >>= 7;
            if left == 0 {
                self.bytes.push(low & 0x7f);
                return;
            }
            self.bytes.push(low | 0x80);
        }
    }

    /// @brief Writes a number of the size of this machine.
    ///
    /// @param number The number.
    pub fn size(&mut self, number: usize) {
        self.number(u64::try_from(number).unwrap_or(u64::MAX));
    }

    /// @brief Writes whether something is so.
    ///
    /// @param is_so Whether it is.
    pub fn flag(&mut self, is_so: bool) {
        self.bytes.push(u8::from(is_so));
    }

    /// @brief Writes a number that may not be there.
    ///
    /// @param number The number.
    pub fn option(&mut self, number: Option<u64>) {
        self.flag(number.is_some());
        if let Some(number) = number {
            self.number(number);
        }
    }

    /// @brief Writes a time, in nanoseconds.
    ///
    /// @param time The time. More than 584 years become 584.
    pub fn time(&mut self, time: Duration) {
        self.number(u64::try_from(time.as_nanos()).unwrap_or(u64::MAX));
    }

    /// @brief Writes bytes, after their length.
    ///
    /// @param bytes The bytes.
    pub fn bytes(&mut self, bytes: &[u8]) {
        self.size(bytes.len());
        self.bytes.extend_from_slice(bytes);
    }

    /// @brief Writes bytes that are mostly zeros. Their number is not written.
    ///
    /// @param map The bytes.
    pub fn map(&mut self, map: &[u8]) {
        let mut rest = map;
        while !rest.is_empty() {
            let zeros = rest.iter().take_while(|byte| **byte == 0).count();
            rest = rest.get(zeros..).unwrap_or_default();
            let others = rest.iter().take_while(|byte| **byte != 0).count();
            let (some, after) = rest.split_at_checked(others).unwrap_or_default();
            self.size(zeros);
            self.bytes(some);
            rest = after;
        }
    }
}

/// @brief Reads one part of a memento. Everything in it can be false.
#[derive(Debug, Clone)]
pub struct Reader<'a> {
    /// @brief What was not read yet.
    rest: &'a [u8],
    /// @brief The name of the part, for the errors.
    part: &'static str,
}

impl<'a> Reader<'a> {
    /// @brief Starts to read.
    ///
    /// @param bytes The part.
    ///
    /// @param part Its name in the errors.
    ///
    /// @return The reader.
    #[must_use]
    pub const fn new(bytes: &'a [u8], part: &'static str) -> Self {
        Self { rest: bytes, part }
    }

    /// @brief Says that the part has something that cannot be so.
    ///
    /// @return The error.
    #[must_use]
    pub const fn invalid(&self) -> MementoError {
        MementoError::Invalid { part: self.part }
    }

    /// @brief Refuses the part unless something is so.
    ///
    /// @param is_so What has to be so.
    ///
    /// @return Nothing.
    ///
    /// @retval `Err(MementoError::Invalid { .. })` It is not.
    pub const fn require(&self, is_so: bool) -> Result<(), MementoError> {
        if is_so { Ok(()) } else { Err(self.invalid()) }
    }

    /// @brief Takes bytes.
    ///
    /// @param len How many.
    ///
    /// @return They.
    ///
    /// @retval `Err(MementoError::Invalid { .. })` There are fewer.
    fn take(&mut self, len: usize) -> Result<&'a [u8], MementoError> {
        let (taken, rest) = self
            .rest
            .split_at_checked(len)
            .ok_or_else(|| self.invalid())?;
        self.rest = rest;
        Ok(taken)
    }

    /// @brief Reads a number.
    ///
    /// @return The number.
    ///
    /// @retval `Err(MementoError::Invalid { .. })` It does not end, does not fit, or is
    /// longer than [`Writer::number`] writes it.
    pub fn number(&mut self) -> Result<u64, MementoError> {
        let mut number: u64 = 0;
        for shift in (0..u64::BITS).step_by(7) {
            let [byte] = *self.take(1)? else {
                return Err(self.invalid());
            };
            let bits = u64::from(byte & 0x7f);
            let placed = bits.wrapping_shl(shift);
            // The last byte has room for a single bit, and only the first can be zero.
            self.require(placed.wrapping_shr(shift) == bits && (byte != 0 || shift == 0))?;
            number |= placed;
            if byte < 0x80 {
                return Ok(number);
            }
        }
        Err(self.invalid())
    }

    /// @brief Reads a number that fits in another type.
    ///
    /// @return The number.
    ///
    /// @retval `Err(MementoError::Invalid { .. })` It does not fit, or as
    /// [`Reader::number`].
    pub fn small<N: TryFrom<u64>>(&mut self) -> Result<N, MementoError> {
        let number = self.number()?;
        N::try_from(number).map_err(|_| self.invalid())
    }

    /// @brief Reads a number that is not above another one.
    ///
    /// @param maximum The largest one that is accepted.
    ///
    /// @return The number.
    ///
    /// @retval `Err(MementoError::Invalid { .. })` It is above, or as [`Reader::number`].
    pub fn at_most(&mut self, maximum: usize) -> Result<usize, MementoError> {
        let number = self.small()?;
        self.require(number <= maximum)?;
        Ok(number)
    }

    /// @brief Reads how many elements follow, each of which takes at least one byte.
    ///
    /// @return The number, which is not above the bytes that are left. So it can decide how
    /// much memory is reserved.
    ///
    /// @retval `Err(MementoError::Invalid { .. })` There cannot be so many.
    pub fn count(&mut self) -> Result<usize, MementoError> {
        let number = self.small()?;
        self.require(number <= self.rest.len())?;
        Ok(number)
    }

    /// @brief Reads whether something is so.
    ///
    /// @return Whether it is.
    ///
    /// @retval `Err(MementoError::Invalid { .. })` It is neither.
    pub fn flag(&mut self) -> Result<bool, MementoError> {
        match self.take(1)? {
            [0] => Ok(false),
            [1] => Ok(true),
            _ => Err(self.invalid()),
        }
    }

    /// @brief Reads a number that may not be there.
    ///
    /// @return The number.
    ///
    /// @retval `Err(MementoError::Invalid { .. })` As the other functions.
    pub fn option(&mut self) -> Result<Option<u64>, MementoError> {
        if self.flag()? {
            self.number().map(Some)
        } else {
            Ok(None)
        }
    }

    /// @brief Reads a time.
    ///
    /// @return The time.
    ///
    /// @retval `Err(MementoError::Invalid { .. })` As [`Reader::number`].
    pub fn time(&mut self) -> Result<Duration, MementoError> {
        self.number().map(Duration::from_nanos)
    }

    /// @brief Reads bytes.
    ///
    /// @return They.
    ///
    /// @retval `Err(MementoError::Invalid { .. })` There are fewer than it says.
    pub fn bytes(&mut self) -> Result<&'a [u8], MementoError> {
        let len = self.count()?;
        self.take(len)
    }

    /// @brief Reads what [`Writer::map`] wrote.
    ///
    /// @param len How many bytes there are, which the caller knows from somewhere else.
    ///
    /// @return The bytes.
    ///
    /// @retval `Err(MementoError::Invalid { .. })` There are more, or fewer.
    pub fn map(&mut self, len: usize) -> Result<Vec<u8>, MementoError> {
        let mut map = Vec::with_capacity(len);
        while map.len() < len {
            let before = map.len();
            let zeros = self.at_most(len.saturating_sub(before))?;
            map.resize(before.saturating_add(zeros), 0);
            let others = self.bytes()?;
            self.require(others.len() <= len.saturating_sub(map.len()))?;
            map.extend_from_slice(others);
            self.require(map.len() > before)?;
        }
        Ok(map)
    }

    /// @brief Ends the part.
    ///
    /// @return Nothing.
    ///
    /// @retval `Err(MementoError::Invalid { .. })` Something is left.
    pub const fn end(&self) -> Result<(), MementoError> {
        self.require(self.rest.is_empty())
    }
}

/// @brief What is expected when a part is restored, besides its bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Expected {
    /// @brief Positions of the map. The target says it.
    pub map_len: usize,
    /// @brief How many entries can be chosen.
    pub parents: usize,
}

/// @brief A port that a campaign can write down and make again.
///
/// It says all that the calls so far changed in it, if that decides something later. What
/// it was made with is not part of it.
pub trait Resumable {
    /// @brief Writes the state.
    ///
    /// @param to Where it goes.
    fn save(&self, to: &mut Writer);

    /// @brief Takes a state.
    ///
    /// @param from What [`Resumable::save`] wrote, or anything else.
    ///
    /// @param expected What the state has to agree with.
    ///
    /// @return Nothing.
    ///
    /// @retval `Err(_)` It cannot be the state of this value. The value is then not used
    /// any more.
    ///
    /// @pre The value was made with the same configuration as the one that wrote it, and
    /// nothing was done with it.
    ///
    /// @post From here on it does the same as the one that wrote the state.
    fn restore(&mut self, from: &mut Reader<'_>, expected: &Expected) -> Result<(), MementoError>;
}

/// @brief What a campaign is about, in numbers that whoever puts it together chose.
///
/// The engine keeps them and does not know what they are of.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Subject {
    /// @brief Bytes of the program under test.
    pub program_len: u64,
    /// @brief A hash of the program.
    pub program: u64,
    /// @brief A hash of the text with everything else that decides the campaign.
    pub parameters: u64,
}

/// @brief What can be expected of a memento before any port exists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Head {
    /// @brief What the campaign is about.
    pub(crate) subject: Subject,
    /// @brief How many times it was resumed.
    pub(crate) resumes: u32,
    /// @brief When it was to end.
    pub(crate) budget: Budget,
    /// @brief Executions so far.
    pub(crate) executions: u64,
    /// @brief How long it took so far.
    pub(crate) elapsed: Duration,
    /// @brief Positions of the map.
    pub(crate) map_len: usize,
    /// @brief Entries that the campaign started with.
    pub(crate) seeds: u32,
    /// @brief Entries of the queue.
    pub(crate) entries: u32,
    /// @brief The findings of each kind.
    pub(crate) findings: BTreeMap<FindingKind, FindingCounts>,
    /// @brief Bytes of the log.
    pub(crate) log_len: u64,
}

impl Head {
    /// @brief Writes the part.
    ///
    /// @return Its bytes.
    fn encode(&self) -> Vec<u8> {
        let mut to = Writer::default();
        let Subject {
            program_len,
            program,
            parameters,
        } = self.subject;
        for number in [program_len, program, parameters, self.resumes.into()] {
            to.number(number);
        }
        match self.budget {
            Budget::Executions(executions) => {
                to.flag(false);
                to.number(executions);
            }
            Budget::Duration(time) => {
                to.flag(true);
                to.time(time);
            }
        }
        to.number(self.executions);
        to.time(self.elapsed);
        to.size(self.map_len);
        to.number(self.seeds.into());
        to.number(self.entries.into());
        to.number(self.log_len);
        to.size(self.findings.len());
        for (kind, counts) in &self.findings {
            write_kind(&mut to, *kind);
            for count in [
                counts.recorded,
                counts.duplicates,
                counts.over_limit,
                counts.known_trace,
            ] {
                to.number(count);
            }
        }
        to.into_bytes()
    }

    /// @brief Reads the part.
    ///
    /// @param from Its bytes.
    ///
    /// @return It.
    ///
    /// @retval `Err(MementoError::Invalid { .. })` It is not one.
    fn decode(mut from: Reader<'_>) -> Result<Self, MementoError> {
        let subject = Subject {
            program_len: from.number()?,
            program: from.number()?,
            parameters: from.number()?,
        };
        let resumes = from.small()?;
        let budget = if from.flag()? {
            Budget::Duration(from.time()?)
        } else {
            Budget::Executions(from.number()?)
        };
        let executions = from.number()?;
        let elapsed = from.time()?;
        let map_len = from.small()?;
        let seeds = from.small()?;
        let entries = from.small()?;
        from.require(0 < seeds && seeds <= entries)?;
        let log_len = from.number()?;
        let mut findings = BTreeMap::new();
        for _ in 0..from.count()? {
            let kind = read_kind(&mut from)?;
            let counts = FindingCounts {
                recorded: from.number()?,
                duplicates: from.number()?,
                over_limit: from.number()?,
                known_trace: from.number()?,
            };
            from.require(
                findings
                    .last_key_value()
                    .is_none_or(|(last, _)| *last < kind),
            )?;
            findings.insert(kind, counts);
        }
        from.end()?;
        Ok(Self {
            subject,
            resumes,
            budget,
            executions,
            elapsed,
            map_len,
            seeds,
            entries,
            findings,
            log_len,
        })
    }
}

/// @brief Writes a list of numbers that are mostly zero. Its length is not written.
///
/// @param to Where they go: each number that is not zero, with how many zeros are before
/// it, and before all of them how many there are.
///
/// @param numbers The numbers.
pub(crate) fn write_sparse(to: &mut Writer, numbers: &[u32]) {
    to.size(numbers.iter().filter(|number| **number != 0).count());
    let mut zeros: usize = 0;
    for number in numbers {
        if *number == 0 {
            zeros = zeros.saturating_add(1);
        } else {
            to.size(zeros);
            to.number((*number).into());
            zeros = 0;
        }
    }
}

/// @brief Reads what [`write_sparse`] wrote.
///
/// @param from Where it is.
///
/// @param\[in,out\] numbers Zeros, as many as there have to be. Receives the others.
///
/// @return Nothing.
///
/// @retval `Err(MementoError::Invalid { .. })` There are more, or one that is written is
/// zero.
pub(crate) fn read_sparse(from: &mut Reader<'_>, numbers: &mut [u32]) -> Result<(), MementoError> {
    let mut places = numbers.iter_mut();
    for _ in 0..from.count()? {
        let place = from.small().map(|zeros| places.nth(zeros))?;
        let place = place.ok_or_else(|| from.invalid())?;
        *place = from.small()?;
        from.require(*place != 0)?;
    }
    Ok(())
}

/// @brief Writes a kind of finding.
///
/// @param to Where it goes.
///
/// @param kind The kind.
pub(crate) fn write_kind(to: &mut Writer, kind: FindingKind) {
    let (tag, signal) = match kind {
        FindingKind::Crashed { signal } => (0, Some(signal)),
        FindingKind::TimedOut => (1, None),
        FindingKind::NotReproduced { signal } => (2, Some(signal)),
    };
    to.number(tag);
    if let Some(signal) = signal {
        to.number(signal.number().into());
    }
}

/// @brief Reads a kind of finding.
///
/// @param from Where it is.
///
/// @return The kind.
///
/// @retval `Err(MementoError::Invalid { .. })` There is no such kind, or no such signal.
pub(crate) fn read_kind(from: &mut Reader<'_>) -> Result<FindingKind, MementoError> {
    let tag = from.number()?;
    if tag == 1 {
        return Ok(FindingKind::TimedOut);
    }
    let signal = Signal::new(from.small()?).ok_or_else(|| from.invalid())?;
    match tag {
        0 => Ok(FindingKind::Crashed { signal }),
        2 => Ok(FindingKind::NotReproduced { signal }),
        _ => Err(from.invalid()),
    }
}

/// @brief All that the next execution of a campaign depends on.
///
/// Only the engine makes one, with [`resumable`](crate::resumable()), and only the
/// engine can go on from it, with [`Restored::new`](crate::Restored::new) and
/// [`resume`](crate::resume()). Whoever stores it sees bytes.
///
/// What it says of files is only how many there were. It names no program, no path and no
/// place to write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Memento {
    /// @brief What is needed first.
    pub(crate) head: Head,
    /// @brief The campaign itself.
    pub(crate) campaign: Vec<u8>,
    /// @brief The feedback.
    pub(crate) feedback: Vec<u8>,
    /// @brief The scheduler.
    pub(crate) scheduler: Vec<u8>,
    /// @brief The stages.
    pub(crate) stages: Vec<u8>,
}

impl Memento {
    /// @brief Writes it.
    ///
    /// @return The bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let head = self.head.encode();
        let parts = [
            &head,
            &self.campaign,
            &self.feedback,
            &self.scheduler,
            &self.stages,
        ];
        let mut bytes = MAGIC.to_vec();
        for part in parts {
            let len = u64::try_from(part.len()).unwrap_or(u64::MAX);
            bytes.extend_from_slice(&len.to_le_bytes());
        }
        for part in parts {
            bytes.extend_from_slice(part);
        }
        let hash = Fnv::of(&bytes);
        bytes.extend_from_slice(&hash.to_le_bytes());
        bytes
    }

    /// @brief Reads the frame and the head. The other parts are read when there is
    /// something to compare them with, by [`Restored::new`](crate::Restored::new).
    ///
    /// @param bytes What [`Memento::encode`] gave, or anything else.
    ///
    /// @return The memento.
    ///
    /// @retval `Err(MementoError::NotAMemento)` It starts in another way.
    ///
    /// @retval `Err(MementoError::UnknownVersion)` It is of another version.
    ///
    /// @retval `Err(MementoError::Lengths)` It is longer or shorter than its parts.
    ///
    /// @retval `Err(MementoError::Damaged)` The hash is another one.
    ///
    /// @retval `Err(MementoError::Invalid { .. })` The head is impossible.
    ///
    /// @post It takes no more memory than the bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, MementoError> {
        let Some(rest) = bytes.strip_prefix(MAGIC) else {
            return Err(match bytes.strip_prefix(START) {
                Some([first, ..]) if first.is_ascii_digit() => MementoError::UnknownVersion,
                _ => MementoError::NotAMemento,
            });
        };
        let (signed, hash) = bytes
            .split_last_chunk::<NUMBER>()
            .ok_or(MementoError::Lengths)?;
        let mut lengths = [0; PARTS.len()];
        let mut parts = rest;
        for length in &mut lengths {
            let (number, after) = parts
                .split_first_chunk::<NUMBER>()
                .ok_or(MementoError::Lengths)?;
            *length =
                usize::try_from(u64::from_le_bytes(*number)).map_err(|_| MementoError::Lengths)?;
            parts = after;
        }
        let mut found = [&[][..]; PARTS.len()];
        for (part, length) in found.iter_mut().zip(lengths) {
            (*part, parts) = parts
                .split_at_checked(length)
                .ok_or(MementoError::Lengths)?;
        }
        if parts.len() != NUMBER {
            return Err(MementoError::Lengths);
        }
        if Fnv::of(signed) != u64::from_le_bytes(*hash) {
            return Err(MementoError::Damaged);
        }
        let [head, campaign, feedback, scheduler, stages] = found;
        let [name, ..] = PARTS;
        Ok(Self {
            head: Head::decode(Reader::new(head, name))?,
            campaign: campaign.to_vec(),
            feedback: feedback.to_vec(),
            scheduler: scheduler.to_vec(),
            stages: stages.to_vec(),
        })
    }

    /// @brief Starts to read each part after the head.
    ///
    /// @return A reader for the campaign, the feedback, the scheduler and the stages.
    pub(crate) fn readers(&self) -> [Reader<'_>; 4] {
        let [_, campaign, feedback, scheduler, stages] = PARTS;
        [
            Reader::new(&self.campaign, campaign),
            Reader::new(&self.feedback, feedback),
            Reader::new(&self.scheduler, scheduler),
            Reader::new(&self.stages, stages),
        ]
    }

    /// @brief Gives what the campaign is about.
    ///
    /// @return What [`Checkpoints::subject`](crate::Checkpoints::subject) was.
    #[must_use]
    pub const fn subject(&self) -> Subject {
        self.head.subject
    }

    /// @brief Gives the budget that the campaign had.
    ///
    /// @return The budget, for all of the campaign and not for what is left.
    #[must_use]
    pub const fn budget(&self) -> Budget {
        self.head.budget
    }

    /// @brief Gives the number of the last execution.
    ///
    /// @return How many there were.
    #[must_use]
    pub const fn executions(&self) -> u64 {
        self.head.executions
    }

    /// @brief Says how many entries the queue had, the seeds among them.
    ///
    /// @return How many.
    #[must_use]
    pub const fn entries(&self) -> u32 {
        self.head.entries
    }

    /// @brief Says how many seeds the campaign had.
    ///
    /// @return How many. They are the first entries.
    #[must_use]
    pub const fn seeds(&self) -> u32 {
        self.head.seeds
    }

    /// @brief Says how many findings of each kind there were.
    ///
    /// @return The counts. Those that were recorded are the ones that were saved.
    #[must_use]
    pub const fn findings(&self) -> &BTreeMap<FindingKind, FindingCounts> {
        &self.head.findings
    }

    /// @brief Says how long the log was.
    ///
    /// @return What [`EventSink::position`](crate::EventSink::position) gave.
    #[must_use]
    pub const fn log_len(&self) -> u64 {
        self.head.log_len
    }

    /// @brief Says how many times the campaign was resumed before.
    ///
    /// @return How many.
    #[must_use]
    pub const fn resumes(&self) -> u32 {
        self.head.resumes
    }
}
