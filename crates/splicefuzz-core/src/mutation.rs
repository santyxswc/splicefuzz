/*
 * @file mutation.rs
 * @brief Mutations as data, and the only code that says what they do.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

//! @brief Mutations as data, and the only code that says what they do.
//!
//! A [`MutationOp`] carries everything it needs, so applying it takes no random
//! generator. A mutator draws an operation and calls [`apply`]. Whoever rebuilds
//! an input later calls [`apply_all`] with the operations that were stored, and
//! gets the same bytes because it is the same code.
//!
//! @example
//!
//! ```
//! use splicefuzz_core::mutation::{MutationOp, apply_all};
//!
//! let ops = [
//!     MutationOp::SetByte { offset: 0, value: b'J' },
//!     MutationOp::InsertRun { offset: 5, len: 3.try_into()?, value: b'!' },
//! ];
//! let mut input = b"hello".to_vec();
//! apply_all(&mut input, &ops, 16)?;
//! assert_eq!(input, b"Jello!!!");
//! # Ok::<(), Box<dyn core::error::Error>>(())
//! ```

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;
use core::num::{NonZeroI8, NonZeroU8, NonZeroU32};
use core::ops::Range;

/// @brief Position of a bit in a byte. 0 is the least significant.
///
/// @invariant The number is between 0 and 7.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Bit(u8);

impl Bit {
    /// @brief Accepts a position.
    ///
    /// @param number The position.
    ///
    /// @return The bit, or `None` if the number is larger than 7.
    ///
    /// @example
    ///
    /// ```
    /// use splicefuzz_core::mutation::Bit;
    ///
    /// assert_eq!(Bit::new(7).map(Bit::number), Some(7));
    /// assert_eq!(Bit::new(8), None);
    /// ```
    #[must_use]
    pub const fn new(number: u8) -> Option<Self> {
        if number < 8 { Some(Self(number)) } else { None }
    }

    /// @brief Gives the position.
    ///
    /// @return A number between 0 and 7.
    #[must_use]
    pub const fn number(self) -> u8 {
        self.0
    }
}

/// @brief How an integer lies in the input: its width and the order of its
/// bytes.
///
/// They are one value because an integer of one byte has no order. With two
/// values, the same operation could be written in two ways.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IntegerLayout {
    /// @brief One byte.
    U8,
    /// @brief Two bytes, the least significant first.
    U16Le,
    /// @brief Two bytes, the most significant first.
    U16Be,
    /// @brief Four bytes, the least significant first.
    U32Le,
    /// @brief Four bytes, the most significant first.
    U32Be,
    /// @brief Eight bytes, the least significant first.
    U64Le,
    /// @brief Eight bytes, the most significant first.
    U64Be,
}

impl IntegerLayout {
    /// @brief Every layout, from the narrowest to the widest.
    pub const ALL: [Self; 7] = [
        Self::U8,
        Self::U16Le,
        Self::U16Be,
        Self::U32Le,
        Self::U32Be,
        Self::U64Le,
        Self::U64Be,
    ];

    /// @brief Gives the width.
    ///
    /// @return 1, 2, 4 or 8 bytes.
    #[must_use]
    pub const fn width(self) -> u32 {
        match self {
            Self::U8 => 1,
            Self::U16Le | Self::U16Be => 2,
            Self::U32Le | Self::U32Be => 4,
            Self::U64Le | Self::U64Be => 8,
        }
    }

    /// @brief Tells whether the most significant byte comes first.
    ///
    /// @return `false` for one byte.
    const fn is_big_endian(self) -> bool {
        matches!(self, Self::U16Be | Self::U32Be | Self::U64Be)
    }
}

/// @brief An integer that is written over a part of the input.
///
/// The value has the type of its width, so one that does not fit cannot be
/// expressed. A negative value is its two's complement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IntegerValue {
    /// @brief One byte.
    U8(u8),
    /// @brief Two bytes, the least significant first.
    U16Le(u16),
    /// @brief Two bytes, the most significant first.
    U16Be(u16),
    /// @brief Four bytes, the least significant first.
    U32Le(u32),
    /// @brief Four bytes, the most significant first.
    U32Be(u32),
}

/// @brief Bytes that an operation brings with it, because they do not come from
/// the input: a token of a dictionary, or the end of another input.
///
/// A clone shares the bytes and copies nothing, so a dictionary that gives the
/// same token to many operations has it once in memory.
///
/// @invariant There is at least one byte, and at most as many as a number of 32
/// bits can count.
///
/// @example
///
/// ```
/// use splicefuzz_core::mutation::CarriedBytes;
///
/// let token = CarriedBytes::new(*b"IHDR").ok_or("empty")?;
/// assert_eq!((token.as_slice(), token.len().get()), (&b"IHDR"[..], 4));
/// assert_eq!(CarriedBytes::new([]), None);
/// # Ok::<(), &str>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CarriedBytes {
    /// @brief The bytes.
    bytes: Arc<[u8]>,
    /// @brief How many there are.
    len: NonZeroU32,
}

impl CarriedBytes {
    /// @brief Takes bytes.
    ///
    /// @param bytes The bytes. A slice is copied once.
    ///
    /// @return The value, or `None` if there is no byte or more than 4294967295.
    #[must_use]
    pub fn new(bytes: impl Into<Arc<[u8]>>) -> Option<Self> {
        let bytes = bytes.into();
        let len = u32::try_from(bytes.len()).ok().and_then(NonZeroU32::new)?;
        Some(Self { bytes, len })
    }

    /// @brief Counts the bytes.
    ///
    /// @return How many there are.
    #[must_use]
    pub const fn len(&self) -> NonZeroU32 {
        self.len
    }

    /// @brief Gives the bytes.
    ///
    /// @return All of them, never empty.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.bytes
    }
}

/// @brief One change to an input, with all its parameters.
///
/// Offsets and lengths have 32 bits on every platform, because they are stored.
/// They refer to the input as it is when the operation is applied, after the
/// ones before it.
///
/// What a variant does never changes: a stored input would become another one.
/// A new kind of change is a new variant.
///
/// The last two variants carry bytes. With [`MutationOp::Delete`], which can cut
/// the end of an input, they are enough to write what comes from outside of it:
/// a token, or the end of another input.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum MutationOp {
    /// @brief Inverts one bit.
    FlipBit {
        /// @brief The byte.
        offset: u32,
        /// @brief The bit in it.
        bit: Bit,
    },
    /// @brief Inverts the bits of a byte that are set in a mask.
    XorByte {
        /// @brief The byte.
        offset: u32,
        /// @brief The mask. With 0 nothing would change.
        mask: NonZeroU8,
    },
    /// @brief Replaces one byte.
    SetByte {
        /// @brief The byte.
        offset: u32,
        /// @brief Its new value.
        value: u8,
    },
    /// @brief Adds to an integer of the input. It wraps around at the ends of
    /// its width.
    AddInteger {
        /// @brief First byte of the integer.
        offset: u32,
        /// @brief How it is read and written.
        layout: IntegerLayout,
        /// @brief What is added.
        delta: NonZeroI8,
    },
    /// @brief Writes an integer over the input.
    SetInteger {
        /// @brief First byte that is replaced.
        offset: u32,
        /// @brief The integer and how it is written.
        value: IntegerValue,
    },
    /// @brief Removes a range.
    Delete {
        /// @brief First byte that is removed.
        offset: u32,
        /// @brief How many are.
        len: NonZeroU32,
    },
    /// @brief Inserts a copy of a range of the input.
    InsertCopy {
        /// @brief Where the first new byte will be. The length of the input
        /// appends.
        offset: u32,
        /// @brief First byte that is copied, counted before the insertion.
        source: u32,
        /// @brief How many are.
        len: NonZeroU32,
    },
    /// @brief Inserts the same byte several times.
    InsertRun {
        /// @brief Where the first new byte will be. The length of the input
        /// appends.
        offset: u32,
        /// @brief How many times.
        len: NonZeroU32,
        /// @brief The byte.
        value: u8,
    },
    /// @brief Writes a copy of a range over another one.
    ///
    /// They can overlap. The copy has the bytes from before the operation.
    OverwriteCopy {
        /// @brief First byte that is replaced.
        offset: u32,
        /// @brief First byte that is copied.
        source: u32,
        /// @brief How many are.
        len: NonZeroU32,
    },
    /// @brief Writes the same byte over a range.
    OverwriteRun {
        /// @brief First byte that is replaced.
        offset: u32,
        /// @brief How many are.
        len: NonZeroU32,
        /// @brief The byte.
        value: u8,
    },
    /// @brief Inserts bytes that the operation carries.
    InsertBytes {
        /// @brief Where the first new byte will be. The length of the input
        /// appends.
        offset: u32,
        /// @brief The bytes.
        bytes: CarriedBytes,
    },
    /// @brief Writes bytes that the operation carries over a range.
    OverwriteBytes {
        /// @brief First byte that is replaced.
        offset: u32,
        /// @brief The bytes. The range is as long as they are.
        bytes: CarriedBytes,
    },
}

/// @brief Why an operation cannot be applied to an input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApplyError {
    /// @brief The operation reads or writes past the end of the input.
    OutOfBounds {
        /// @brief Where the range starts.
        offset: u32,
        /// @brief How long it is. It is 0 for the place of an insertion.
        len: u32,
        /// @brief Length of the input.
        input_len: usize,
    },
    /// @brief The input would be longer than the maximum.
    TooLong {
        /// @brief How many bytes the operation inserts.
        inserted: u32,
        /// @brief Length of the input.
        input_len: usize,
        /// @brief The maximum.
        max_len: u32,
    },
}

impl fmt::Display for ApplyError {
    /// @brief Writes the reason as one line.
    ///
    /// @param f Destination.
    ///
    /// @return The result of writing.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OutOfBounds {
                offset,
                len,
                input_len,
            } => write!(
                f,
                "{len} bytes at offset {offset} are not inside an input of {input_len} bytes"
            ),
            Self::TooLong {
                inserted,
                input_len,
                max_len,
            } => write!(
                f,
                "inserting {inserted} bytes in an input of {input_len} exceeds the maximum of {max_len}"
            ),
        }
    }
}

impl core::error::Error for ApplyError {}

/// @brief Which operation of a list cannot be applied, and why.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApplyAllError {
    /// @brief Position in the list, counted from 0.
    pub index: usize,
    /// @brief The reason.
    pub error: ApplyError,
}

impl fmt::Display for ApplyAllError {
    /// @brief Writes the position. The reason is the source of the error.
    ///
    /// @param f Destination.
    ///
    /// @return The result of writing.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "operation {} of the list was refused", self.index)
    }
}

impl core::error::Error for ApplyAllError {
    /// @brief Gives the reason.
    ///
    /// @return The error of the operation.
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        Some(&self.error)
    }
}

/// @brief Applies one operation to an input.
///
/// @param input The input, changed in place. It is reallocated only if it grows
/// beyond its capacity.
///
/// @param op The operation. It can come from a stored record: nothing about it
/// is assumed.
///
/// @param max_len Length that an insertion cannot exceed. The other operations
/// do not look at it, so they also work on an input that is already longer.
///
/// @return Nothing.
///
/// @retval `Err(ApplyError::OutOfBounds)` A range of the operation does not fit
/// in the input.
///
/// @retval `Err(ApplyError::TooLong)` The input would exceed `max_len`.
///
/// @post After an error the input is as it was.
pub fn apply(input: &mut Vec<u8>, op: &MutationOp, max_len: u32) -> Result<(), ApplyError> {
    match *op {
        MutationOp::FlipBit { offset, bit } => {
            for byte in part(input, offset, 1)? {
                *byte ^= 1_u8.rotate_left(bit.number().into());
            }
        }
        MutationOp::XorByte { offset, mask } => {
            for byte in part(input, offset, 1)? {
                *byte ^= mask.get();
            }
        }
        MutationOp::SetByte { offset, value } => part(input, offset, 1)?.fill(value),
        MutationOp::AddInteger {
            offset,
            layout,
            delta,
        } => add(part(input, offset, layout.width())?, layout, delta),
        MutationOp::SetInteger { offset, value } => match value {
            IntegerValue::U8(value) => write(input, offset, &value.to_le_bytes())?,
            IntegerValue::U16Le(value) => write(input, offset, &value.to_le_bytes())?,
            IntegerValue::U16Be(value) => write(input, offset, &value.to_be_bytes())?,
            IntegerValue::U32Le(value) => write(input, offset, &value.to_le_bytes())?,
            IntegerValue::U32Be(value) => write(input, offset, &value.to_be_bytes())?,
        },
        MutationOp::Delete { offset, len } => {
            input.drain(range(input, offset, len.get())?);
        }
        MutationOp::InsertCopy {
            offset,
            source,
            len,
        } => {
            let at = range(input, offset, 0)?.start;
            let source = range(input, source, len.get())?;
            let grown = grown(input, len, max_len)?;
            input.extend_from_within(source);
            move_end_to(input, at, grown);
        }
        MutationOp::InsertRun { offset, len, value } => {
            let at = range(input, offset, 0)?.start;
            let grown = grown(input, len, max_len)?;
            input.resize(grown.end, value);
            move_end_to(input, at, grown);
        }
        MutationOp::OverwriteCopy {
            offset,
            source,
            len,
        } => {
            let target = range(input, offset, len.get())?;
            let source = range(input, source, len.get())?;
            input.copy_within(source, target.start);
        }
        MutationOp::OverwriteRun { offset, len, value } => {
            part(input, offset, len.get())?.fill(value);
        }
        MutationOp::InsertBytes { offset, ref bytes } => {
            let at = range(input, offset, 0)?.start;
            let grown = grown(input, bytes.len(), max_len)?;
            input.extend_from_slice(bytes.as_slice());
            move_end_to(input, at, grown);
        }
        MutationOp::OverwriteBytes { offset, ref bytes } => {
            write(input, offset, bytes.as_slice())?;
        }
    }
    Ok(())
}

/// @brief Applies operations to an input, in order.
///
/// @param input The input, changed in place.
///
/// @param ops The operations.
///
/// @param max_len Length that an insertion cannot exceed.
///
/// @return Nothing.
///
/// @retval `Err(ApplyAllError)` An operation was refused. It has the position
/// of the first one.
///
/// @post After an error the input is as the operations before that one left it.
pub fn apply_all(
    input: &mut Vec<u8>,
    ops: &[MutationOp],
    max_len: u32,
) -> Result<(), ApplyAllError> {
    for (index, op) in ops.iter().enumerate() {
        apply(input, op, max_len).map_err(|error| ApplyAllError { index, error })?;
    }
    Ok(())
}

/// @brief Checks that a range is inside the input.
///
/// @param input The input.
///
/// @param offset Where the range starts.
///
/// @param len How long it is. An empty one can start at the end of the input.
///
/// @return The range, which does not panic when it is used on the input.
///
/// @retval `Err(ApplyError::OutOfBounds)` It is not inside.
fn range(input: &[u8], offset: u32, len: u32) -> Result<Range<usize>, ApplyError> {
    let checked = || {
        let start = usize::try_from(offset).ok()?;
        let end = start.checked_add(usize::try_from(len).ok()?)?;
        (end <= input.len()).then_some(start..end)
    };
    checked().ok_or(ApplyError::OutOfBounds {
        offset,
        len,
        input_len: input.len(),
    })
}

/// @brief Borrows a range of the input.
///
/// @param input The input.
///
/// @param offset Where the range starts.
///
/// @param len How long it is.
///
/// @return The bytes. There are exactly `len`.
///
/// @retval `Err(ApplyError::OutOfBounds)` It is not inside.
fn part(input: &mut [u8], offset: u32, len: u32) -> Result<&mut [u8], ApplyError> {
    let range = range(input, offset, len)?;
    Ok(input.get_mut(range).unwrap_or_default())
}

/// @brief Writes bytes over the input.
///
/// @param input The input.
///
/// @param offset First byte that is replaced.
///
/// @param bytes The bytes.
///
/// @return Nothing.
///
/// @retval `Err(ApplyError::OutOfBounds)` They do not fit.
fn write(input: &mut [u8], offset: u32, bytes: &[u8]) -> Result<(), ApplyError> {
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    for (to, from) in part(input, offset, len)?.iter_mut().zip(bytes) {
        *to = *from;
    }
    Ok(())
}

/// @brief Adds to an integer in place.
///
/// @param field The bytes of the integer, at most eight.
///
/// @param layout How they are read.
///
/// @param delta What is added.
fn add(field: &mut [u8], layout: IntegerLayout, delta: NonZeroI8) {
    if layout.is_big_endian() {
        field.reverse();
    }
    // The bytes above the width stay at zero and what is carried into them is
    // dropped, which is what wrapping at that width means.
    let mut wide = [0; 8];
    for (to, from) in wide.iter_mut().zip(&*field) {
        *to = *from;
    }
    let sum = u64::from_le_bytes(wide).wrapping_add_signed(delta.get().into());
    for (to, from) in field.iter_mut().zip(sum.to_le_bytes()) {
        *to = from;
    }
    if layout.is_big_endian() {
        field.reverse();
    }
}

/// @brief Checks that the input can grow.
///
/// @param input The input.
///
/// @param added How many bytes are inserted.
///
/// @param max_len The maximum length.
///
/// @return The range that the new bytes take when they are appended.
///
/// @retval `Err(ApplyError::TooLong)` The input would exceed the maximum.
fn grown(input: &[u8], added: NonZeroU32, max_len: u32) -> Result<Range<usize>, ApplyError> {
    let checked = || {
        let end = input
            .len()
            .checked_add(usize::try_from(added.get()).ok()?)?;
        (end <= usize::try_from(max_len).ok()?).then_some(input.len()..end)
    };
    checked().ok_or(ApplyError::TooLong {
        inserted: added.get(),
        input_len: input.len(),
        max_len,
    })
}

/// @brief Moves the last bytes of the input to an earlier place.
///
/// Appending and rotating inserts without a second buffer.
///
/// @param input The input.
///
/// @param at Where they go, not after their start.
///
/// @param last Where they are, up to the end of the input.
fn move_end_to(input: &mut [u8], at: usize, last: Range<usize>) {
    if let Some(tail) = input.get_mut(at..) {
        tail.rotate_right(last.len());
    }
}
