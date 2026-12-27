/*
 * @file encode.rs
 * @brief Writes the record of a lineage.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

//! @brief Writes the record of a lineage.

use alloc::string::{String, ToString as _};
use core::fmt;

use super::{Lineage, MAGIC, VERSION};
use crate::mutation::{CarriedBytes, IntegerLayout, IntegerValue, MutationOp};

/// @brief Writes the record of a lineage.
///
/// @param lineage The lineage.
///
/// @return The text. It ends with a line feed.
///
/// @post [`decode`](super::decode) gives the same lineage back, if the record is
/// inside the limits.
#[must_use]
pub fn encode(lineage: &Lineage) -> String {
    Record(lineage).to_string()
}

/// @brief Displays a lineage as its record.
struct Record<'a>(&'a Lineage);

impl fmt::Display for Record<'_> {
    /// @brief Writes the lines.
    ///
    /// @param f Destination.
    ///
    /// @return The result of writing.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "{MAGIC}{VERSION}")?;
        match self.0 {
            Lineage::Seed => writeln!(f, "seed"),
            Lineage::Derived { parent, ops } => {
                writeln!(f, "parent {}", parent.number())?;
                ops.iter().try_for_each(|op| writeln!(f, "{op}"))
            }
        }
    }
}

impl fmt::Display for MutationOp {
    /// @brief Writes the operation as in a record: its word and its parameters,
    /// without the end of the line. It is printable ASCII.
    ///
    /// @note It has all the bytes that the operation carries.
    /// [`MutationOp::shown`] cuts them.
    ///
    /// @param f Destination.
    ///
    /// @return The result of writing.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            MutationOp::FlipBit { offset, bit } => write!(f, "flip-bit {offset} {}", bit.number()),
            MutationOp::XorByte { offset, mask } => write!(f, "xor-byte {offset} {mask:02x}"),
            MutationOp::SetByte { offset, value } => write!(f, "set-byte {offset} {value:02x}"),
            MutationOp::AddInteger {
                offset,
                layout,
                delta,
            } => write!(f, "add {} {offset} {delta:+}", layout_name(layout)),
            MutationOp::SetInteger { offset, value } => {
                let (layout, value) = match value {
                    IntegerValue::U8(value) => (IntegerLayout::U8, value.into()),
                    IntegerValue::U16Le(value) => (IntegerLayout::U16Le, value.into()),
                    IntegerValue::U16Be(value) => (IntegerLayout::U16Be, value.into()),
                    IntegerValue::U32Le(value) => (IntegerLayout::U32Le, value),
                    IntegerValue::U32Be(value) => (IntegerLayout::U32Be, value),
                };
                write!(f, "set {} {offset} {value}", layout_name(layout))
            }
            MutationOp::Delete { offset, len } => write!(f, "delete {offset} {len}"),
            MutationOp::InsertCopy {
                offset,
                source,
                len,
            } => write!(f, "insert-copy {offset} {source} {len}"),
            MutationOp::InsertRun { offset, len, value } => {
                write!(f, "insert-run {offset} {len} {value:02x}")
            }
            MutationOp::OverwriteCopy {
                offset,
                source,
                len,
            } => write!(f, "overwrite-copy {offset} {source} {len}"),
            MutationOp::OverwriteRun { offset, len, value } => {
                write!(f, "overwrite-run {offset} {len} {value:02x}")
            }
            MutationOp::InsertBytes { offset, ref bytes } => {
                write!(f, "insert-bytes {offset} ")?;
                hexadecimal(bytes, f)
            }
            MutationOp::OverwriteBytes { offset, ref bytes } => {
                write!(f, "overwrite-bytes {offset} ")?;
                hexadecimal(bytes, f)
            }
        }
    }
}

/// @brief Writes carried bytes, two digits for each one.
///
/// @param bytes The bytes.
///
/// @param f Destination.
///
/// @return Nothing.
///
/// @retval `Err(_)` The destination did not accept them.
fn hexadecimal(bytes: &CarriedBytes, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    let mut bytes = bytes.as_slice().iter();
    bytes.try_for_each(|byte| write!(f, "{byte:02x}"))
}

/// @brief Gives the word of a layout. The decoder looks it up here too.
///
/// @param layout The layout.
///
/// @return The word.
pub(super) const fn layout_name(layout: IntegerLayout) -> &'static str {
    match layout {
        IntegerLayout::U8 => "u8",
        IntegerLayout::U16Le => "u16le",
        IntegerLayout::U16Be => "u16be",
        IntegerLayout::U32Le => "u32le",
        IntegerLayout::U32Be => "u32be",
        IntegerLayout::U64Le => "u64le",
        IntegerLayout::U64Be => "u64be",
    }
}
