/*
 * @file shown.rs
 * @brief Displays an operation for a person, whatever it carries.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.5.0
 * @copyright Apache-2.0
 */

//! @brief Displays an operation for a person, whatever it carries.

use core::fmt;

use crate::Escaped;
use crate::mutation::MutationOp;

/// @brief Carried bytes that are displayed at most.
const SHOWN: usize = 32;

/// @brief An operation in a line of a bounded length.
///
/// It is the line of a record, except for the bytes that an operation carries.
/// Of those it has how many there are, and the first 32 as
/// [`Escaped::truncated`] writes them. The parentheses keep it from being a
/// valid line of a record.
///
/// @example
///
/// ```
/// use splicefuzz_core::mutation::{CarriedBytes, MutationOp};
///
/// let bytes = CarriedBytes::new(*b"\x89PNG").ok_or("empty")?;
/// let op = MutationOp::InsertBytes { offset: 7, bytes };
/// assert_eq!(op.shown().to_string(), r"insert-bytes 7 (4 bytes) \x89PNG");
/// assert_eq!(op.to_string(), "insert-bytes 7 89504e47");
/// # Ok::<(), &str>(())
/// ```
#[derive(Debug, Clone, Copy)]
pub struct ShownOp<'a>(&'a MutationOp);

impl MutationOp {
    /// @brief Displays the operation for a person.
    ///
    /// @return The wrapper. What it writes is one line of printable ASCII, and
    /// never more than 200 bytes.
    #[must_use]
    pub const fn shown(&self) -> ShownOp<'_> {
        ShownOp(self)
    }
}

impl fmt::Display for ShownOp<'_> {
    /// @brief Writes the line, without its end.
    ///
    /// @param f Destination.
    ///
    /// @return The result of writing.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (word, offset, bytes) = match self.0 {
            MutationOp::InsertBytes { offset, bytes } => ("insert-bytes", offset, bytes),
            MutationOp::OverwriteBytes { offset, bytes } => ("overwrite-bytes", offset, bytes),
            fixed => return write!(f, "{fixed}"),
        };
        let unit = if bytes.len().get() == 1 {
            "byte"
        } else {
            "bytes"
        };
        let shown = Escaped::truncated(bytes.as_slice(), SHOWN);
        write!(f, "{word} {offset} ({} {unit}) {shown}", bytes.len())
    }
}
