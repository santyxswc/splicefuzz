/*
 * @file lineage.rs
 * @brief Where an input comes from, and the text record that says it.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

//! @brief Where an input comes from, and the text record that says it.
//!
//! An input is a seed that the user gave, or it was derived from another entry
//! of the corpus by a list of operations. [`encode`] writes that as text and
//! [`decode`] reads it back.
//!
//! **The record is canonical.** Each [`Lineage`] has exactly one text, and the
//! decoder refuses every other, so for each text that it accepts, encoding the
//! result gives the same bytes. Two records can be compared as files.
//!
//! **The record is hostile input.** It is read from a directory that may have
//! come from somebody else. [`Limits`] bounds what is read and kept, and nothing
//! is allocated because a number in the record says so.
//!
//! The grammar, in the notation of RFC 5234 with the case-sensitive strings of
//! RFC 7405. Every byte is printable ASCII or the line feed:
//!
//! ```text
//! record         = version LF origin
//! version        = %s"splicefuzz-lineage 1"
//! origin         = seed / derived
//! seed           = %s"seed" LF
//! derived        = %s"parent" SP u32 LF *( operation LF )
//!
//! operation      = flip-bit / xor-byte / set-byte / add / set / delete
//!                / insert-copy / insert-run / overwrite-copy / overwrite-run
//!                / insert-bytes / overwrite-bytes
//! flip-bit       = %s"flip-bit" SP offset SP bit
//! xor-byte       = %s"xor-byte" SP offset SP byte        ; not 00
//! set-byte       = %s"set-byte" SP offset SP byte
//! add            = %s"add" SP layout SP offset SP delta
//! set            = %s"set" SP set-layout SP offset SP u32 ; it fits the layout
//! delete         = %s"delete" SP offset SP length
//! insert-copy    = %s"insert-copy" SP offset SP source SP length
//! insert-run     = %s"insert-run" SP offset SP length SP byte
//! overwrite-copy = %s"overwrite-copy" SP offset SP source SP length
//! overwrite-run  = %s"overwrite-run" SP offset SP length SP byte
//! insert-bytes   = %s"insert-bytes" SP offset SP 1*byte
//! overwrite-bytes = %s"overwrite-bytes" SP offset SP 1*byte
//!
//! offset         = u32
//! source         = u32
//! length         = u32                                   ; not 0
//! bit            = %x30-37                               ; 0 to 7
//! delta          = ( "+" / "-" ) u32                     ; -128 to 127, not 0
//! set-layout     = %s"u8" / %s"u16le" / %s"u16be" / %s"u32le" / %s"u32be"
//! layout         = set-layout / %s"u64le" / %s"u64be"
//! u32            = "0" / ( %x31-39 *DIGIT )              ; at most 4294967295
//! byte           = 2( DIGIT / %x61-66 )                  ; lower-case hexadecimal
//! ```
//!
//! What each operation does is documented in [`MutationOp`], whose variants have
//! the same names. One that is displayed gives its line, without the end, which
//! can be long: [`MutationOp::shown`] is the form for a person.
//!
//! The last two carry bytes that are not in the parent. The record has no length
//! for them, because the line says it, so there is no number to believe before the
//! bytes are there. An input that was joined from two is a `delete` of the end of
//! its parent and an `insert-bytes` with the end of the other one. The record has
//! one parent and does not name the other entry: whoever rebuilds the input does
//! not need it, and a second name would look like a second thing to keep.
//!
//! **How it grows.** A new operation is a new word, and an older decoder refuses
//! it by name. The meaning of a word never changes. The number of the version
//! only changes if a record of version 1 could no longer be read as it is.
//! `insert-bytes` and `overwrite-bytes` came with splicefuzz 0.5.0. An earlier one
//! says `unknown operation` and the number of the line.
//!
//! @example
//!
//! ```
//! use splicefuzz_core::lineage::{Limits, Lineage, decode, encode};
//! use splicefuzz_core::mutation::apply_all;
//!
//! let record = b"\
//! splicefuzz-lineage 1
//! parent 12
//! set-byte 0 4a
//! insert-run 5 3 21
//! ";
//! let lineage = decode(record, &Limits::default())?;
//! assert_eq!(encode(&lineage).as_bytes(), record);
//!
//! let Lineage::Derived { parent, ops } = lineage else {
//!     panic!("the record names a parent");
//! };
//! assert_eq!(parent.number(), 12);
//! let mut input = b"hello".to_vec(); // The bytes of entry 12.
//! apply_all(&mut input, &ops, 16)?;
//! assert_eq!(input, b"Jello!!!");
//! # Ok::<(), Box<dyn core::error::Error>>(())
//! ```

mod decode;
mod encode;
mod error;
mod shown;

use alloc::vec::Vec;

use crate::mutation::MutationOp;

pub use decode::decode;
pub use encode::encode;
pub use error::{DecodeError, Field, LineError};
pub use shown::ShownOp;

/// @brief First word of a record, with the space before the version.
const MAGIC: &str = "splicefuzz-lineage ";

/// @brief The version that this code writes and reads.
const VERSION: &str = "1";

/// @brief The number of an entry of the corpus.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EntryId(u32);

impl EntryId {
    /// @brief Names an entry.
    ///
    /// @param number Its number.
    ///
    /// @return The identifier. Whether there is such an entry is known only to
    /// the corpus.
    #[must_use]
    pub const fn new(number: u32) -> Self {
        Self(number)
    }

    /// @brief Gives the number.
    ///
    /// @return The number.
    #[must_use]
    pub const fn number(self) -> u32 {
        self.0
    }
}

/// @brief Where an input comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Lineage {
    /// @brief It was given to the campaign and is not derived from anything.
    Seed,
    /// @brief It was made from another entry.
    Derived {
        /// @brief The entry.
        parent: EntryId,
        /// @brief What was done to it, in order. An empty list means that the
        /// input is equal to its parent.
        ops: Vec<MutationOp>,
    },
}

/// @brief How much of a record is read and kept.
///
/// A record beyond a limit is an error and is never cut: with an operation
/// missing it would describe another input.
///
/// @note [`encode`] has no limits. Whoever writes records and wants to read them
/// with these has to bound the operations of each input.
///
/// @note The default values leave room for tokens and none for a whole input.
/// [`Limits::carrying`] adds it.
///
/// @example
///
/// ```
/// use splicefuzz_core::lineage::Limits;
///
/// let limits = Limits { max_operations: 64, ..Limits::default() };
/// assert_eq!(limits.max_line_len, 128);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// @brief Bytes of the record. 256 KiB by default, enough for
    /// `max_operations` lines of the longest operation.
    pub max_record_len: usize,
    /// @brief Bytes of a line, without its end. 128 by default. The longest
    /// operation that carries no bytes takes 47, and one that carries 50 fits.
    pub max_line_len: usize,
    /// @brief Operations of the list. 4096 by default.
    pub max_operations: usize,
}

impl Limits {
    /// @brief Adds the room that carried bytes take.
    ///
    /// Each byte is two digits. A line may then carry as many bytes as given, and
    /// the whole record as many more than before.
    ///
    /// @param bytes How many, such as the maximum length of an input.
    ///
    /// @return The new limits.
    ///
    /// @example
    ///
    /// ```
    /// use splicefuzz_core::lineage::Limits;
    ///
    /// let limits = Limits::default().carrying(1000);
    /// assert_eq!(limits.max_line_len, 128 + 2000);
    /// assert_eq!(limits.max_record_len, (1 << 18) + 2000);
    /// ```
    #[must_use]
    pub fn carrying(self, bytes: u32) -> Self {
        let digits = usize::try_from(bytes)
            .unwrap_or(usize::MAX)
            .saturating_mul(2);
        Self {
            max_record_len: self.max_record_len.saturating_add(digits),
            max_line_len: self.max_line_len.saturating_add(digits),
            max_operations: self.max_operations,
        }
    }
}

impl Default for Limits {
    /// @brief Limits far above what one mutation of an input writes.
    ///
    /// @return The values given for each field.
    fn default() -> Self {
        Self {
            max_record_len: 1 << 18,
            max_line_len: 128,
            max_operations: 4096,
        }
    }
}
