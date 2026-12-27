/*
 * @file comparison.rs
 * @brief What a target compared while it ran an input.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.6.0
 * @copyright Apache-2.0
 */

//! @brief What a target compared while it ran an input.
//!
//! The target says it, so all of it can be false. What these types promise is
//! only their form: an operand never has more than [`OPERAND_LEN`] bytes, and a
//! number has as many bytes as its width says.

use alloc::vec::Vec;
use core::error::Error;
use core::fmt;

/// @brief Most bytes that are kept of an operand.
pub const OPERAND_LEN: usize = 32;

/// @brief The place in the code where a comparison is.
///
/// It does not depend on where the program was loaded, so it is the same in every
/// run of the same files.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Site {
    /// @brief Index of the program or library, in the order in which they were
    /// loaded. The program itself is 0.
    pub module: u32,
    /// @brief An address of the instruction that called, in the file of the
    /// module.
    pub offset: u64,
}

/// @brief The size of a number that was compared.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Width {
    /// @brief 1 byte.
    One,
    /// @brief 2 bytes.
    Two,
    /// @brief 4 bytes.
    Four,
    /// @brief 8 bytes.
    Eight,
}

impl Width {
    /// @brief Finds the width of a size.
    ///
    /// @param bytes The size.
    ///
    /// @return The width, or `None` if no number has that size.
    #[must_use]
    pub const fn new(bytes: u8) -> Option<Self> {
        match bytes {
            1 => Some(Self::One),
            2 => Some(Self::Two),
            4 => Some(Self::Four),
            8 => Some(Self::Eight),
            _ => None,
        }
    }

    /// @brief Gives the size.
    ///
    /// @return The number of bytes.
    #[must_use]
    pub const fn bytes(self) -> u8 {
        match self {
            Self::One => 1,
            Self::Two => 2,
            Self::Four => 4,
            Self::Eight => 8,
        }
    }
}

/// @brief One side of a comparison.
///
/// @invariant It has at most [`OPERAND_LEN`] bytes.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Operand {
    /// @brief The bytes, and zeros after them.
    bytes: [u8; OPERAND_LEN],
    /// @brief How many there are.
    len: u8,
    /// @brief Whether the target compared more than these.
    is_cut: bool,
}

impl Operand {
    /// @brief Keeps the bytes of an operand.
    ///
    /// @param bytes The bytes.
    ///
    /// @param is_cut Whether there were more.
    ///
    /// @return The operand, or `None` if there are more than [`OPERAND_LEN`].
    ///
    /// @example
    ///
    /// ```
    /// use splicefuzz_core::comparison::Operand;
    ///
    /// let magic = Operand::new(b"PNG", false).unwrap();
    /// assert_eq!(magic.bytes(), b"PNG");
    /// assert_eq!(Operand::new(&[0; 33], true), None);
    /// ```
    #[must_use]
    pub fn new(bytes: &[u8], is_cut: bool) -> Option<Self> {
        let mut kept = [0; OPERAND_LEN];
        kept.get_mut(..bytes.len())?.copy_from_slice(bytes);
        Some(Self {
            bytes: kept,
            len: u8::try_from(bytes.len()).ok()?,
            is_cut,
        })
    }

    /// @brief Gives the bytes. Those of a number are in the order of the machine.
    ///
    /// @return At most [`OPERAND_LEN`] bytes.
    ///
    /// @warning The target chose them. Escape them before they are shown.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        self.bytes.get(..usize::from(self.len)).unwrap_or(&[])
    }

    /// @brief Tells whether the target compared more bytes than there are here.
    ///
    /// @return Whether some are missing.
    #[must_use]
    pub const fn is_cut(&self) -> bool {
        self.is_cut
    }

    /// @brief Reads the bytes as a number of this machine.
    ///
    /// @return The number, or `None` if there are not 1, 2, 4 or 8 bytes.
    #[must_use]
    pub fn number(&self) -> Option<u64> {
        match self.bytes() {
            [byte] => Some((*byte).into()),
            [a, b] => Some(u16::from_ne_bytes([*a, *b]).into()),
            [a, b, c, d] => Some(u32::from_ne_bytes([*a, *b, *c, *d]).into()),
            eight => eight.try_into().ok().map(u64::from_ne_bytes),
        }
    }
}

impl fmt::Debug for Operand {
    /// @brief Writes only the bytes that there are, escaped.
    ///
    /// @param f Destination.
    ///
    /// @return The result of writing.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let more = if self.is_cut { ".." } else { "" };
        write!(f, "\"{}\"{more}", crate::Escaped::new(self.bytes()))
    }
}

/// @brief What was compared, and how.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    /// @brief Two numbers.
    Integer {
        /// @brief Their size.
        width: Width,
        /// @brief Whether the compiler knew the first one. If neither side is a
        /// constant, or nobody can tell, it is `false`.
        is_first_constant: bool,
    },
    /// @brief A number with one case of a `switch`. The first operand is the case,
    /// which is a constant.
    Case {
        /// @brief Their size.
        width: Width,
    },
    /// @brief Two blocks of memory of the same length, as `memcmp` does.
    Memory {
        /// @brief How many bytes the target asked to compare. It is not zero.
        len: u64,
    },
    /// @brief Two strings, up to their first zero, as `strcmp` does. The zero is
    /// not in the operands.
    Text {
        /// @brief Most characters that count, as in `strncmp`. It is not zero.
        limit: Option<u64>,
        /// @brief Whether `a` and `A` are the same, as in `strcasecmp`.
        ignores_case: bool,
    },
}

/// @brief One comparison of the target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Comparison {
    /// @brief Where it is.
    pub site: Site,
    /// @brief What was compared.
    pub kind: Kind,
    /// @brief The first operand.
    pub first: Operand,
    /// @brief The second one.
    pub second: Operand,
}

/// @brief How many comparisons are not in the list, and why.
///
/// The target counts all but the last one, so the numbers can be false. They
/// decide nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Dropped {
    /// @brief The site already had as many different ones as are kept.
    pub full_site: u64,
    /// @brief There were already as many sites as are kept.
    pub full_sites: u64,
    /// @brief The log was full.
    pub full_log: u64,
    /// @brief The code is in no program or library that was loaded at the start.
    pub unplaced: u64,
    /// @brief Another thread, or a signal handler, was in the middle of recording.
    pub contended: u64,
    /// @brief The record made no sense. Only the fuzzer counts these.
    pub malformed: u64,
}

impl Dropped {
    /// @brief Adds all of them.
    ///
    /// @return The sum, or the largest number if it is more than that.
    #[must_use]
    pub const fn total(&self) -> u64 {
        self.full_site
            .saturating_add(self.full_sites)
            .saturating_add(self.full_log)
            .saturating_add(self.unplaced)
            .saturating_add(self.contended)
            .saturating_add(self.malformed)
    }
}

/// @brief What a target compared in one execution.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Comparisons {
    /// @brief The comparisons, in the order in which each one came for the first
    /// time.
    pub list: Vec<Comparison>,
    /// @brief Comparisons that were equal to one of the list, as the target counts
    /// them.
    pub repeated: u64,
    /// @brief The ones that are missing.
    pub dropped: Dropped,
}

/// @brief Why a log cannot be read at all.
///
/// None of these says anything about the input. The messages have only numbers,
/// so they are safe to print.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum LogError {
    /// @brief The bytes are not as many as a log has.
    Size {
        /// @brief How many there are.
        found: usize,
        /// @brief How many a log has.
        expected: usize,
    },
    /// @brief Nobody wrote the log. The target ended before it took its input, or
    /// it said that it has the log and does not.
    NotWritten,
    /// @brief The first field is something else than it should be.
    Magic,
    /// @brief The runtime has another version of the layout.
    Version {
        /// @brief The version of the target.
        found: u32,
    },
    /// @brief The target announces more records than fit.
    TooMany {
        /// @brief How many it says there are.
        found: u32,
        /// @brief How many fit.
        maximum: u32,
    },
}

impl fmt::Display for LogError {
    /// @brief Writes the reason.
    ///
    /// @param f Destination.
    ///
    /// @return The result of writing.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Size { found, expected } => {
                write!(f, "it has {found} bytes, and a log has {expected}")
            }
            Self::NotWritten => f.write_str("the target wrote none"),
            Self::Magic => f.write_str("it does not start as a log does"),
            Self::Version { found } => {
                write!(f, "it has version {found} of the protocol")
            }
            Self::TooMany { found, maximum } => {
                write!(f, "it announces {found} records, and {maximum} fit")
            }
        }
    }
}

impl Error for LogError {}
