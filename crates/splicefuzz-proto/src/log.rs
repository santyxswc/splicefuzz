/*
 * @file log.rs
 * @brief Reads the comparison log.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.6.0
 * @copyright Apache-2.0
 */

//! @brief Reads the comparison log.
//!
//! The target wrote it, and it is hostile (ADR 0009). There are two answers to
//! what makes no sense. If the header is wrong, nothing of the log is used. If a
//! record is wrong, that one is left out and counted: a target that was killed in
//! the middle of a record is no reason to lose the others.

use alloc::vec::Vec;

use splicefuzz_core::comparison::{
    Comparison, Comparisons, Dropped, Kind, LogError, Operand, Site, Width,
};

use crate::layout::{
    LOG_CONTENDED_AT, LOG_FULL_LOG_AT, LOG_FULL_SITE_AT, LOG_FULL_SITES_AT, LOG_HEADER_LEN,
    LOG_LEN, LOG_MAGIC, LOG_MAGIC_AT, LOG_RECORDS, LOG_RECORDS_AT, LOG_REPEATED_AT,
    LOG_UNPLACED_AT, LOG_VERSION_AT, MAX_MODULES, RECORD_CASE, RECORD_FIRST_AT,
    RECORD_FIRST_LEN_AT, RECORD_FLAG_CONSTANT, RECORD_FLAG_FIRST_CUT, RECORD_FLAG_IGNORES_CASE,
    RECORD_FLAG_SECOND_CUT, RECORD_FLAGS_AT, RECORD_INTEGER, RECORD_KIND_AT, RECORD_LEN,
    RECORD_LENGTH_AT, RECORD_MEMORY, RECORD_MODULE_AT, RECORD_NO_LIMIT, RECORD_OFFSET_AT,
    RECORD_OPERAND_LEN, RECORD_RESERVED_AT, RECORD_SECOND_AT, RECORD_SECOND_LEN_AT, RECORD_TEXT,
    RECORD_WIDTH_AT, VERSION,
};
use crate::read::{u8_at, u32_at, u64_at};

/// @brief Reads a comparison log.
///
/// A record has one valid form. Whatever is not used has to be zero, so two
/// records that say the same are equal byte by byte.
///
/// @param bytes A private copy of the whole region.
///
/// @return The comparisons, at most [`LOG_RECORDS`]. The memory that is reserved
/// depends on that number and not on what the target says.
///
/// @retval `Err(LogError::Size { .. })` There are not [`LOG_LEN`] bytes.
///
/// @retval `Err(LogError::NotWritten)` There is a zero in the place of the magic
/// number.
///
/// @retval `Err(LogError::Magic)` There is something else.
///
/// @retval `Err(LogError::Version { .. })` The runtime has another version.
///
/// @retval `Err(LogError::TooMany { .. })` It announces more records than fit.
///
/// @example
///
/// ```
/// use splicefuzz_core::comparison::LogError;
/// use splicefuzz_proto::decode_log;
/// use splicefuzz_proto::layout::LOG_LEN;
///
/// // What a target leaves if it ends before it takes its input.
/// assert_eq!(decode_log(&[0; LOG_LEN]), Err(LogError::NotWritten));
/// ```
pub fn decode_log(bytes: &[u8]) -> Result<Comparisons, LogError> {
    let size = LogError::Size {
        found: bytes.len(),
        expected: LOG_LEN,
    };
    if bytes.len() != LOG_LEN {
        return Err(size);
    }
    let (header, records) = bytes.split_at_checked(LOG_HEADER_LEN).ok_or(size)?;
    match u64_at(header, LOG_MAGIC_AT).ok_or(size)? {
        LOG_MAGIC => {}
        0 => return Err(LogError::NotWritten),
        _ => return Err(LogError::Magic),
    }
    let found = u32_at(header, LOG_VERSION_AT).ok_or(size)?;
    if found != VERSION {
        return Err(LogError::Version { found });
    }
    let found = u32_at(header, LOG_RECORDS_AT).ok_or(size)?;
    let count = usize::try_from(found)
        .ok()
        .filter(|count| *count <= LOG_RECORDS)
        .ok_or(LogError::TooMany {
            found,
            maximum: u32::try_from(LOG_RECORDS).unwrap_or(u32::MAX),
        })?;
    let counted = |at| u64_at(header, at).unwrap_or(0);
    let mut dropped = Dropped {
        full_site: counted(LOG_FULL_SITE_AT),
        full_sites: counted(LOG_FULL_SITES_AT),
        full_log: counted(LOG_FULL_LOG_AT),
        unplaced: counted(LOG_UNPLACED_AT),
        contended: counted(LOG_CONTENDED_AT),
        malformed: 0,
    };
    let mut list = Vec::new();
    for bytes in records.as_chunks::<RECORD_LEN>().0.iter().take(count) {
        match record(bytes) {
            Some(comparison) => list.push(comparison),
            None => dropped.malformed = dropped.malformed.saturating_add(1),
        }
    }
    Ok(Comparisons {
        list,
        repeated: counted(LOG_REPEATED_AT),
        dropped,
    })
}

/// @brief Reads a record.
///
/// @param bytes The record.
///
/// @return What it says, or `None` if it does not have the form of one.
fn record(bytes: &[u8]) -> Option<Comparison> {
    let module = u32_at(bytes, RECORD_MODULE_AT)?;
    let length = u64_at(bytes, RECORD_LENGTH_AT)?;
    let width = u8_at(bytes, RECORD_WIDTH_AT)?;
    let flags = u8_at(bytes, RECORD_FLAGS_AT)?;
    let lens = [
        u8_at(bytes, RECORD_FIRST_LEN_AT)?,
        u8_at(bytes, RECORD_SECOND_LEN_AT)?,
    ];
    let reserved = bytes.get(RECORD_RESERVED_AT..RECORD_FIRST_AT)?;
    if usize::try_from(module).ok()? >= MAX_MODULES || reserved.iter().any(|byte| *byte != 0) {
        return None;
    }
    let cuts = [RECORD_FLAG_FIRST_CUT, RECORD_FLAG_SECOND_CUT].map(|flag| flags & flag != 0);
    let is_first_constant = flags & RECORD_FLAG_CONSTANT != 0;
    let ignores_case = flags & RECORD_FLAG_IGNORES_CASE != 0;
    let kind = u8_at(bytes, RECORD_KIND_AT)?;
    let allowed = match kind {
        RECORD_INTEGER | RECORD_CASE => RECORD_FLAG_CONSTANT,
        RECORD_MEMORY => RECORD_FLAG_FIRST_CUT | RECORD_FLAG_SECOND_CUT,
        RECORD_TEXT => RECORD_FLAG_FIRST_CUT | RECORD_FLAG_SECOND_CUT | RECORD_FLAG_IGNORES_CASE,
        _ => return None,
    };
    if flags & !allowed != 0 {
        return None;
    }
    let operands = [
        operand(bytes, RECORD_FIRST_AT, lens[0], cuts[0])?,
        operand(bytes, RECORD_SECOND_AT, lens[1], cuts[1])?,
    ];
    let kind = if matches!(kind, RECORD_INTEGER | RECORD_CASE) {
        if length != 0 || lens != [width; 2] || (kind == RECORD_CASE && !is_first_constant) {
            return None;
        }
        let width = Width::new(width)?;
        if kind == RECORD_CASE {
            Kind::Case { width }
        } else {
            Kind::Integer {
                width,
                is_first_constant,
            }
        }
    } else {
        // Both kinds of bytes end before the length, or are cut there.
        let fits = |operand: &Operand| {
            let len = u64::try_from(operand.bytes().len()).unwrap_or(u64::MAX);
            match kind {
                RECORD_MEMORY => len <= length && operand.is_cut() == (len < length),
                _ => {
                    len <= length
                        && !(operand.is_cut() && len == length)
                        && !operand.bytes().contains(&0)
                }
            }
        };
        if width != 0 || length == 0 || !operands.iter().all(fits) {
            return None;
        }
        if kind == RECORD_MEMORY {
            Kind::Memory { len: length }
        } else {
            Kind::Text {
                limit: (length != RECORD_NO_LIMIT).then_some(length),
                ignores_case,
            }
        }
    };
    let [first, second] = operands;
    Some(Comparison {
        site: Site {
            module,
            offset: u64_at(bytes, RECORD_OFFSET_AT)?,
        },
        kind,
        first,
        second,
    })
}

/// @brief Reads an operand.
///
/// @param record The record.
///
/// @param at Where its bytes are.
///
/// @param len How many it has.
///
/// @param is_cut Whether there were more.
///
/// @return The operand, or `None` if it is too long or something follows it.
fn operand(record: &[u8], at: usize, len: u8, is_cut: bool) -> Option<Operand> {
    let field = record.get(at..)?.get(..RECORD_OPERAND_LEN)?;
    let (bytes, rest) = field.split_at_checked(usize::from(len))?;
    if rest.iter().any(|byte| *byte != 0) {
        return None;
    }
    Operand::new(bytes, is_cut)
}
