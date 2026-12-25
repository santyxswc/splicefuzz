/*
 * @file corpus.rs
 * @brief The port through which a campaign reads its corpus.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

//! @brief The port through which a campaign reads its corpus.

use alloc::vec::Vec;

use splicefuzz_core::lineage::EntryId;

/// @brief The inputs that a campaign starts from.
///
/// The entries are numbered from 0, without gaps. The numbers decide the order
/// in which the seeds are run and what a random choice means, so repeating a
/// campaign needs the same entries with the same numbers. An implementation
/// that reads a directory has to order it by something other than what the file
/// system happens to give.
///
/// @invariant Neither the number of entries nor the bytes of one change while a
/// campaign runs.
///
/// @note An entry is read again each time that it is mutated. An implementation
/// over slow storage should keep the bytes in memory.
pub trait Corpus {
    /// @brief Why an entry could not be read.
    type Error: core::error::Error;

    /// @brief Counts the entries.
    ///
    /// @return How many there are. The valid identifiers are those below it. The
    /// campaign asks once, before anything else.
    fn entry_count(&self) -> u32;

    /// @brief Reads an entry.
    ///
    /// @param entry The entry. The campaign only asks for those below
    /// [`Corpus::entry_count`].
    ///
    /// @param\[out\] input Receives all the bytes of the entry. The caller uses
    /// the same buffer for every call, so appending to it does not allocate once
    /// it has grown.
    ///
    /// @return Nothing.
    ///
    /// @retval `Err(_)` The entry could not be read whole. What `input` has is
    /// not used, and the campaign ends.
    ///
    /// @pre `input` is empty.
    ///
    /// @post A later call for the same entry gives the same bytes.
    fn read(&mut self, entry: EntryId, input: &mut Vec<u8>) -> Result<(), Self::Error>;
}
