/*
 * @file corpus.rs
 * @brief The port through which a campaign reads its corpus and adds to it.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

//! @brief The port through which a campaign reads its corpus and adds to it.

use alloc::vec::Vec;

use splicefuzz_core::lineage::{EntryId, Lineage};

/// @brief The inputs that others are made from: the seeds, and what a campaign
/// adds to them.
///
/// The entries are numbered from 0, without gaps. The numbers decide the order
/// in which the seeds are run and what a random choice means, so repeating a
/// campaign needs the same entries with the same numbers. An implementation
/// that reads a directory has to order it by something other than what the file
/// system happens to give.
///
/// @invariant While a campaign runs, the bytes of an entry do not change, and
/// the number of entries changes only with [`Corpus::add`].
///
/// @note An entry is read again each time that it is mutated. An implementation
/// over slow storage should keep the bytes in memory.
pub trait Corpus {
    /// @brief Why an entry could not be read or added.
    type Error: core::error::Error;

    /// @brief Counts the entries.
    ///
    /// @return How many there are. The valid identifiers are those below it. The
    /// ones that are there before the campaign starts are its seeds.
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

    /// @brief Adds an entry after the last one.
    ///
    /// The campaign decides what is worth keeping, so an implementation adds
    /// everything that it gets, also an input that it has already.
    ///
    /// @param input The bytes of the entry.
    ///
    /// @param lineage Where it comes from: always a [`Lineage::Derived`], from an
    /// entry that exists. The operations rebuild the input from the bytes of
    /// that entry, with the maximum length of the mutator.
    ///
    /// @return Its identifier, which is what [`Corpus::entry_count`] gave before
    /// the call. So every parent has a smaller number than what is made from it.
    ///
    /// @retval `Err(_)` It was not added, and the entries are the same as before.
    /// The campaign ends without trying again.
    ///
    /// @post The entry can be read, and is saved as far as the implementation
    /// promises: the campaign announces it right after.
    fn add(&mut self, input: &[u8], lineage: &Lineage) -> Result<EntryId, Self::Error>;
}
