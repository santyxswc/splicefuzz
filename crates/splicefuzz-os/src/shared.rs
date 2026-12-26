/*
 * @file shared.rs
 * @brief Memory that the target writes and the fuzzer copies out of.
 * @author Santiago Caicedo
 * @date 2026-12-26
 * @since 0.3.0
 * @copyright Apache-2.0
 */

//! @brief Memory that the target writes and the fuzzer copies out of.
//!
//! Another process can write this memory at any moment, also after the target
//! has ended, because a descendant can still have it. A Rust reference to memory
//! that changes underneath is undefined behavior, so none is ever made: the
//! bytes are copied to a buffer of the caller with volatile accesses, and the
//! copy is what gets judged (ADR 0009).

use std::error::Error;
use std::fs::File;
use std::marker::PhantomData;
use std::os::fd::OwnedFd;
use std::ptr::{self, NonNull};
use std::{fmt, io};

use rustix::fs::SealFlags;
use rustix::mm::{MapFlags, ProtFlags};

use crate::memfd;

/// @brief Bytes that are read and cleared at once.
const WORD: usize = size_of::<u64>();

/// @brief A range that is not inside a region.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OutOfRange {
    /// @brief Where the range starts.
    pub offset: usize,
    /// @brief How many bytes it has.
    pub len: usize,
    /// @brief How many bytes the region has.
    pub region: usize,
}

impl fmt::Display for OutOfRange {
    /// @brief Writes the numbers.
    ///
    /// @param f Destination.
    ///
    /// @return The result of writing.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            offset,
            len,
            region,
        } = self;
        write!(
            f,
            "{len} bytes at {offset} are not inside the {region} bytes of the region"
        )
    }
}

impl Error for OutOfRange {}

/// @brief Memory that somebody else can change at any moment.
///
/// It is apart from the mapping so that Miri can check it on ordinary memory.
///
/// @invariant For the lifetime `'a`, the `len` bytes at `base` can be read and
/// written, `base` is aligned to a word, and nobody in this process has a
/// reference to any of them.
#[derive(Debug)]
struct Untrusted<'a> {
    /// @brief The first byte.
    base: NonNull<u8>,
    /// @brief How many there are.
    len: usize,
    /// @brief Ties the pointer to its memory.
    memory: PhantomData<&'a ()>,
}

impl Untrusted<'_> {
    /// @brief Checks a range.
    ///
    /// @param offset Where it starts.
    ///
    /// @param len How many bytes it has.
    ///
    /// @return The offset after its last byte.
    ///
    /// @retval `Err(OutOfRange)` Some of it is outside.
    fn end(&self, offset: usize, len: usize) -> Result<usize, OutOfRange> {
        offset
            .checked_add(len)
            .filter(|end| *end <= self.len)
            .ok_or(OutOfRange {
                offset,
                len,
                region: self.len,
            })
    }

    /// @brief Gives the address of some bytes.
    ///
    /// @param offset The offset of the first one.
    ///
    /// @param size How many are needed.
    ///
    /// @return The address. All the bytes are inside the memory.
    ///
    /// @warning It panics if they are not, which would be an error of this file.
    fn address(&self, offset: usize, size: usize) -> *mut u8 {
        assert!(offset < self.len && size <= self.len - offset);
        self.base.as_ptr().wrapping_add(offset)
    }

    /// @brief Reads a byte.
    ///
    /// @param offset Where.
    ///
    /// @return What was there at some moment.
    fn byte(&self, offset: usize) -> u8 {
        let address = self.address(offset, 1);
        // SAFETY: `address` is inside memory that can be read, by the invariant
        // of the type. A volatile read assumes nothing about who else writes.
        unsafe { address.read_volatile() }
    }

    /// @brief Sets a byte to zero.
    ///
    /// @param offset Where.
    fn clear_byte(&self, offset: usize) {
        let address = self.address(offset, 1);
        // SAFETY: `address` is inside memory that can be written, by the
        // invariant of the type, and no reference to it exists.
        unsafe { address.write_volatile(0) }
    }

    /// @brief Reads a word.
    ///
    /// @param offset Where. It is a multiple of [`WORD`].
    ///
    /// @return What was there at some moment.
    fn word(&self, offset: usize) -> u64 {
        let address = self.word_address(offset);
        // SAFETY: `address` is aligned and all of the word is inside memory that
        // can be read, by the invariant of the type. Any bits are a number, and
        // a volatile read assumes nothing about who else writes.
        unsafe { address.read_volatile() }
    }

    /// @brief Sets a word to zero.
    ///
    /// @param offset Where. It is a multiple of [`WORD`].
    fn clear_word(&self, offset: usize) {
        let address = self.word_address(offset);
        // SAFETY: `address` is aligned and all of the word is inside memory that
        // can be written, by the invariant of the type, and no reference to it
        // exists.
        unsafe { address.write_volatile(0) }
    }

    /// @brief Gives the address of a word.
    ///
    /// @param offset Its offset.
    ///
    /// @return The address, aligned. All of the word is inside the memory.
    ///
    /// @warning It panics if the offset is not a multiple of [`WORD`], which
    /// would be an error of this file.
    fn word_address(&self, offset: usize) -> *mut u64 {
        assert!(offset.is_multiple_of(WORD));
        // The base is aligned by the invariant of the type, so this is too.
        self.address(offset, WORD).cast()
    }

    /// @brief Copies a range to a buffer, and clears it if that is wanted.
    ///
    /// @tparam CLEAR Whether the range is cleared.
    ///
    /// @param offset Where the range starts.
    ///
    /// @param\[out\] out Receives the bytes. Its length is the one of the range.
    ///
    /// @return Nothing.
    ///
    /// @retval `Err(OutOfRange)` Some of it is outside. Nothing was done.
    fn transfer<const CLEAR: bool>(&self, offset: usize, out: &mut [u8]) -> Result<(), OutOfRange> {
        let end = self.end(offset, out.len())?;
        let first_word = offset.next_multiple_of(WORD).min(end);
        let (head, rest) = out.split_at_mut(first_word - offset);
        let (words, tail) = rest.as_chunks_mut::<WORD>();
        let after_words = first_word + words.len() * WORD;

        for (at, out) in (first_word..).step_by(WORD).zip(words) {
            let word = self.word(at);
            *out = word.to_ne_bytes();
            if CLEAR && word != 0 {
                self.clear_word(at);
            }
        }
        let ends = (offset..).zip(head).chain((after_words..).zip(tail));
        for (at, out) in ends {
            *out = self.byte(at);
            if CLEAR && *out != 0 {
                self.clear_byte(at);
            }
        }
        Ok(())
    }

    /// @brief Sets a range to zero.
    ///
    /// @param offset Where it starts.
    ///
    /// @param len How many bytes it has.
    ///
    /// @return Nothing.
    ///
    /// @retval `Err(OutOfRange)` Some of it is outside. Nothing was done.
    fn clear(&self, offset: usize, len: usize) -> Result<(), OutOfRange> {
        let end = self.end(offset, len)?;
        let first_word = offset.next_multiple_of(WORD).min(end);
        let after_words = end - (end - first_word) % WORD;
        for at in (first_word..after_words).step_by(WORD) {
            self.clear_word(at);
        }
        for at in (offset..first_word).chain(after_words..end) {
            self.clear_byte(at);
        }
        Ok(())
    }
}

/// @brief A memory file of fixed size that this process and a target share.
///
/// The target can write anything in it at any moment. It cannot change its size
/// or its seals, so an access of this process never fails with SIGBUS.
///
/// @invariant The file has the seals against shrinking, against growing and
/// against more seals, and all of it is mapped at `base` for as long as this
/// value lives.
///
/// @example
///
/// ```
/// use std::io::Write as _;
///
/// use splicefuzz_os::shared::SharedRegion;
///
/// let mut region = SharedRegion::new(4096)?;
/// // What a target does with its own mapping, or with a write.
/// std::fs::File::from(region.descriptor()?).write_all(b"abc")?;
///
/// let mut copy = [0; 4];
/// region.take(0, &mut copy)?;
/// assert_eq!(&copy, b"abc\0");
/// region.copy(0, &mut copy)?;
/// assert_eq!(copy, [0; 4]);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Debug)]
pub struct SharedRegion {
    /// @brief The file.
    file: File,
    /// @brief Where it is mapped.
    base: NonNull<u8>,
    /// @brief Its size.
    len: usize,
}

// SAFETY: The mapping belongs to the process and not to a thread, and this
// value is the only one in it that has its address.
unsafe impl Send for SharedRegion {}

impl SharedRegion {
    /// @brief Creates a region full of zeros.
    ///
    /// @param len Its size in bytes. It is reserved now and used page by page.
    ///
    /// @return The region.
    ///
    /// @retval `Err(_)` The size is zero or more than the system can give, or
    /// there are no descriptors left.
    pub fn new(len: usize) -> io::Result<Self> {
        let size = u64::try_from(len).map_err(io::Error::other)?;
        let file = memfd::create("splicefuzz-shared")?;
        file.set_len(size)?;
        // Not the seals against writing: the target writes. Without the last
        // one the target could add them, and nobody could map the file again.
        rustix::fs::fcntl_add_seals(&file, SealFlags::SHRINK | SealFlags::GROW | SealFlags::SEAL)?;
        // SAFETY: The kernel chooses an address that nothing uses, so no memory
        // of this process changes. The file has `len` bytes and is sealed, so
        // every page of the mapping stays backed by it.
        let base = unsafe {
            rustix::mm::mmap(
                ptr::null_mut(),
                len,
                ProtFlags::READ | ProtFlags::WRITE,
                MapFlags::SHARED,
                &file,
                0,
            )
        }?;
        let base = NonNull::new(base.cast())
            .ok_or_else(|| io::Error::other("the kernel mapped a file at address zero"))?;
        Ok(Self { file, base, len })
    }

    /// @brief Gives the size.
    ///
    /// @return The number of bytes, which never changes and is not zero.
    #[expect(clippy::len_without_is_empty, reason = "a region is never empty")]
    #[must_use]
    pub fn len(&self) -> usize {
        self.len
    }

    /// @brief Gives a descriptor of the region for a target.
    ///
    /// @return A duplicate, for reading and writing, which is closed when a
    /// program is executed unless it is in
    /// [`Launch::inherit`](crate::spawn::Launch::inherit).
    ///
    /// @retval `Err(_)` There are no descriptors left.
    pub fn descriptor(&self) -> io::Result<OwnedFd> {
        self.file.try_clone().map(OwnedFd::from)
    }

    /// @brief Copies a range out.
    ///
    /// @param offset Where the range starts.
    ///
    /// @param\[out\] out Receives the bytes. Its length is the one of the range.
    ///
    /// @return Nothing.
    ///
    /// @retval `Err(OutOfRange)` Some of it is outside the region. Nothing was
    /// copied.
    ///
    /// @warning The target wrote these bytes. If it is still writing, the copy
    /// can mix bytes of different moments.
    pub fn copy(&self, offset: usize, out: &mut [u8]) -> Result<(), OutOfRange> {
        self.memory().transfer::<false>(offset, out)
    }

    /// @brief Copies a range out and leaves zeros in it, in one pass.
    ///
    /// Words that are zero are not written, so a map with few counts costs
    /// little.
    ///
    /// @param offset Where the range starts.
    ///
    /// @param\[out\] out Receives the bytes. Its length is the one of the range.
    ///
    /// @return Nothing.
    ///
    /// @retval `Err(OutOfRange)` Some of it is outside the region. Nothing was
    /// done.
    ///
    /// @warning What a process writes between the reading of a word and its
    /// clearing is lost, and what it writes later stays for the next time.
    pub fn take(&mut self, offset: usize, out: &mut [u8]) -> Result<(), OutOfRange> {
        self.memory().transfer::<true>(offset, out)
    }

    /// @brief Sets a range to zero.
    ///
    /// @param offset Where the range starts.
    ///
    /// @param len How many bytes it has.
    ///
    /// @return Nothing.
    ///
    /// @retval `Err(OutOfRange)` Some of it is outside the region. Nothing was
    /// done.
    pub fn clear(&mut self, offset: usize, len: usize) -> Result<(), OutOfRange> {
        self.memory().clear(offset, len)
    }

    /// @brief Gives access to the mapping.
    ///
    /// @return The memory, for as long as this value is borrowed.
    fn memory(&self) -> Untrusted<'_> {
        Untrusted {
            base: self.base,
            len: self.len,
            memory: PhantomData,
        }
    }
}

impl Drop for SharedRegion {
    /// @brief Takes the mapping away. The file lives while a target has it.
    fn drop(&mut self) {
        // SAFETY: The range is exactly the one that `new` mapped, and this value
        // was the only way to reach it.
        let result = unsafe { rustix::mm::munmap(self.base.as_ptr().cast(), self.len) };
        // It can only fail for a range that was never mapped.
        debug_assert!(result.is_ok());
    }
}

#[cfg(test)]
mod tests;
