/*
 * @file memfd.rs
 * @brief Anonymous files that are sealed before the target sees them.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

//! @brief Anonymous files that are sealed before the target sees them.
//!
//! A seal is a property of the file and not of a descriptor. The target runs
//! as the same user, so it can open either file again for writing through
//! `/proc/self/fd`, and the seals still hold.

use std::fs::{File, OpenOptions};
use std::io::{self, Read as _, Write as _};
use std::os::fd::{AsRawFd as _, OwnedFd};

use rustix::fs::{MemfdFlags, SealFlags};
use rustix::io::Errno;

/// @brief The input of one execution, in a file that nobody can change.
///
/// @invariant The file has all the seals: its size and its contents are fixed,
/// and so is the list of seals.
#[derive(Debug)]
pub struct SealedInput {
    /// @brief The file.
    file: File,
}

impl SealedInput {
    /// @brief Copies an input to a new file and seals it.
    ///
    /// @param bytes The input. It can be empty.
    ///
    /// @return The file.
    ///
    /// @retval `Err(_)` The system has no descriptors or no memory left, or it
    /// does not support sealing.
    pub fn new(bytes: &[u8]) -> io::Result<Self> {
        let mut file = create("splicefuzz-input")?;
        file.write_all(bytes)?;
        rustix::fs::fcntl_add_seals(
            &file,
            SealFlags::SHRINK | SealFlags::GROW | SealFlags::WRITE | SealFlags::SEAL,
        )?;
        Ok(Self { file })
    }

    /// @brief Opens the input for a target.
    ///
    /// @return A read-only descriptor at the start of the file. It has an
    /// offset of its own: what the target does with it is not seen through any
    /// other descriptor.
    ///
    /// @retval `Err(_)` There are no descriptors left, or `/proc` is not
    /// mounted.
    pub fn reader(&self) -> io::Result<OwnedFd> {
        reopen(&self.file, OpenOptions::new().read(true)).map(OwnedFd::from)
    }
}

/// @brief A file of fixed size that receives what a target writes.
///
/// A write past the end fails for the target with `EPERM`. No signal is
/// raised, and nobody has to read while the target runs, so a target that
/// floods its output neither blocks nor fills the disk.
///
/// @invariant The size of the file is the capacity, and is sealed.
///
/// @note A single write that crosses the end can be refused as a whole, and then
/// none of it is kept. Linux 7.3 does that. What fits is kept only of the writes
/// before it.
#[derive(Debug)]
pub struct CappedCapture {
    /// @brief The file.
    file: File,
}

impl CappedCapture {
    /// @brief Creates an empty capture.
    ///
    /// @param capacity Its size in bytes. Memory is only used for what is
    /// written.
    ///
    /// @return The capture.
    ///
    /// @retval `Err(_)` The capacity is larger than a file can be, or the
    /// system has no descriptors left.
    pub fn new(capacity: u64) -> io::Result<Self> {
        let file = create("splicefuzz-stderr")?;
        file.set_len(capacity)?;
        rustix::fs::fcntl_add_seals(&file, SealFlags::SHRINK | SealFlags::GROW | SealFlags::SEAL)?;
        Ok(Self { file })
    }

    /// @brief Opens the capture for a target.
    ///
    /// @return A write-only descriptor at the start of the file.
    ///
    /// @retval `Err(_)` There are no descriptors left, or `/proc` is not
    /// mounted.
    pub fn writer(&self) -> io::Result<OwnedFd> {
        reopen(&self.file, OpenOptions::new().write(true)).map(OwnedFd::from)
    }

    /// @brief Reads what was written.
    ///
    /// The length is not taken from any offset, because the target controls the
    /// offset of its descriptor.
    ///
    /// @return The bytes up to the last one that is not zero. Zeros that the
    /// target wrote at the end cannot be told from the part of the file that it
    /// did not reach, and are left out.
    ///
    /// @retval `Err(_)` The file cannot be opened again or read.
    ///
    /// @warning The target wrote these bytes. A descendant that is still alive
    /// can go on writing, so two calls can give different results.
    pub fn contents(&self) -> io::Result<Vec<u8>> {
        let mut bytes = Vec::new();
        reopen(&self.file, OpenOptions::new().read(true))?.read_to_end(&mut bytes)?;
        let length = bytes
            .iter()
            .rposition(|byte| *byte != 0)
            .map_or(0, |last| last + 1);
        bytes.truncate(length);
        Ok(bytes)
    }
}

/// @brief Creates an anonymous file that can be sealed.
///
/// @param name Name that `/proc` shows for it.
///
/// @return The file, empty and open for reading and writing.
///
/// @retval `Err(_)` The kernel refuses.
pub(crate) fn create(name: &str) -> io::Result<File> {
    create_with(|flags| rustix::fs::memfd_create(name, flags))
}

/// @brief Creates an anonymous file with the strictest flags that the kernel
/// knows.
///
/// @param open Creates it with the flags it is given.
///
/// @return The file.
///
/// @retval `Err(_)` The kernel refuses for a reason other than the flags.
fn create_with(open: impl Fn(MemfdFlags) -> Result<OwnedFd, Errno>) -> io::Result<File> {
    let flags = MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING;
    // Nothing in these files is meant to be executed. Before Linux 6.3 there is
    // no flag to say so, and an unknown flag is an invalid argument.
    let file = match open(flags | MemfdFlags::NOEXEC_SEAL) {
        Err(Errno::INVAL) => open(flags)?,
        result => result?,
    };
    Ok(File::from(file))
}

/// @brief Opens a file again, with an offset and an access mode of its own.
///
/// @param file The file.
///
/// @param options The access mode.
///
/// @return The new descriptor, which is closed when a program is executed.
///
/// @retval `Err(_)` There are no descriptors left, or `/proc` is not mounted.
fn reopen(file: &File, options: &OpenOptions) -> io::Result<File> {
    options.open(format!("/proc/self/fd/{}", file.as_raw_fd()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_kernel_without_the_no_exec_flag_gets_the_file_without_it() {
        let file = create_with(|flags| {
            if flags.contains(MemfdFlags::NOEXEC_SEAL) {
                return Err(Errno::INVAL);
            }
            rustix::fs::memfd_create("old-kernel", flags)
        })
        .unwrap();
        let seals = rustix::fs::fcntl_get_seals(&file).unwrap();
        assert!(!seals.contains(SealFlags::EXEC));
        rustix::fs::fcntl_add_seals(&file, SealFlags::GROW).unwrap();
    }

    #[test]
    fn any_other_refusal_is_reported() {
        let error = create_with(|_| Err(Errno::MFILE)).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(Errno::MFILE.raw_os_error()));
    }

    #[test]
    fn this_kernel_creates_files_that_cannot_be_executed() {
        let input = SealedInput::new(b"x").unwrap();
        let seals = rustix::fs::fcntl_get_seals(&input.file).unwrap();
        assert_eq!(
            seals,
            SealFlags::SHRINK
                | SealFlags::GROW
                | SealFlags::WRITE
                | SealFlags::SEAL
                | SealFlags::EXEC
        );
    }
}
