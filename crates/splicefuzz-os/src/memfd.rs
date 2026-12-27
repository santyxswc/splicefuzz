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
//! `/proc/self/fd`, and the seals still hold. [`InputFile`] is the exception: it
//! has to be written again, so nothing stops the target from writing to it.

use std::fs::{File, OpenOptions};
use std::io::{self, Write as _};
use std::os::fd::{AsRawFd as _, OwnedFd};
use std::os::unix::fs::FileExt as _;

use rustix::fs::{FallocateFlags, MemfdFlags, SealFlags, SeekFrom};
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

/// @brief The input of a target that is started once and reads many inputs, one
/// after the other.
///
/// The target and all its children share one open file, so the fuzzer can put
/// them back at the start before each input.
///
/// @warning Unlike a [`SealedInput`], the target can change this file, also while
/// it reads it: a seal against writing would stop the fuzzer too. It can only
/// damage its own input. Nothing that the fuzzer keeps is read from here.
///
/// @invariant No seal can be added to the file, so the target cannot stop the
/// next input from being written.
///
/// @example
///
/// ```
/// use std::io::Read as _;
///
/// use splicefuzz_os::memfd::InputFile;
///
/// let input = InputFile::new()?;
/// let mut target = std::fs::File::from(input.reader()?);
/// for bytes in ["a long input", "short"] {
///     input.replace(bytes.as_bytes())?;
///     let mut found = String::new();
///     target.read_to_string(&mut found)?;
///     assert_eq!(found, bytes);
/// }
/// # Ok::<(), std::io::Error>(())
/// ```
#[derive(Debug)]
pub struct InputFile {
    /// @brief The file, as the fuzzer writes it.
    file: File,
    /// @brief The file, as the target has it open.
    reader: File,
}

impl InputFile {
    /// @brief Creates an empty input.
    ///
    /// @return The file.
    ///
    /// @retval `Err(_)` There are no descriptors left, or `/proc` is not
    /// mounted.
    pub fn new() -> io::Result<Self> {
        let file = create("splicefuzz-input")?;
        rustix::fs::fcntl_add_seals(&file, SealFlags::SEAL)?;
        let reader = reopen(&file, OpenOptions::new().read(true))?;
        Ok(Self { file, reader })
    }

    /// @brief Opens the input for a target.
    ///
    /// @return A read-only descriptor. All the ones that this gives share one
    /// offset.
    ///
    /// @retval `Err(_)` There are no descriptors left.
    pub fn reader(&self) -> io::Result<OwnedFd> {
        self.reader.try_clone().map(OwnedFd::from)
    }

    /// @brief Puts another input in the file, and the target at its start.
    ///
    /// @param bytes The input. It can be empty.
    ///
    /// @return Nothing.
    ///
    /// @retval `Err(_)` There is no memory left.
    pub fn replace(&self, bytes: &[u8]) -> io::Result<()> {
        let len = u64::try_from(bytes.len()).map_err(io::Error::other)?;
        self.file.write_all_at(bytes, 0)?;
        self.file.set_len(len)?;
        rustix::fs::seek(&self.reader, SeekFrom::Start(0))?;
        Ok(())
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

    /// @brief Empties the capture, for a target that goes on writing to it.
    ///
    /// It costs little if nothing was written.
    ///
    /// @param writer What [`CappedCapture::writer`] gave. The target has a
    /// duplicate, and both share one offset, which goes back to the start.
    ///
    /// @return Nothing.
    ///
    /// @retval `Err(_)` The system refuses.
    pub fn restart(&self, writer: &OwnedFd) -> io::Result<()> {
        match rustix::fs::seek(&self.file, SeekFrom::Data(0)) {
            Err(Errno::NXIO) => {}
            Err(error) => return Err(error.into()),
            Ok(_) => rustix::fs::fallocate(
                &self.file,
                FallocateFlags::PUNCH_HOLE | FallocateFlags::KEEP_SIZE,
                0,
                self.file.metadata()?.len(),
            )?,
        }
        rustix::fs::seek(writer, SeekFrom::Start(0))?;
        Ok(())
    }

    /// @brief Reads what was written.
    ///
    /// The length is not taken from any offset, because the target controls the
    /// offset of its descriptor. It is asked of the file: what is after the last
    /// page that anybody wrote is not read, and would be zeros. So it costs little
    /// if little was written, wherever that is.
    ///
    /// @return The bytes up to the last one that is not zero. Zeros that the
    /// target wrote at the end cannot be told from the part of the file that it
    /// did not reach, and are left out.
    ///
    /// @retval `Err(_)` The file cannot be read.
    ///
    /// @warning The target wrote these bytes. A descendant that is still alive
    /// can go on writing, so two calls can give different results.
    pub fn contents(&self) -> io::Result<Vec<u8>> {
        let len = usize::try_from(self.end_of_data()?).map_err(io::Error::other)?;
        let mut bytes = vec![0; len];
        self.file.read_exact_at(&mut bytes, 0)?;
        let length = bytes
            .iter()
            .rposition(|byte| *byte != 0)
            .map_or(0, |last| last + 1);
        bytes.truncate(length);
        Ok(bytes)
    }

    /// @brief Finds the end of the last part of the file that is not a hole.
    ///
    /// The kernel says where the holes are. A target can leave many of them, but
    /// not more than one for each page of the file.
    ///
    /// @return The offset, or zero if there is no such part. Every byte from there
    /// on reads as zero.
    ///
    /// @retval `Err(_)` The system refuses.
    fn end_of_data(&self) -> io::Result<u64> {
        let mut end = 0;
        loop {
            // Only this process moves the offset of this descriptor.
            match rustix::fs::seek(&self.file, SeekFrom::Data(end)) {
                Err(Errno::NXIO) => return Ok(end),
                Err(error) => return Err(error.into()),
                Ok(start) => end = rustix::fs::seek(&self.file, SeekFrom::Hole(start))?,
            }
        }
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
pub(crate) fn reopen(file: &File, options: &OpenOptions) -> io::Result<File> {
    options.open(format!("/proc/self/fd/{}", file.as_raw_fd()))
}

#[cfg(test)]
mod tests {
    use std::io::Read as _;

    use super::*;

    /// @brief Reads a whole capture and drops the zeros at the end, which is what
    /// [`CappedCapture::contents`] has to give without reading all of it.
    ///
    /// @param capture The capture.
    ///
    /// @return The bytes.
    fn all_of(capture: &CappedCapture) -> Vec<u8> {
        let mut bytes = Vec::new();
        let mut file = reopen(&capture.file, OpenOptions::new().read(true)).unwrap();
        file.read_to_end(&mut bytes).unwrap();
        while bytes.last() == Some(&0) {
            bytes.pop();
        }
        bytes
    }

    #[test]
    fn nothing_is_hidden_wherever_it_is_written() {
        const PAGE: u64 = 4096;
        // The last page is not whole.
        const CAPACITY: u64 = 40 * PAGE + 100;
        let edges = [0, 1, PAGE - 1, PAGE, 7 * PAGE + 9, 40 * PAGE, CAPACITY - 1];
        // Every set of these places, in both orders, by a target that seeks.
        for set in 0_u32..1 << edges.len() {
            for backwards in [false, true] {
                let capture = CappedCapture::new(CAPACITY).unwrap();
                let target = File::from(capture.writer().unwrap());
                let mut places: Vec<u64> = (0..edges.len())
                    .filter(|bit| set & (1 << bit) != 0)
                    .map(|bit| edges[bit])
                    .collect();
                if backwards {
                    places.reverse();
                }
                for place in &places {
                    target.write_all_at(b"x", *place).unwrap();
                }
                let found = capture.contents().unwrap();
                assert_eq!(found, all_of(&capture), "{places:?}");
                let last = places.iter().max().map_or(0, |last| last + 1);
                assert_eq!(found.len() as u64, last);
            }
        }
    }

    #[test]
    fn what_a_target_does_to_the_holes_changes_nothing() {
        let capture = CappedCapture::new(1 << 20).unwrap();
        let target = File::from(capture.writer().unwrap());
        // A page that is reserved and not written, one that has only zeros, and
        // one that was written and is a hole again.
        rustix::fs::fallocate(&target, FallocateFlags::KEEP_SIZE, 1 << 19, 4096).unwrap();
        target.write_all_at(&[0; 5000], 600_000).unwrap();
        assert_eq!(capture.contents().unwrap(), b"");
        target.write_all_at(b"end", 900_000).unwrap();
        let hole = FallocateFlags::PUNCH_HOLE | FallocateFlags::KEEP_SIZE;
        rustix::fs::fallocate(&target, hole, 900_000 / 4096 * 4096, 4096).unwrap();
        assert_eq!(capture.contents().unwrap(), b"");
        target.write_all_at(b"here", 100).unwrap();
        // The most holes that fit: every other page.
        for page in (0..256).step_by(2) {
            target.write_all_at(b"x", page * 4096 + 7).unwrap();
        }
        let found = capture.contents().unwrap();
        assert_eq!(found, all_of(&capture));
        assert_eq!(found.len(), 254 * 4096 + 8);
    }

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
    fn a_target_cannot_stop_the_next_input() {
        let input = InputFile::new().unwrap();
        input.replace(b"first").unwrap();
        let target = File::from(input.reader().unwrap());
        assert!(target.write_all_at(b"x", 0).is_err());
        // It can open the file again, and damage its own input.
        let again = reopen(&target, OpenOptions::new().write(true)).unwrap();
        assert!(rustix::fs::fcntl_add_seals(&again, SealFlags::WRITE).is_err());
        again.set_len(1 << 16).unwrap();
        again.write_all_at(b"damage", 3).unwrap();
        input.replace(b"next").unwrap();
        let mut found = Vec::new();
        (&target).read_to_end(&mut found).unwrap();
        assert_eq!(found, b"next");
    }

    #[test]
    fn a_capture_starts_again_for_whoever_has_it_open() {
        let capture = CappedCapture::new(1 << 16).unwrap();
        let writer = capture.writer().unwrap();
        let mut target = File::from(writer.try_clone().unwrap());
        capture.restart(&writer).unwrap();
        for text in ["a long line", "short", ""] {
            target.write_all(text.as_bytes()).unwrap();
            assert_eq!(capture.contents().unwrap(), text.as_bytes());
            capture.restart(&writer).unwrap();
            assert_eq!(capture.contents().unwrap(), b"");
        }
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
