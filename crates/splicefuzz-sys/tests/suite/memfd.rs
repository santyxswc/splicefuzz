/*
 * @file memfd.rs
 * @brief Tests of the sealed files.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

//! @brief Tests of the sealed files.

use std::fs::{File, OpenOptions};
use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
use std::os::fd::AsRawFd as _;

use splicefuzz_sys::memfd::{CappedCapture, SealedInput};

const EPERM: Option<i32> = Some(1);

/// @brief Opens a descriptor again with every right, as a target would.
///
/// @param file The file, open in any mode.
///
/// @return The same file, with an offset of its own.
fn reopened(file: &File) -> File {
    OpenOptions::new()
        .read(true)
        .write(true)
        .open(format!("/proc/self/fd/{}", file.as_raw_fd()))
        .unwrap()
}

#[test]
fn an_input_is_read_back_as_it_was_given() {
    let all: Vec<u8> = (0..=u8::MAX).cycle().take(100_000).collect();
    for bytes in [&b""[..], b"x", &all] {
        let input = SealedInput::new(bytes).unwrap();
        let mut read = Vec::new();
        File::from(input.reader().unwrap())
            .read_to_end(&mut read)
            .unwrap();
        assert_eq!(read, bytes);
    }
}

#[test]
fn readers_share_no_offset() {
    let input = SealedInput::new(b"abc").unwrap();
    let mut first = File::from(input.reader().unwrap());
    first.seek(SeekFrom::End(0)).unwrap();
    let mut read = String::new();
    File::from(input.reader().unwrap())
        .read_to_string(&mut read)
        .unwrap();
    assert_eq!(read, "abc");
}

#[test]
fn an_input_cannot_be_changed_by_whoever_can_read_it() {
    let input = SealedInput::new(b"abc").unwrap();
    let mut reader = File::from(input.reader().unwrap());
    assert!(reader.write_all(b"x").is_err());
    let mut file = reopened(&reader);
    assert_eq!(file.write(b"x").unwrap_err().raw_os_error(), EPERM);
    assert_eq!(file.set_len(1).unwrap_err().raw_os_error(), EPERM);
    assert_eq!(file.set_len(9).unwrap_err().raw_os_error(), EPERM);
    let mut read = String::new();
    file.read_to_string(&mut read).unwrap();
    assert_eq!(read, "abc");
}

#[test]
fn a_capture_can_be_filled_to_the_last_byte_and_not_beyond() {
    for capacity in [8192, 4096 + 100] {
        let capture = CappedCapture::new(capacity).unwrap();
        assert_eq!(capture.contents().unwrap(), b"");
        let mut writer = File::from(capture.writer().unwrap());
        let mut written = 0;
        let mut size = 1000;
        while size > 0 {
            match writer.write(&vec![b'x'; size]) {
                Ok(count) => written += count as u64,
                Err(error) => {
                    assert_eq!(error.raw_os_error(), EPERM);
                    size /= 2;
                }
            }
        }
        assert_eq!(written, capacity);
        assert_eq!(capture.contents().unwrap().len() as u64, capacity);
    }
}

#[test]
fn a_write_across_the_end_never_writes_beyond_it() {
    // How much of it is kept depends on the kernel: Linux 7.3 refuses the whole
    // write, and one that copies page by page keeps the pages before the end.
    let capture = CappedCapture::new(4096 + 100).unwrap();
    let mut writer = File::from(capture.writer().unwrap());
    match writer.write(&[b'x'; 5000]) {
        Ok(count) => assert_eq!(count, 4096),
        Err(error) => assert_eq!(error.raw_os_error(), EPERM),
    }
    assert!(capture.contents().unwrap().len() <= 4096);
}

#[test]
fn a_capture_of_no_bytes_accepts_none() {
    let capture = CappedCapture::new(0).unwrap();
    let mut writer = File::from(capture.writer().unwrap());
    assert!(writer.write(b"x").is_err());
    assert_eq!(capture.contents().unwrap(), b"");
}

#[test]
fn the_length_of_a_capture_does_not_depend_on_the_offset_of_the_writer() {
    let capture = CappedCapture::new(4096).unwrap();
    let mut writer = File::from(capture.writer().unwrap());
    writer.write_all(b"a\0b\0\0").unwrap();
    writer.seek(SeekFrom::Start(4000)).unwrap();
    assert_eq!(capture.contents().unwrap(), b"a\0b");
    writer.seek(SeekFrom::Start(0)).unwrap();
    assert_eq!(capture.contents().unwrap(), b"a\0b");
}

#[test]
fn the_size_of_a_capture_is_fixed() {
    let capture = CappedCapture::new(4096).unwrap();
    let file = reopened(&File::from(capture.writer().unwrap()));
    assert_eq!(file.set_len(0).unwrap_err().raw_os_error(), EPERM);
    assert_eq!(file.set_len(1 << 40).unwrap_err().raw_os_error(), EPERM);
}

#[test]
fn a_capacity_that_no_file_can_have_is_refused() {
    assert!(CappedCapture::new(u64::MAX).is_err());
}
