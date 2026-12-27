/*
 * @file shared.rs
 * @brief Tests of the memory that is shared with a target.
 * @author Santiago Caicedo
 * @date 2026-12-26
 * @since 0.3.0
 * @copyright Apache-2.0
 */

//! @brief Tests of the memory that is shared with a target.
//!
//! The other side writes through the file here. Real targets that map it are in
//! `testing/e2e`.

use std::fs::File;
use std::os::unix::fs::FileExt as _;

use rustix::fs::{FallocateFlags, SealFlags};
use rustix::io::Errno;
use splicefuzz_os::shared::{OutOfRange, SharedRegion};

/// @brief Reads a whole region.
///
/// @param region The region.
///
/// @return The bytes.
fn contents(region: &SharedRegion) -> Vec<u8> {
    let mut bytes = vec![0xff; region.len()];
    region.copy(0, &mut bytes).unwrap();
    bytes
}

#[test]
fn what_the_other_side_writes_is_taken_once() {
    let mut region = SharedRegion::new(10_000).unwrap();
    assert_eq!(region.len(), 10_000);
    assert_eq!(contents(&region), [0; 10_000]);

    let other = File::from(region.descriptor().unwrap());
    other.write_all_at(b"header", 0).unwrap();
    other.write_all_at(b"counts", 4097).unwrap();
    let mut counts = [0xff; 100];
    region.take(4096, &mut counts).unwrap();
    assert_eq!(&counts[..8], b"\0counts\0");
    region.take(4096, &mut counts).unwrap();
    assert_eq!(counts, [0; 100]);

    assert!(contents(&region).starts_with(b"header\0"));
    region.clear(0, 4096).unwrap();
    assert_eq!(contents(&region), [0; 10_000]);
    let mut seen = [1; 8];
    other.read_exact_at(&mut seen, 0).unwrap();
    assert_eq!(seen, [0; 8]);
}

#[test]
fn a_word_for_the_other_side_goes_to_its_place_and_nowhere_else() {
    let mut region = SharedRegion::new(4096).unwrap();
    let other = File::from(region.descriptor().unwrap());
    region.write(12, &7_u32.to_ne_bytes()).unwrap();
    region.write(4096, b"").unwrap();
    let mut expected = vec![0; 4096];
    expected[12..16].copy_from_slice(&7_u32.to_ne_bytes());
    assert_eq!(contents(&region), expected);
    let mut seen = vec![0; 4096];
    other.read_exact_at(&mut seen, 0).unwrap();
    assert_eq!(seen, expected);
    for (offset, bytes) in [(4093, &[1; 4][..]), (4096, &[1]), (usize::MAX, &[1; 2])] {
        let refused = region.write(offset, bytes).unwrap_err();
        let inner = refused.get_ref().unwrap().downcast_ref::<OutOfRange>();
        assert_eq!(inner.unwrap().offset, offset);
    }
    assert_eq!(contents(&region), expected);
}

#[test]
fn the_other_side_cannot_change_the_size_or_the_seals() {
    let region = SharedRegion::new(8192).unwrap();
    let other = File::from(region.descriptor().unwrap());
    let refused = |error: std::io::Error| error.raw_os_error() == Some(1);
    assert!(refused(other.set_len(0).unwrap_err()));
    assert!(refused(other.set_len(8191).unwrap_err()));
    assert!(refused(other.set_len(1 << 20).unwrap_err()));
    for seal in [SealFlags::WRITE, SealFlags::FUTURE_WRITE, SealFlags::GROW] {
        let error = rustix::fs::fcntl_add_seals(&other, seal).unwrap_err();
        assert_eq!(error, Errno::PERM);
    }
    // It can give the pages back, and then they are zeros and not a SIGBUS.
    other.write_all_at(b"x", 5000).unwrap();
    let hole = FallocateFlags::PUNCH_HOLE | FallocateFlags::KEEP_SIZE;
    rustix::fs::fallocate(&other, hole, 0, 8192).unwrap();
    assert_eq!(contents(&region), [0; 8192]);
}

#[test]
fn the_region_ends_where_it_ends() {
    let mut region = SharedRegion::new(4097).unwrap();
    let mut two = [0; 2];
    let refused = Err(OutOfRange {
        offset: 4096,
        len: 2,
        region: 4097,
    });
    assert_eq!(region.copy(4096, &mut two), refused);
    assert_eq!(region.take(4096, &mut two), refused);
    assert_eq!(region.clear(4096, 2), refused);
    region.take(4096, &mut two[..1]).unwrap();
}

#[test]
fn a_size_that_no_region_can_have_is_an_error() {
    for len in [0, usize::MAX, usize::MAX / 2] {
        assert!(SharedRegion::new(len).is_err(), "{len}");
    }
}

#[test]
fn a_region_can_go_to_another_thread() {
    let region = SharedRegion::new(4096).unwrap();
    let region = std::thread::spawn(move || region).join().unwrap();
    assert_eq!(contents(&region), [0; 4096]);
}
