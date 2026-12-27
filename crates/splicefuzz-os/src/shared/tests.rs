/*
 * @file tests.rs
 * @brief Tests of the accesses to shared memory, on memory that is not shared.
 * @author Santiago Caicedo
 * @date 2026-12-26
 * @since 0.3.0
 * @copyright Apache-2.0
 */

//! @brief Tests of the accesses to shared memory, on memory that is not shared.
//!
//! They make no system call, so that Miri can run them.

use std::cell::UnsafeCell;

use super::*;

/// @brief Bytes in place of a mapping, aligned like one to more than a word.
#[repr(align(64))]
struct Simulated(UnsafeCell<[u8; 64]>);

impl Simulated {
    /// @brief Fills the memory with 1, 2, 3 and so on, with zeros from 24 to 31.
    fn new() -> Self {
        let bytes = std::array::from_fn(|at| {
            if (24..32).contains(&at) {
                0
            } else {
                u8::try_from(at + 1).unwrap()
            }
        });
        Self(UnsafeCell::new(bytes))
    }

    /// @brief Gives the same access that a region gives.
    fn memory(&self) -> Untrusted<'_> {
        Untrusted {
            base: NonNull::new(self.0.get().cast()).unwrap(),
            len: 64,
            memory: PhantomData,
        }
    }

    /// @brief Gives the contents, once nobody uses the access any more.
    fn into_bytes(self) -> [u8; 64] {
        self.0.into_inner()
    }
}

#[test]
fn every_range_is_copied_cleared_or_taken_and_nothing_around_it() {
    // Every start in the first words with every length: each combination of a
    // head, words and a tail, also when one of them is missing.
    // Miri is slow, and it needs each alignment only once.
    for offset in 0..if cfg!(miri) { 9 } else { 20 } {
        for len in (0..=44).filter(|len| !cfg!(miri) || len % 3 == 0) {
            let original = Simulated::new().into_bytes();
            let range = offset..offset + len;
            let mut without = original;
            without[range.clone()].fill(0);

            let simulated = Simulated::new();
            let mut out = vec![0xff; len];
            simulated
                .memory()
                .transfer::<false>(offset, &mut out)
                .unwrap();
            assert_eq!(out, original[range.clone()]);
            assert_eq!(simulated.into_bytes(), original);

            let simulated = Simulated::new();
            let mut out = vec![0xff; len];
            simulated
                .memory()
                .transfer::<true>(offset, &mut out)
                .unwrap();
            assert_eq!(out, original[range]);
            assert_eq!(simulated.into_bytes(), without);

            let simulated = Simulated::new();
            simulated.memory().clear(offset, len).unwrap();
            assert_eq!(simulated.into_bytes(), without);
        }
    }
}

#[test]
fn a_range_that_is_not_inside_changes_nothing() {
    let simulated = Simulated::new();
    for (offset, len) in [(0, 65), (64, 1), (65, 0), (60, 5), (usize::MAX, 2)] {
        let refused = Err(OutOfRange {
            offset,
            len,
            region: 64,
        });
        let mut out = vec![7; len];
        let memory = simulated.memory();
        assert_eq!(memory.transfer::<false>(offset, &mut out), refused);
        assert_eq!(memory.transfer::<true>(offset, &mut out), refused);
        assert_eq!(memory.clear(offset, len), refused);
        assert!(out.iter().all(|byte| *byte == 7));
    }
    assert_eq!(simulated.memory().clear(64, 0), Ok(()));
    assert_eq!(simulated.into_bytes(), Simulated::new().into_bytes());
}

#[test]
fn an_input_goes_to_the_start_and_nowhere_else() {
    let original = Simulated::new().into_bytes();
    for len in [0, 1, 7, 8, 63, 64, 65] {
        let simulated = Simulated::new();
        let memory = WriteOnly {
            base: NonNull::new(simulated.0.get().cast()).unwrap(),
            len: 64,
            memory: PhantomData,
        };
        let result = memory.fill(&vec![0xaa; len]);
        let mut expected = original;
        if len > 64 {
            let region = 64;
            let offset = 0;
            assert_eq!(
                result,
                Err(OutOfRange {
                    offset,
                    len,
                    region
                })
            );
        } else {
            assert_eq!(result, Ok(()));
            expected[..len].fill(0xaa);
        }
        assert_eq!(simulated.into_bytes(), expected);
    }
}

#[test]
#[cfg(not(miri))]
fn nobody_else_can_write_an_input() {
    use rustix::io::Errno;
    use std::os::unix::fs::FileExt as _;

    let mut region = InputRegion::new(4096).unwrap();
    region.fill(b"before").unwrap();
    let given = File::from(region.descriptor().unwrap());
    let again = memfd::reopen(&given, OpenOptions::new().read(true).write(true)).unwrap();
    let map = |file: &File, access| {
        // SAFETY: The kernel chooses the address, and nothing uses the mapping.
        let result =
            unsafe { rustix::mm::mmap(ptr::null_mut(), 4096, access, MapFlags::SHARED, file, 0) };
        result.map(|base| {
            // SAFETY: It is the mapping that was just made.
            let writable =
                unsafe { rustix::mm::mprotect(base, 4096, rustix::mm::MprotectFlags::WRITE) };
            // SAFETY: It is the same mapping, and nobody has its address.
            unsafe { rustix::mm::munmap(base, 4096) }.unwrap();
            writable
        })
    };
    for file in [&given, &again] {
        assert_eq!(map(file, ProtFlags::READ), Ok(Err(Errno::ACCESS)));
        assert!(map(file, ProtFlags::WRITE).is_err());
        assert!(file.write_all_at(b"x", 0).is_err());
        assert!(file.set_len(0).is_err());
        assert!(rustix::fs::fcntl_add_seals(file, SealFlags::WRITE).is_err());
        let hole = rustix::fs::FallocateFlags::PUNCH_HOLE | rustix::fs::FallocateFlags::KEEP_SIZE;
        assert!(rustix::fs::fallocate(file, hole, 0, 4096).is_err());
    }
    // The mapping from before the seal still works.
    region.fill(b"after!").unwrap();
    let mut seen = [0; 6];
    given.read_exact_at(&mut seen, 0).unwrap();
    assert_eq!(&seen, b"after!");
}

#[test]
fn an_error_says_which_range_and_which_region() {
    let error = OutOfRange {
        offset: 60,
        len: 5,
        region: 64,
    };
    assert_eq!(
        error.to_string(),
        "5 bytes at 60 are not inside the 64 bytes of the region"
    );
}
