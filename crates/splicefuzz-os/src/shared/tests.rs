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
