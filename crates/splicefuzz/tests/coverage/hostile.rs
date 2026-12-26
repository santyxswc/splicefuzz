/*
 * @file hostile.rs
 * @brief Targets that attack the memory that they share with the fuzzer.
 * @author Santiago Caicedo
 * @date 2026-12-26
 * @since 0.3.0
 * @copyright Apache-2.0
 */

//! @brief Targets that attack the memory that they share with the fuzzer.
//!
//! The program is `hostile-map.c`, which has no runtime and no instrumentation.
//! Each test ends with a normal result or a typed error. A SIGBUS or a panic
//! would end the process of the test.

use splicefuzz_os::shared::SharedRegion;
use splicefuzz_os::spawn::{Exit, Supervisor};
use splicefuzz_proto::layout::{MAP_HEADER_LEN, table_len};
use splicefuzz_proto::{AddressTable, MapHeader, ProtoError, decode_greeting};

use crate::support::{Ended, LONG, bytes, target};

/// @brief Size of the region of these tests. It is not a number of pages, so the
/// last one is used in part.
const LEN: usize = MAP_HEADER_LEN + 10_001;

/// @brief Runs an attack.
///
/// @param words The attack and what it needs.
///
/// @return How it ended, and the region after it.
fn attack(words: &[&str]) -> (Ended, SharedRegion) {
    let region = SharedRegion::new(LEN).unwrap();
    let mut hostile = target("hostile-map");
    for word in words {
        hostile = hostile.arg(word);
    }
    let ended = hostile.start(b"", Some(&region), None).wait(LONG);
    assert_eq!(ended.exit, Exit::Code(0), "{words:?}: {}", ended.stderr);
    (ended, region)
}

/// @brief Uses all of a region in every way.
///
/// @param region The region.
///
/// @return The counts that were in it.
fn use_all(region: &mut SharedRegion) -> Vec<u8> {
    assert_eq!(bytes(region).len(), LEN);
    let mut counts = vec![0; LEN - MAP_HEADER_LEN];
    region.take(MAP_HEADER_LEN, &mut counts).unwrap();
    region.clear(0, LEN).unwrap();
    counts
}

#[test]
fn the_region_cannot_be_made_smaller_or_larger() {
    let (ended, mut region) = attack(&["resize"]);
    // Every attempt is refused with EPERM.
    assert_eq!(
        ended.stderr,
        "shrink 1\nshrink-by-one 1\ngrow 1\nallocate 1\ntruncate 1\nopen-and-truncate 1\n"
    );
    assert_eq!(decode_greeting(&bytes(&region), 7), Ok(7));
    use_all(&mut region);
}

#[test]
fn no_seal_can_be_added() {
    let (ended, region) = attack(&["seal"]);
    assert_eq!(ended.stderr, "write 1\nfuture-write 1\nshrink 1\n");
    // The next target can still map it and write.
    let ended = target("hostile-map")
        .arg("announce")
        .arg("9")
        .start(b"", Some(&region), None)
        .wait(LONG);
    assert_eq!(ended.exit, Exit::Code(0));
    assert_eq!(decode_greeting(&bytes(&region), 9), Ok(9));
}

#[test]
fn pages_that_the_target_gives_back_are_zeros() {
    let (ended, mut region) = attack(&["hole"]);
    assert_eq!(ended.stderr, "hole 0\n");
    assert_eq!(
        decode_greeting(&bytes(&region), 7),
        Err(ProtoError::NoMagic)
    );
    assert!(use_all(&mut region).iter().all(|count| *count == 0));
}

#[test]
fn a_false_number_of_guards_is_a_number_or_an_error() {
    let maximum = 1 << 20;
    for (said, expected) in [
        ("0", Err(ProtoError::NoGuards)),
        // Fewer than it has. The fuzzer makes a small region, and the rest of
        // the guards have no room in it.
        ("1", Ok(1)),
        ("1048576", Ok(maximum)),
        (
            "1048577",
            Err(ProtoError::TooManyGuards {
                guards: maximum + 1,
                maximum,
            }),
        ),
        (
            "0xffffffff",
            Err(ProtoError::TooManyGuards {
                guards: u32::MAX,
                maximum,
            }),
        ),
    ] {
        let (_, region) = attack(&["announce", said]);
        assert_eq!(decode_greeting(&bytes(&region), maximum), expected);
    }
}

#[test]
fn garbage_is_refused_or_is_only_numbers() {
    for seed in ["1", "2", "3", "4", "5", "6", "7", "8"] {
        let (_, mut region) = attack(&["garbage", seed]);
        assert_eq!(MapHeader::decode(&bytes(&region)), Err(ProtoError::NoMagic));
        assert!(use_all(&mut region).iter().any(|count| *count != 0));

        // The same behind the right start. Whatever it says, it is a value.
        let (_, region) = attack(&["garbage", seed, "believable"]);
        let copy = bytes(&region);
        let header = MapHeader::decode(&copy);
        assert!(!matches!(
            header,
            Err(ProtoError::NoMagic | ProtoError::Version { .. })
        ));
        if let Ok(guards) = decode_greeting(&copy, 1000) {
            assert!((1..=1000).contains(&guards));
        }
        // As a table it has no meaning for any number of guards.
        assert!(AddressTable::decode(&copy, 1).is_err());
        assert!(table_len(1).unwrap() > copy.len());
    }
}

#[test]
fn what_the_target_does_to_its_own_mapping_is_its_own_business() {
    let (ended, mut region) = attack(&["unmap"]);
    assert_eq!(ended.stderr, "protect 0\nreplace 0\nunmap 0\nclose 0\n");
    assert_eq!(decode_greeting(&bytes(&region), 7), Ok(7));
    assert!(use_all(&mut region).iter().all(|count| *count == 0));
}

#[test]
fn a_child_that_outlives_the_target_can_write_while_the_fuzzer_reads() {
    let (_, mut region) = attack(&["outlive"]);
    // The target has ended, and its child is out of its group. Until it writes
    // after a clear, nothing shows that it is still there.
    let mut writes = 0;
    while writes < 100 {
        let counts = use_all(&mut region);
        writes += usize::from(counts.iter().any(|count| *count != 0));
        // Any mixture of what it writes is an answer.
        let copy = bytes(&region);
        let _ = MapHeader::decode(&copy);
        if let Ok(guards) = decode_greeting(&copy, 1000) {
            assert!((1..=1000).contains(&guards));
        }
    }
    // The fuzzer finds it, and then the memory is quiet.
    let sweep = Supervisor::install().unwrap().reap_orphans().unwrap();
    assert!(sweep.complete);
    use_all(&mut region);
    assert!(bytes(&region).iter().all(|byte| *byte == 0));
}
