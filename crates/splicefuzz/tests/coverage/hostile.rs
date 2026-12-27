/*
 * @file hostile.rs
 * @brief A process that writes in the memory while the fuzzer reads it.
 * @author Santiago Caicedo
 * @date 2026-12-26
 * @since 0.3.0
 * @copyright Apache-2.0
 */

//! @brief A process that writes in the memory while the fuzzer reads it.
//!
//! The executor reads only after its sweep, so this is about what is below it.
//! The other attacks of `hostile-map.c` are tested through the executor, in
//! `testing/e2e`.

use splicefuzz_os::shared::SharedRegion;
use splicefuzz_os::spawn::{Exit, Supervisor};
use splicefuzz_proto::layout::MAP_HEADER_LEN;
use splicefuzz_proto::{MapHeader, decode_greeting};

use crate::support::{LONG, bytes, target};

/// @brief Size of the region. It is not a number of pages, so the
/// last one is used in part.
const LEN: usize = MAP_HEADER_LEN + 10_001;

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
fn a_child_that_outlives_the_target_can_write_while_the_fuzzer_reads() {
    let mut region = SharedRegion::new(LEN).unwrap();
    let hostile = target("hostile-map").arg("outlive");
    let ended = hostile.start(b"", Some(&region), None).wait(LONG);
    assert_eq!(ended.exit, Exit::Code(0), "{}", ended.stderr);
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
