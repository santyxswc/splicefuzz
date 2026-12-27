/*
 * @file uniform.rs
 * @brief A campaign without the scheduler and without trimming is the one of 0.4.0.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.5.0
 * @copyright Apache-2.0
 */

//! @brief A campaign without the scheduler and without trimming is the one of 0.4.0.
//!
//! The numbers here were written down with the code of 0.4.0, before it had
//! another scheduler. They are what lets a reader compare the two: whatever a
//! campaign with the defaults does better or worse comes from the scheduler and
//! from trimming, and from nothing else.

use splicefuzz_core::lineage::encode;
use splicefuzz_engine::campaign;
use splicefuzz_synthetic::{SyntheticTarget, ports};

use crate::support::{SEEDS, executions, havoc};

/// @brief Adds bytes to a checksum, which is FNV-1a with 64 bits.
///
/// @param sum The checksum so far.
///
/// @param bytes The bytes. Their length counts too.
///
/// @return The new checksum.
fn add(sum: u64, bytes: &[u8]) -> u64 {
    let length = u64::try_from(bytes.len()).unwrap().to_le_bytes();
    length.iter().chain(bytes).fold(sum, |sum, byte| {
        (sum ^ u64::from(*byte)).wrapping_mul(0x0100_0000_01b3)
    })
}

/// @brief Runs a campaign on a target with a word, loops, positions that change
/// and a crash.
///
/// @param seed The seed.
///
/// @return How many entries were added, how many findings were saved, and the
/// checksum of all their bytes and records.
fn saved(seed: u64) -> (usize, usize, u64) {
    let target = SyntheticTarget::new()
        .stages(6, "FUZZ")
        .loops(b'/')
        .loops(b' ')
        .flickers(3)
        .crashes(11, |input| input.first().is_some_and(|byte| *byte >= 0xf0));
    let mut ports = ports(target, SEEDS, havoc());
    campaign(&mut ports, &executions(seed, 20_000)).unwrap();
    let mut sum = 0xcbf2_9ce4_8422_2325;
    for (number, lineage) in (3..).zip(&ports.corpus.added) {
        let entry = splicefuzz_core::lineage::EntryId::new(number);
        sum = add(sum, ports.corpus.bytes(entry));
        sum = add(sum, encode(lineage).as_bytes());
    }
    for found in &ports.findings.saved {
        sum = add(sum, &found.execution.to_le_bytes());
        sum = add(sum, &found.input);
        sum = add(sum, encode(&found.lineage).as_bytes());
    }
    (ports.corpus.added.len(), ports.findings.saved.len(), sum)
}

#[test]
fn it_saves_what_0_4_0_saved() {
    assert_eq!(
        [1, 2, 3].map(saved),
        [
            (10, 8, 10_539_889_126_531_054_876),
            (12, 8, 9_243_109_387_644_494_984),
            (12, 8, 17_015_713_458_620_236_938),
        ]
    );
}
