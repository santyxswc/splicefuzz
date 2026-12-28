/*
 * @file roadblock_seeds.rs
 * @brief How many executions the roadblocks take over fifty seeds.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.5.0
 * @copyright Apache-2.0
 */

//! @brief How many executions the roadblocks take over fifty seeds.
//!
//! These are measurements and not tests: they print what `docs/roadblocks.md`
//! has, and pass whatever they find. CI does not run them:
//! `cargo nextest run --cargo-profile release --package splicefuzz-cli
//! --run-ignored only --success-output final -E 'test(/^roadblock_seeds::/)'`.

use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::Instant;

use crate::roadblocks::{COMPARED, GUIDED, Kind, Roadblock};

/// @brief The last seed. The first one is 1.
const LAST: u64 = 50;

/// @brief Campaigns at the same time.
const TOGETHER: usize = 4;

/// @brief Runs the campaigns of a roadblock and prints what they needed.
///
/// @param name The roadblock.
///
/// @param kinds How they look for the bug.
fn measure(name: &str, kinds: &[Kind]) {
    let roadblock = Roadblock::read(name);
    for kind in kinds {
        let start = Instant::now();
        let next = AtomicU64::new(1);
        let mut solved: Vec<(u64, Option<u64>)> = thread::scope(|scope| {
            let campaigns = || {
                let seeds = std::iter::repeat_with(|| next.fetch_add(1, Ordering::Relaxed));
                seeds
                    .take_while(|seed| *seed <= LAST)
                    .map(|seed| (seed, roadblock.solve(seed, *kind)))
                    .collect::<Vec<_>>()
            };
            let threads: Vec<_> = (0..TOGETHER).map(|_| scope.spawn(campaigns)).collect();
            let threads = threads.into_iter();
            threads.flat_map(|thread| thread.join().unwrap()).collect()
        });
        solved.sort_unstable();
        let in_order: Vec<_> = solved.iter().map(|(_, execution)| *execution).collect();
        // What was not solved is slower than all the others.
        let mut sorted: Vec<_> = in_order.iter().map(|it| it.unwrap_or(u64::MAX)).collect();
        sorted.sort_unstable();
        let at = |place: usize| match sorted[place] {
            u64::MAX => "none".to_owned(),
            execution => execution.to_string(),
        };
        println!(
            "{name} {kind:?}: {} of {LAST}, quickest {}, half under {}, 45 under {}, slowest {}, \
             in {:?}\n  {in_order:?}",
            in_order.iter().flatten().count(),
            at(0),
            at(25),
            at(45),
            at(49),
            start.elapsed()
        );
    }
}

/// @brief The switches one at a time, and what 0.4.0 did.
const SWITCHES: [Kind; 6] = [
    Kind::Guided("--block-sizes even"),
    Kind::Guided("--no-splice"),
    Kind::Guided("--block-sizes even --no-splice"),
    Kind::Guided("--walk"),
    Kind::Guided("--trim"),
    Kind::Guided("--schedule uniform --no-trim --block-sizes even"),
];

#[test]
#[ignore = "a measurement that takes minutes, and passes whatever it finds"]
fn configurations_of_magic_bytes() {
    measure("magic-bytes", &[GUIDED, Kind::Blind, COMPARED]);
}

#[test]
#[ignore = "a measurement that takes minutes, and passes whatever it finds"]
fn configurations_of_whole_word() {
    measure(
        "whole-word",
        &[Kind::Dictionary, GUIDED, Kind::Blind, COMPARED],
    );
}

#[test]
#[ignore = "a measurement that takes minutes, and passes whatever it finds"]
fn configurations_of_two_halves() {
    let alone = Kind::Guided("--no-splice");
    measure("two-halves", &[GUIDED, alone, Kind::Blind, COMPARED]);
}

#[test]
#[ignore = "a measurement that takes minutes, and passes whatever it finds"]
fn configurations_of_what_comparisons_solve() {
    for name in [
        "magic-32",
        "magic-64",
        "long-block",
        "string",
        "many-cases",
        "checksum",
    ] {
        measure(name, &[COMPARED, GUIDED, Kind::Blind]);
    }
}

#[test]
#[ignore = "a measurement that takes minutes, and passes whatever it finds"]
fn configurations_of_what_nothing_solves() {
    for name in ["decimal", "checksum-word"] {
        measure(name, &[COMPARED, GUIDED, Kind::Blind]);
    }
}

#[test]
#[ignore = "a measurement that takes minutes, and passes whatever it finds"]
fn switches_of_magic_bytes() {
    measure("magic-bytes", &SWITCHES);
}
