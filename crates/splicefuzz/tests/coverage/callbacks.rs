/*
 * @file callbacks.rs
 * @brief The runtime, called in ways that a real program rarely has.
 * @author Santiago Caicedo
 * @date 2026-12-26
 * @since 0.3.0
 * @copyright Apache-2.0
 */

//! @brief The runtime, called in ways that a real program rarely has.
//!
//! The program is `runtime-callbacks.c`. It and the runtime are built with
//! AddressSanitizer and UndefinedBehaviorSanitizer.

use splicefuzz_os::shared::SharedRegion;
use splicefuzz_os::spawn::Exit;
use splicefuzz_proto::ProtoError;
use splicefuzz_proto::layout::MAP_HEADER_LEN;

use crate::support::{LONG, Observed, Target, observe, target};

/// @brief Names a case of the program.
///
/// @param name The case.
///
/// @return The program with its case.
fn case(name: &str) -> Target {
    target("runtime-callbacks").env("CASE", name)
}

/// @brief Runs a case with a map of some positions.
///
/// @param name The case.
///
/// @param positions How many positions the map has.
///
/// @return What it left behind.
fn run(name: &str, positions: usize) -> Observed {
    let mut map = SharedRegion::new(MAP_HEADER_LEN + positions).unwrap();
    let ended = case(name).start(b"", Some(&map), None).wait(LONG);
    assert_eq!((ended.exit, ended.stderr.as_str()), (Exit::Code(0), ""));
    observe(ended, &mut map)
}

#[test]
fn a_module_that_registers_again_keeps_its_numbers() {
    let seen = run("", 9);
    assert_eq!(
        seen.ended.stdout,
        "first 1 2 3 4 5\nsecond 6 7 8\nlate 0 0\n"
    );
    assert_eq!(seen.counts, [1, 1, 0, 0, 0, 0, 0, 0, 1]);
    assert_eq!((seen.header.guards, seen.header.late_guards), (8, 2));
    assert!(seen.header.flags.has_late_module());
    assert_eq!(case("").guards(), 8);
}

#[test]
fn addresses_that_do_not_belong_to_the_guards_are_left_out() {
    let table = case("").table();
    let known = |table: &splicefuzz_proto::AddressTable| -> Vec<bool> {
        (1..=8).map(|guard| table.locate(guard).is_some()).collect()
    };
    assert_eq!(known(&table), [true; 8]);
    let functions = (1..=8).filter(|guard| table.locate(*guard).unwrap().is_function);
    assert_eq!(functions.collect::<Vec<_>>(), [1, 6]);

    // Two addresses for three guards: nothing says which ones they are.
    let table = case("mismatch").table();
    assert_eq!(
        known(&table),
        [true, true, true, true, true, false, false, false]
    );
}

#[test]
fn modules_beyond_the_limit_share_position_0() {
    // 300 modules with 2 guards each, and 256 are remembered.
    let seen = run("many", 601);
    assert_eq!(seen.ended.stdout, "255 511 512\n256 0 0\n");
    assert_eq!(seen.header.guards, 600);
    let flags = seen.header.flags;
    assert!(flags.exceeds_modules() && flags.is_fixed() && !flags.lacks_room());
    assert_eq!((seen.counts[0], seen.counts[512]), (1, 1));
    assert_eq!(seen.reached().len(), 2);
}

#[test]
fn more_guards_than_a_number_can_count_are_not_touched() {
    let seen = run("huge", 6);
    assert_eq!(seen.header.guards, 5);
    assert!(seen.header.flags.lacks_room());
    assert!(!seen.header.flags.exceeds_modules());
    assert_eq!(case("huge").greet().1, Ok::<u32, ProtoError>(5));
}
