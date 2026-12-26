/*
 * @file counts.rs
 * @brief What an input reaches is in the map, however the target ends.
 * @author Santiago Caicedo
 * @date 2026-12-26
 * @since 0.3.0
 * @copyright Apache-2.0
 */

//! @brief What an input reaches is in the map, however the target ends.

use std::time::Duration;

use splicefuzz_core::Signal;
use splicefuzz_os::spawn::Exit;
use splicefuzz_proto::layout::MAP_HEADER_LEN;

use crate::support::{observe, target, visit_position};

/// @brief The end by a signal.
///
/// @param number Number of the signal.
///
/// @return The end.
fn signal(number: u8) -> Exit {
    Exit::Signal(Signal::new(number).unwrap())
}

#[test]
fn different_inputs_reach_different_positions() {
    let coverage = target("coverage");
    let [a, b, again] = [b"a", b"b", b"a"].map(|input| coverage.observe(input));
    assert_eq!((a.ended.exit, b.ended.exit), (Exit::Code(1), Exit::Code(2)));
    let (reached_a, reached_b) = (a.reached(), b.reached());
    assert!(reached_a.difference(&reached_b).next().is_some());
    assert!(reached_b.difference(&reached_a).next().is_some());
    assert!(reached_a.intersection(&reached_b).next().is_some());
    assert_eq!(again.counts, a.counts);

    // Every guard has a position of its own, so nothing is in the shared one.
    assert_eq!(a.counts[0], 0);
    assert_eq!(
        a.counts.len(),
        usize::try_from(coverage.guards()).unwrap() + 1
    );
    assert_eq!(a.header.guards, coverage.guards());
    let flags = a.header.flags;
    assert!(flags.is_fixed());
    assert!(!flags.has_late_module() && !flags.lacks_room() && !flags.exceeds_modules());
}

#[test]
fn a_count_grows_with_the_hits_and_stops_at_255() {
    let coverage = target("coverage");
    let visit = visit_position(&coverage);
    for rounds in [1, 2, 254, 255] {
        let seen = coverage.observe(&[b'l', rounds]);
        assert_eq!(seen.counts[visit], rounds);
    }
    // 1000 hits, which would be 232 if the byte wrapped around.
    assert_eq!(coverage.observe(b"s").counts[visit], 255);
    // Four threads at once can lose hits, but not all of 400 000.
    let threads = coverage.observe(b"t");
    assert_eq!(threads.ended.exit, Exit::Code(0));
    assert_eq!(threads.counts[visit], 255);
}

#[test]
fn the_counts_survive_every_way_to_end() {
    let coverage = target("coverage");
    let visit = visit_position(&coverage);
    for (input, exit) in [(b"c", signal(11)), (b"e", Exit::Code(3))] {
        let seen = coverage.observe(input);
        assert_eq!((seen.ended.exit, seen.counts[visit]), (exit, 1));
    }

    // It never ends. The deadline is over when the count is there, so the test
    // does not depend on how fast the machine is.
    let mut map = coverage.map();
    let started = coverage.start(b"h", Some(&map), None);
    let mut count = [0];
    while count == [0] {
        map.copy(MAP_HEADER_LEN + visit, &mut count).unwrap();
        std::thread::sleep(Duration::from_millis(1));
    }
    let seen = observe(started.wait(Duration::ZERO), &mut map);
    assert_eq!((seen.ended.exit, seen.counts[visit]), (Exit::TimedOut, 1));
}

#[test]
fn a_child_of_the_target_counts_too() {
    let coverage = target("coverage");
    let seen = coverage.observe(b"f");
    assert_eq!(seen.ended.exit, Exit::Code(0));
    let table = coverage.table();
    // `visit` in the parent, and `visit_in_child` in the child. `main` is the
    // third function.
    let functions = seen.reached().into_iter().filter(|at| {
        let guard = u32::try_from(*at).unwrap();
        table.locate(guard).unwrap().is_function
    });
    assert_eq!(functions.count(), 3);
}

#[test]
fn a_map_is_taken_and_used_again() {
    let coverage = target("coverage");
    let mut map = coverage.map();
    let mut first = None;
    for _ in 0..3 {
        map.clear(0, MAP_HEADER_LEN).unwrap();
        let ended = coverage
            .start(b"a", Some(&map), None)
            .wait(crate::support::LONG);
        let seen = observe(ended, &mut map);
        assert_eq!(
            *first.get_or_insert_with(|| seen.counts.clone()),
            seen.counts
        );
    }
}

#[test]
fn the_sanitizers_and_the_runtime_live_together() {
    // One byte past the end of a block, and the same block without that.
    let asan = target("coverage-asan");
    let fine = asan.observe(b"o0123456789abcdef");
    assert_eq!(fine.ended.exit, Exit::Code(0), "{}", fine.ended.stderr);
    let crash = asan.observe(b"o0123456789abcdefg");
    assert_eq!(crash.ended.exit, signal(6));
    assert!(crash.ended.stderr.contains("heap-buffer-overflow"));
    assert!(crash.reached().is_subset(&fine.reached()));
    assert!(!crash.reached().is_empty());

    let ubsan = target("coverage-ubsan");
    let fine = ubsan.observe(b"u\0");
    assert_eq!(fine.ended.stdout, "main\n2147483647\n");
    let crash = ubsan.observe(b"u\x01");
    assert_eq!(crash.ended.exit, signal(6), "{}", crash.ended.stderr);
    assert!(crash.ended.stderr.contains("signed integer overflow"));
    // The branch to the report is an edge.
    assert!(crash.reached().difference(&fine.reached()).next().is_some());

    // Here the sanitizers watch the runtime itself.
    let checked = target("coverage-checked");
    let visit = visit_position(&checked);
    for input in [b"s", b"t"] {
        let seen = checked.observe(input);
        assert_eq!(seen.ended.exit, Exit::Code(0), "{}", seen.ended.stderr);
        assert_eq!(seen.counts[visit], 255);
    }
}
