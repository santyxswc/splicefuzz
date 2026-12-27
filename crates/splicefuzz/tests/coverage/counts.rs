/*
 * @file counts.rs
 * @brief What an input reached is in the map when a deadline ends the target.
 * @author Santiago Caicedo
 * @date 2026-12-26
 * @since 0.3.0
 * @copyright Apache-2.0
 */

//! @brief What an input reached is in the map when a deadline ends the target.
//!
//! The other ways to end are tested through the executor, in `testing/e2e`. This
//! one needs to look at the map while the target runs.

use std::time::Duration;

use splicefuzz_os::spawn::Exit;
use splicefuzz_proto::layout::MAP_HEADER_LEN;

use crate::support::{observe, target, visit_position};

#[test]
fn the_counts_survive_a_deadline() {
    let coverage = target("coverage");
    let visit = visit_position(&coverage);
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
