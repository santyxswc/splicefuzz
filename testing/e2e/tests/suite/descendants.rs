/*
 * @file descendants.rs
 * @brief Processes that a target tries to leave behind.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

//! @brief Processes that a target tries to leave behind.

use splicefuzz_core::Verdict;

use crate::support::{command, completed, exists, patient, run, run_until_printed, text};

#[test]
fn a_target_that_ends_leaves_nothing_behind() {
    for (name, count) in [("same-group", 2), ("new-session", 3)] {
        let (verdict, executor) = run(command(name, &["exit"]), patient(), b"");
        assert_eq!(verdict, completed(0), "{name}");
        let text = text(&executor);
        let pids: Vec<&str> = text.split_whitespace().collect();
        assert_eq!(pids.len(), count, "{name}: {pids:?}");
        assert!(executor.last_sweep().unwrap().complete);
        for pid in pids {
            assert!(!exists(pid), "{name}: {pid} is still there");
        }
    }
}

#[test]
fn a_target_that_times_out_leaves_nothing_behind() {
    for (name, count) in [("same-group", 2), ("new-session", 3), ("leave-group", 2)] {
        let (verdict, executor) = run_until_printed(&command(name, &["hang"]), count);
        assert_eq!(verdict, Verdict::TimedOut, "{name}");
        assert!(executor.last_sweep().unwrap().complete);
        for pid in text(&executor).split_whitespace() {
            assert!(!exists(pid), "{name}: {pid} is still there");
        }
    }
}
