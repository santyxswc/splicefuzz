/*
 * @file tests.rs
 * @brief Tests of the lists of children and of the limit of rounds.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

//! @brief Tests of the lists of children and of the limit of rounds.

use std::fs;
use std::path::PathBuf;

use super::*;

/// @brief Creates a directory with the form of `/proc/self/task`.
fn tasks(name: &str, threads: &[Option<&str>]) -> PathBuf {
    let root = std::env::temp_dir().join(format!("tasks-{name}-{}", std::process::id()));
    for (index, children) in threads.iter().enumerate() {
        let thread = root.join(index.to_string());
        fs::create_dir_all(&thread).unwrap();
        if let Some(children) = children {
            fs::write(thread.join("children"), children).unwrap();
        }
    }
    root
}

#[test]
fn a_kernel_without_the_lists_is_unsupported() {
    let root = tasks("unsupported", &[None, None]);
    let error = sweep(&[], &root, Numbers::Own, MAX_ROUNDS).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::Unsupported);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn the_lists_of_all_threads_are_joined_and_an_ended_thread_is_skipped() {
    let root = tasks("joined", &[Some("5 6 "), None, Some(""), Some("7 ")]);
    let mut found: Vec<i32> = children(&root)
        .unwrap()
        .into_iter()
        .map(|pid| pid.as_raw_nonzero().get())
        .collect();
    found.sort_unstable();
    assert_eq!(found, [5, 6, 7]);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn a_list_that_is_not_made_of_pids_is_an_error() {
    let root = tasks("malformed", &[Some("5 x ")]);
    let error = children(&root).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn a_sweep_without_rounds_left_is_not_complete() {
    let root = tasks("rounds", &[Some("")]);
    let none = sweep(&[], &root, Numbers::Own, 0).unwrap();
    assert_eq!((none.rounds, none.complete), (0, false));
    let one = sweep(&[], &root, Numbers::Own, 1).unwrap();
    assert_eq!((one.rounds, one.complete), (1, true));
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn the_number_of_a_child_in_its_own_namespace_is_the_last_one() {
    let number = |status: &[u8]| last_number(status).map(|pid| pid.as_raw_nonzero().get());
    let status = b"Name:\ta\\nNSpid:\t9\nPid:\t41\nNSpid:\t41\t7\t2\nNSpgid:\t5\n";
    assert_eq!(number(status), Some(2));
    assert_eq!(number(b"Pid:\t41\nNSpid:\t41\n"), Some(41));
    for status in [&b""[..], b"NSpid:\n", b"NSpid:\t4\tx\n", b"Pid:\t3\n"] {
        assert_eq!(number(status), None);
    }
    // This process has the same number in its own list and outside of none.
    let own = rustix::process::getpid();
    assert_eq!(inside(own).unwrap(), own);
}
