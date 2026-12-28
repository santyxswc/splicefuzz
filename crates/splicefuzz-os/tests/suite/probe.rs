/*
 * @file probe.rs
 * @brief Tests of the facts about the host.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

//! @brief Tests of the facts about the host.

use splicefuzz_core::Signal;
use splicefuzz_os::memfd::CappedCapture;
use splicefuzz_os::probe;
use splicefuzz_os::spawn::Exit;

use crate::support::{LONG, script, supervisor};

#[test]
fn what_the_executor_needs_is_there() {
    assert!(probe::has_pidfd());
    assert!(probe::has_child_subreaper());
}

#[test]
fn every_fact_can_be_read() {
    probe::core_pattern().unwrap();
    probe::cpu_governor().unwrap();
    probe::memory_control().unwrap();
    let release = probe::kernel_release().unwrap();
    assert!(release.starts_with(|first: char| first.is_ascii_digit()));
    assert!(!release.contains('\n'));
    assert_ne!(probe::landlock_abi().unwrap(), Some(0));
}

#[test]
fn the_names_of_the_signals_agree_with_the_shell() {
    let capture = CappedCapture::new(4096).unwrap();
    let list = "i=1; while [ $i -le 31 ]; do kill -l $i >&2; i=$((i+1)); done";
    let mut launch = script(list, &capture);
    launch.program = "/bin/bash".into();
    let running = supervisor().spawn(launch).unwrap();
    assert_eq!(running.wait(LONG).unwrap(), Exit::Code(0));
    let expected = crate::support::text(&capture);
    let names: Vec<String> = (1..=31)
        .filter_map(Signal::new)
        .filter_map(probe::signal_name)
        .map(|name| name.trim_start_matches("SIG").to_owned())
        .collect();
    let expected: Vec<&str> = expected.lines().collect();
    assert_eq!(names, expected);
    assert!(
        (32..=64)
            .filter_map(Signal::new)
            .all(|signal| probe::signal_name(signal).is_none())
    );
}
