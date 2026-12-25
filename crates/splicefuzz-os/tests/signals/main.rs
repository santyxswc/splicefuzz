/*
 * @file main.rs
 * @brief Sends the signals that ask for a stop to this process.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

//! @brief Sends the signals that ask for a stop to this process.
//!
//! It is a program of its own with a single test: a handler belongs to the whole
//! process, and a signal would end the other tests if something went wrong.

#![cfg(target_os = "linux")]

use std::time::{Duration, Instant};

use rustix::process::{Signal, getpid, kill_process};
use splicefuzz_os::signal::StopRequest;

/// @brief Tells whether this process has a handler for a signal.
///
/// @param signal The signal.
///
/// @return Whether the kernel would call one.
fn is_caught(signal: Signal) -> bool {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let mask = status
        .lines()
        .find_map(|line| line.strip_prefix("SigCgt:"))
        .unwrap();
    let mask = u64::from_str_radix(mask.trim(), 16).unwrap();
    mask >> (signal.as_raw() - 1) & 1 == 1
}

/// @brief Sends a signal to this process and waits until its handler has run.
///
/// @param signal The signal.
fn send(signal: Signal) {
    kill_process(getpid(), signal).unwrap();
    // Another thread can be the one that gets it. The kernel takes the handler
    // away when it is called.
    let start = Instant::now();
    while is_caught(signal) {
        assert!(
            start.elapsed() < Duration::from_secs(60),
            "it never arrived"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
}

#[test]
fn the_first_signal_asks_and_the_second_would_end_the_process() {
    for signal in [Signal::INT, Signal::TERM] {
        assert!(!is_caught(signal));
    }
    let stop = StopRequest::install().unwrap();
    for signal in [Signal::INT, Signal::TERM] {
        assert!(is_caught(signal));
    }
    assert!(!stop.is_requested());

    send(Signal::INT);
    let start = Instant::now();
    while !stop.is_requested() {
        assert!(start.elapsed() < Duration::from_secs(60), "no request");
    }
    // `send` returned, so SIGINT has its default effect again. SIGTERM still
    // has its handler, and this process survives it.
    send(Signal::TERM);
    assert!(stop.is_requested());

    // Installed again, it catches both again and remembers the request.
    let again = StopRequest::install().unwrap();
    assert!(is_caught(Signal::INT) && is_caught(Signal::TERM));
    assert!(again.is_requested());
}
