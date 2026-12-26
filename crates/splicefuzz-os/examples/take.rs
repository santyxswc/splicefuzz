/*
 * @file take.rs
 * @brief Measures how long it takes to empty a map of counts.
 * @author Santiago Caicedo
 * @date 2026-12-26
 * @since 0.3.0
 * @copyright Apache-2.0
 */

//! @brief Measures how long it takes to empty a map of counts.
//!
//! `SharedRegion::take` goes word by word. It is compared with a pass that goes
//! byte by byte over memory of its own, which is what it costs at least. Run it
//! with `cargo run --release --package splicefuzz-os --example take`.

use std::fs::File;
use std::hint::black_box;
use std::io;
use std::os::unix::fs::FileExt as _;
use std::sync::atomic::{AtomicU8, Ordering};
use std::time::{Duration, Instant};

use splicefuzz_os::shared::SharedRegion;

/// @brief One of how many bytes has a count: 2 %.
const SPACING: usize = 50;

/// @brief Repetitions of each measure. The median is what is printed.
const ROUNDS: usize = 2001;

/// @brief Gives the median of some times.
///
/// @param times The times.
///
/// @return The one in the middle.
fn median(mut times: Vec<Duration>) -> Duration {
    times.sort_unstable();
    times[times.len() / 2]
}

/// @brief Measures one size, and prints a line.
///
/// @param len How many counts there are.
///
/// @return Nothing.
///
/// @retval `Err(_)` There is no memory for the region.
fn measure(len: usize) -> io::Result<()> {
    let counts: Vec<u8> = (0..len)
        .map(|at| u8::from(at.is_multiple_of(SPACING)))
        .collect();
    let mut out = vec![0; len];

    let mut region = SharedRegion::new(len)?;
    let target = File::from(region.descriptor()?);
    let mut words = Vec::with_capacity(ROUNDS);
    for _ in 0..ROUNDS {
        target.write_all_at(&counts, 0)?;
        let start = Instant::now();
        region
            .take(0, black_box(&mut out))
            .map_err(io::Error::other)?;
        words.push(start.elapsed());
        assert_eq!(out, counts);
    }

    let memory: Vec<AtomicU8> = (0..len).map(|_| AtomicU8::new(0)).collect();
    let mut bytes = Vec::with_capacity(ROUNDS);
    for _ in 0..ROUNDS {
        for (cell, count) in memory.iter().zip(&counts) {
            cell.store(*count, Ordering::Relaxed);
        }
        let start = Instant::now();
        for (out, cell) in black_box(&mut out).iter_mut().zip(&memory) {
            *out = cell.load(Ordering::Relaxed);
            if *out != 0 {
                cell.store(0, Ordering::Relaxed);
            }
        }
        bytes.push(start.elapsed());
        assert_eq!(out, counts);
    }

    let (words, bytes) = (median(words), median(bytes));
    println!("{len:>8} bytes: by words {words:>10.2?}, by bytes {bytes:>10.2?}");
    Ok(())
}

fn main() -> io::Result<()> {
    [4 << 10, 64 << 10, 1 << 20]
        .into_iter()
        .try_for_each(measure)
}
