/*
 * @file showmap.rs
 * @brief Tests of `showmap`: positions, places and names.
 * @author Santiago Caicedo
 * @date 2026-12-26
 * @since 0.3.0
 * @copyright Apache-2.0
 */

//! @brief Tests of `showmap`: positions, places and names.

use std::fmt;
use std::time::Duration;

use splicefuzz_core::Verdict;
use splicefuzz_core::coverage::{Raw, Trace};
use splicefuzz_engine::{Execution, Executor, Place, Reached, Symbolizer, showmap};
use splicefuzz_triage::{Limits, Symbol, parse_symbols};

/// @brief A target that reaches the same positions with every input.
struct Fake(Result<&'static [u8], fmt::Error>);

impl Executor for Fake {
    type Error = fmt::Error;

    fn map_len(&self) -> usize {
        self.0.map_or(0, <[u8]>::len)
    }

    fn run(&mut self, input: &[u8], trace: &mut Trace<Raw>) -> Result<Execution, fmt::Error> {
        assert_eq!(input, b"input");
        let counts = self.0?;
        trace.reset(counts.len());
        trace.counts_mut().copy_from_slice(counts);
        Ok(Execution {
            verdict: Verdict::TimedOut,
            elapsed: Duration::ZERO,
        })
    }

    fn diagnostics(&self) -> &[u8] {
        b""
    }
}

/// @brief Names an address after itself, and knows nothing about `/broken`.
#[derive(Default)]
struct Names {
    /// @brief The questions.
    asked: Vec<(Vec<u8>, Vec<u64>)>,
}

/// @brief The symbol of an address.
///
/// @param offset The address.
///
/// @return Its symbol.
fn symbol(offset: u64) -> Symbol {
    let answer = format!("{offset:#x}\nf{offset}\na.c:{offset}:1\n\n");
    let symbols = parse_symbols(answer.as_bytes(), &[offset], &Limits::default());
    symbols.unwrap().remove(0)
}

impl Symbolizer for Names {
    type Error = &'static str;

    fn symbolize(&mut self, module: &[u8], offsets: &[u64]) -> Result<Vec<Symbol>, &'static str> {
        self.asked.push((module.to_vec(), offsets.to_vec()));
        if module == b"/broken" {
            return Err("broken");
        }
        Ok(offsets.iter().map(|offset| symbol(*offset)).collect())
    }
}

/// @brief The counts of 6 positions. Position 3 is not reached.
const COUNTS: &[u8] = &[2, 1, 255, 0, 7, 1];

/// @brief The modules of the target. Nothing in the third one is reached.
///
/// @return Their paths.
fn modules() -> [Vec<u8>; 3] {
    ["/program", "/broken", "/unused"].map(|path| path.as_bytes().to_vec())
}

/// @brief Puts the odd positions in the first module and the others in the
/// second one, except the last one, which nobody knows.
///
/// @param position The position.
///
/// @return Where it is.
fn locate(position: usize) -> Option<Place> {
    (1..5).contains(&position).then(|| Place {
        module: usize::from(position.is_multiple_of(2)),
        offset: position as u64 * 16,
        is_function: position == 1,
        symbol: None,
    })
}

#[test]
fn the_reached_positions_are_in_order_with_their_places() {
    let mut names = Names::default();
    let shown = showmap(
        &mut Fake(Ok(COUNTS)),
        b"input",
        &modules(),
        locate,
        Some(&mut names),
    );
    let shown = shown.unwrap();
    assert_eq!(shown.verdict, Verdict::TimedOut);
    let reached = |position: usize, count, symbol| Reached {
        position,
        count,
        place: locate(position).map(|place| Place { symbol, ..place }),
    };
    assert_eq!(
        shown.reached,
        [
            reached(0, 2, None),
            reached(1, 1, Some(symbol(16))),
            reached(2, 255, None),
            reached(4, 7, None),
            reached(5, 1, None),
        ]
    );
    // One question for each module with something to ask, and a module without
    // names does not spoil the others.
    assert_eq!(
        names.asked,
        [
            (b"/program".to_vec(), vec![16]),
            (b"/broken".to_vec(), vec![32, 64])
        ]
    );
    assert_eq!(shown.unnamed, [(1, "broken")]);
}

#[test]
fn without_a_symbolizer_there_are_places_and_no_names() {
    let shown = showmap(
        &mut Fake(Ok(COUNTS)),
        b"input",
        &modules(),
        locate,
        None::<&mut Names>,
    );
    let shown = shown.unwrap();
    assert_eq!(shown.reached.len(), 5);
    assert_eq!(shown.unnamed, []);
    let places = shown
        .reached
        .iter()
        .filter_map(|reached| reached.place.as_ref());
    assert!(places.clone().all(|place| place.symbol.is_none()));
    assert_eq!(places.count(), 3);
}

#[test]
fn a_target_that_cannot_be_run_has_no_map() {
    let mut names = Names::default();
    let shown = showmap(
        &mut Fake(Err(fmt::Error)),
        b"input",
        &modules(),
        locate,
        Some(&mut names),
    );
    assert_eq!(shown.unwrap_err(), fmt::Error);
    assert_eq!(names.asked, []);
}
