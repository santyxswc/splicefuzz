/*
 * @file comparisons.rs
 * @brief Tests of the list of comparisons: what is asked, places and names.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.6.0
 * @copyright Apache-2.0
 */

//! @brief Tests of the list of comparisons: what is asked, places and names.

use std::fmt;
use std::time::Duration;

use splicefuzz_core::Verdict;
use splicefuzz_core::comparison::{
    Comparison, Comparisons, Dropped, Kind, LogError, Operand, Site,
};
use splicefuzz_core::coverage::{Raw, Trace};
use splicefuzz_engine::{ComparisonLog, Execution, Executor, Symbolizer, comparisons};
use splicefuzz_triage::{Limits, Symbol, parse_symbols};

/// @brief A target that compares the same with every input.
struct Fake {
    /// @brief What it says about its comparisons, or that it cannot be run.
    log: Result<ComparisonLog, fmt::Error>,
    /// @brief What it was asked, and `None` for each execution.
    asked: Vec<Option<bool>>,
}

impl Fake {
    /// @brief Makes one.
    ///
    /// @param log What it says.
    ///
    /// @return The target.
    fn new(log: Result<ComparisonLog, fmt::Error>) -> Self {
        let asked = Vec::new();
        Self { log, asked }
    }
}

impl Executor for Fake {
    type Error = fmt::Error;

    fn map_len(&self) -> usize {
        0
    }

    fn run(&mut self, input: &[u8], _: &mut Trace<Raw>) -> Result<Execution, fmt::Error> {
        assert_eq!(input, b"input");
        self.asked.push(None);
        let execution = Execution::firm(Verdict::TimedOut, Duration::ZERO);
        self.log.as_ref().map(|_| execution).map_err(|error| *error)
    }

    fn diagnostics(&self) -> &[u8] {
        b""
    }

    fn log_comparisons(&mut self, wanted: bool) {
        self.asked.push(Some(wanted));
    }

    fn comparisons(&self) -> &ComparisonLog {
        self.log.as_ref().unwrap()
    }
}

/// @brief An executor that knows nothing about comparisons.
struct Plain;

impl Executor for Plain {
    type Error = fmt::Error;

    fn map_len(&self) -> usize {
        0
    }

    fn run(&mut self, _: &[u8], _: &mut Trace<Raw>) -> Result<Execution, fmt::Error> {
        Ok(Execution::firm(Verdict::TimedOut, Duration::ZERO))
    }

    fn diagnostics(&self) -> &[u8] {
        b""
    }
}

/// @brief Names an address after itself, and counts the questions.
#[derive(Default)]
struct Names(Vec<(Vec<u8>, Vec<u64>)>);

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
        self.0.push((module.to_vec(), offsets.to_vec()));
        if module == b"/broken" {
            return Err("broken");
        }
        Ok(offsets.iter().map(|offset| symbol(*offset)).collect())
    }
}

/// @brief A comparison of two pieces of memory.
///
/// @param module Its module.
///
/// @param offset Its place in it.
///
/// @return The comparison.
fn compared(module: u32, offset: u64) -> Comparison {
    Comparison {
        site: Site { module, offset },
        kind: Kind::Memory { len: 4 },
        first: Operand::new(b"left", false).unwrap(),
        second: Operand::new(b"near", false).unwrap(),
    }
}

/// @brief The modules of the target.
///
/// @return Their paths.
fn modules() -> [Vec<u8>; 2] {
    ["/program", "/broken"].map(|path| path.as_bytes().to_vec())
}

#[test]
fn the_comparisons_keep_their_order_and_get_their_names() {
    let dropped = Dropped {
        full_log: 3,
        ..Dropped::default()
    };
    // The module 7 does not exist: a target can say it.
    let list = [(0, 32), (1, 8), (0, 16), (7, 64), (u32::MAX, 0), (0, 32)]
        .map(|(module, offset)| compared(module, offset));
    let read = |list: &[Comparison]| {
        ComparisonLog::Read(Comparisons {
            list: list.to_vec(),
            repeated: 5,
            dropped,
        })
    };
    let mut target = Fake::new(Ok(read(&list)));
    let mut names = Names::default();
    let shown = comparisons(&mut target, b"input", &modules(), Some(&mut names)).unwrap();
    assert_eq!(target.asked, [Some(true), None, Some(false)]);
    assert_eq!(shown.verdict, Verdict::TimedOut);
    // What was read is told, without the list, which has its own field.
    assert_eq!(shown.log, read(&[]));
    let found: Vec<Comparison> = shown.compared.iter().map(|one| one.comparison).collect();
    assert_eq!(found, list);
    let symbols: Vec<Option<Symbol>> = shown
        .compared
        .iter()
        .map(|one| one.place.symbol.clone())
        .collect();
    let expected = [Some(32), None, Some(16), None, None, Some(32)];
    assert_eq!(symbols, expected.map(|offset| offset.map(symbol)));
    let asked: Vec<&[u8]> = names
        .0
        .iter()
        .map(|(module, _)| module.as_slice())
        .collect();
    assert_eq!(asked, [&b"/program"[..], b"/broken"]);
    assert_eq!(shown.unnamed, [(1, "broken")]);
}

#[test]
fn a_log_that_is_not_there_is_an_answer() {
    for log in [
        ComparisonLog::NotAsked,
        ComparisonLog::Unsupported,
        ComparisonLog::Refused(LogError::Magic),
    ] {
        let mut names = Names::default();
        let mut target = Fake::new(Ok(log.clone()));
        let shown = comparisons(&mut target, b"input", &modules(), Some(&mut names)).unwrap();
        assert_eq!((shown.log, shown.compared.len()), (log, 0));
        assert_eq!(names.0, []);
    }
    let shown = comparisons(&mut Plain, b"input", &modules(), None::<&mut Names>).unwrap();
    assert_eq!(shown.log, ComparisonLog::Unsupported);
}

#[test]
fn a_target_that_cannot_be_run_has_no_comparisons_and_is_asked_no_more() {
    let mut target = Fake::new(Err(fmt::Error));
    let shown = comparisons(&mut target, b"input", &modules(), None::<&mut Names>);
    assert_eq!(shown.unwrap_err(), fmt::Error);
    assert_eq!(target.asked, [Some(true), None, Some(false)]);
}
