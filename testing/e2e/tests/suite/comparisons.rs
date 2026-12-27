/*
 * @file comparisons.rs
 * @brief What the comparison log has after an execution.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.6.0
 * @copyright Apache-2.0
 */

//! @brief What the comparison log has after an execution.
//!
//! The programs are `compare.c`, which compares in every way that the log knows,
//! and `hostile-log.c`, which writes in the log what it wants.

use std::num::NonZeroU32;

use splicefuzz_core::Verdict;
use splicefuzz_core::comparison::{Comparison, Comparisons, Dropped, Kind, LogError, Width};
use splicefuzz_core::coverage::Trace;
use splicefuzz_e2e::program;
use splicefuzz_engine::{ComparisonLog, Executor};
use splicefuzz_exec::{ForkExec, Forkserver, Persistent, SessionSettings};
use splicefuzz_proto::layout::{LOG_RECORDS, LOG_SITE_RECORDS, LOG_SITES, LOG_SWITCH_RECORDS};

use crate::support::{LONG, command, completed, crashed, patient, with_coverage};

/// @brief The programs that do the same, built in different ways.
const BUILDS: [&str; 6] = [
    "compare",
    "compare-static",
    "compare-sanitized",
    // The sanitizers watch the runtime too.
    "compare-checked",
    "compare-harness",
    "compare-cxx",
];

/// @brief Prepares a program with a new process for each input.
///
/// @param name The program.
///
/// @return The executor. It asks for the comparisons.
fn started(name: &str) -> ForkExec {
    let mut executor = with_coverage(command(name, &[]), patient()).unwrap();
    executor.log_comparisons(true);
    executor
}

/// @brief Runs an input and reads the log.
///
/// @param executor The executor.
///
/// @param input The input.
///
/// @return The verdict and the comparisons.
fn read(executor: &mut impl Executor, input: &[u8]) -> (Verdict, Comparisons) {
    let verdict = executor.run(input, &mut Trace::new()).unwrap().verdict;
    match executor.comparisons() {
        ComparisonLog::Read(found) => (verdict, found.clone()),
        other => panic!("{other:?}"),
    }
}

/// @brief Runs an input of a program once, which has to end well.
///
/// @param name The program.
///
/// @param input The input.
///
/// @return The comparisons.
fn log(name: &str, input: &str) -> Comparisons {
    let (verdict, found) = read(&mut started(name), input.as_bytes());
    assert_eq!(verdict, completed(0), "{name} {input}");
    assert_eq!(found.dropped.malformed, 0, "{name} {input}");
    found
}

/// @brief Gives the comparisons of bytes and strings.
///
/// @param found The comparisons.
///
/// @return The kind, and both operands with whether they are cut.
fn bytes(found: &Comparisons) -> Vec<(Kind, String, String)> {
    let shown = |comparison: &Comparison| {
        let [first, second] = [&comparison.first, &comparison.second].map(|operand| {
            let more = if operand.is_cut() { ".." } else { "" };
            format!("{}{more}", splicefuzz_core::Escaped::new(operand.bytes()))
        });
        (comparison.kind, first, second)
    };
    found
        .list
        .iter()
        .filter(|comparison| matches!(comparison.kind, Kind::Memory { .. } | Kind::Text { .. }))
        .map(shown)
        .collect()
}

/// @brief Tells whether a string was compared.
///
/// @param found The comparisons.
///
/// @param text The second operand.
///
/// @return Whether it is there.
fn has(found: &Comparisons, text: &str) -> bool {
    bytes(found).iter().any(|(_, _, second)| second == text)
}

#[test]
fn numbers_of_every_size_are_recorded() {
    let value = 0x1122_3344_5566_7788_u64;
    for name in BUILDS {
        let found = log(name, "n");
        for (width, constant) in [
            (Width::One, 0x42),
            (Width::Two, 0x4243),
            (Width::Four, 0x4243_4445),
            (Width::Eight, 0x4243_4445_4647_4849),
        ] {
            let mask = u64::MAX >> (64 - 8 * u32::from(width.bytes()));
            for (is_first_constant, expected) in [
                (false, [value & mask, (value + 1) & mask]),
                (true, [constant, value & mask]),
            ] {
                let kind = Kind::Integer {
                    width,
                    is_first_constant,
                };
                let same = |comparison: &&Comparison| {
                    let operands = [&comparison.first, &comparison.second];
                    let numbers = operands.map(|operand| operand.number().unwrap_or(0));
                    comparison.kind == kind && numbers == expected
                };
                let count = found.list.iter().filter(same).count();
                assert_eq!(count, 1, "{name} {kind:?}: {found:?}");
            }
        }
    }
}

#[test]
fn every_case_of_a_switch_is_recorded_up_to_a_limit() {
    let cases = |found: &Comparisons, value: i32| -> Vec<u64> {
        let of_value = |comparison: &&Comparison| {
            comparison.kind == Kind::Case { width: Width::Four }
                && comparison.second.bytes() == value.to_ne_bytes()
        };
        let cases = found.list.iter().filter(of_value);
        cases.map(|case| case.first.number().unwrap()).collect()
    };
    for name in BUILDS {
        let mut few = cases(&log(name, "s"), -8);
        few.sort_unstable();
        let negative = u64::from((-7_i32).cast_unsigned());
        assert_eq!(few, [1000, 70_000, negative], "{name}");
        let found = log(name, "S");
        assert_eq!(cases(&found, 5).len(), LOG_SWITCH_RECORDS, "{name}");
        assert_eq!(found.dropped.full_site, 100 - LOG_SWITCH_RECORDS as u64);
    }
}

#[test]
fn the_functions_that_compare_bytes_are_recorded() {
    let text = |limit, ignores_case| Kind::Text {
        limit,
        ignores_case,
    };
    let long = format!("{}..", "x".repeat(32));
    let expected = [
        (Kind::Memory { len: 5 }, r"ab\x00cd", r"ab\x00cX"),
        // Nothing is compared in no bytes, so there is no record of that call.
        (Kind::Memory { len: 4 }, r"ab\x00c", r"ab\x00c"),
        (text(None, false), "Content-Length", "Host"),
        (text(Some(8), false), "Content-", "Content-"),
        (text(None, true), "Content-Length", "content-length"),
        (text(Some(7), true), "Content", "CONTEXT"),
        (Kind::Memory { len: 63 }, &long, &long),
        (text(None, false), &long, &long),
    ];
    let expected = expected.map(|(kind, first, second)| (kind, first.into(), second.into()));
    for name in BUILDS {
        let mut found = bytes(&log(name, "b"));
        // A static program has the C library inside, and its calls are seen too.
        found.retain(|line| expected.contains(line));
        assert_eq!(found, expected, "{name}");
    }
}

#[test]
fn what_the_function_did_not_have_to_read_is_never_a_crash() {
    for name in BUILDS {
        let found = bytes(&log(name, "e"));
        let limited = Kind::Text {
            limit: Some(100),
            ignores_case: false,
        };
        for expected in [
            (limited, "abcd..".to_owned(), "abXdefgh".to_owned()),
            (limited, "abc".to_owned(), "abX".to_owned()),
        ] {
            assert!(found.contains(&expected), "{name}: {found:?}");
        }
    }
}

#[test]
fn a_place_keeps_the_first_comparisons_and_counts_the_others() {
    for name in BUILDS {
        let found = log(name, "v");
        let kept: Vec<_> = bytes(&found)
            .into_iter()
            .filter(|(_, _, second)| second == "one-place")
            .map(|(_, first, _)| first)
            .collect();
        let expected: Vec<_> = (0..LOG_SITE_RECORDS)
            .map(|i| format!("value-{i}"))
            .collect();
        assert_eq!(kept, expected, "{name}");
        let least = 100 - LOG_SITE_RECORDS as u64;
        assert!(found.dropped.full_site >= least, "{name}: {found:?}");
    }
}

#[test]
fn the_log_is_never_filled_further_than_its_end() {
    // 4096 places, three times, with another string each time.
    let found = log("compare-many", "");
    let places = LOG_SITES as u64;
    assert_eq!(LOG_RECORDS, 2 * LOG_SITES);
    assert_eq!(found.list.len(), LOG_RECORDS);
    let expected = Dropped {
        full_sites: 3 * (4096 - places),
        full_log: places,
        ..Dropped::default()
    };
    assert_eq!((found.repeated, found.dropped), (0, expected));
    assert_eq!(found, log("compare-many", ""));
}

#[test]
fn threads_lose_comparisons_and_every_loss_is_counted() {
    for name in ["compare", "compare-sanitized", "compare-checked"] {
        let found = log(name, "t");
        let seen = found.list.len() as u64 + found.repeated + found.dropped.total();
        assert!(seen >= 4 * 5000, "{name}: {seen}");
        assert!(has(&found, "thread"), "{name}");
    }
}

#[test]
fn a_signal_handler_can_compare_in_the_middle_of_a_comparison() {
    for name in ["compare", "compare-static", "compare-checked"] {
        let found = log(name, "i");
        assert!(has(&found, "in-a-handler"), "{name}");
        assert!(has(&found, "one-place"), "{name}");
    }
}

#[test]
fn a_process_of_the_target_records_in_the_same_log() {
    for name in BUILDS {
        let found = log(name, "c");
        assert!(has(&found, "in-the-child"), "{name}");
        assert!(has(&found, "in-the-parent"), "{name}");
    }
}

#[test]
fn a_library_has_its_own_module_and_one_that_comes_late_has_none() {
    let mut executor = started("compare");
    let table = executor.addresses().unwrap().unwrap();
    let (_, found) = read(&mut executor, b"l");
    let site = |text: &str| {
        let mut list = found.list.iter();
        list.find(|comparison| comparison.second.bytes() == text.as_bytes())
            .unwrap()
            .site
    };
    let module = &table.modules()[site("library-text").module as usize];
    let path = module.path_bytes();
    assert!(path.ends_with(b"/libcompare-library.so"), "{path:?}");
    assert_eq!(found.dropped.unplaced, 0);

    let library = program("libcompare-library.so");
    let found = log("compare-late", &format!("d{}", library.display()));
    // The call with the string, its result, and the number.
    assert_eq!(found.dropped.unplaced, 3);
    assert!(!has(&found, "library-text"));
}

#[test]
fn what_comes_before_the_crash_is_there() {
    let (verdict, found) = read(&mut started("compare"), b"x");
    assert_eq!(verdict, crashed(6));
    assert!(has(&found, "crash"));
}

#[test]
fn what_the_program_compares_before_its_input_is_not_there() {
    for name in BUILDS {
        for input in ["n", "b"] {
            let found = log(name, input);
            assert!(!has(&found, "never-in-a-log"), "{name}");
            assert!(!has(&found, "never-in-a-log-either"), "{name}");
        }
    }
}

/// @brief The input `c` is not here: it makes two processes, and which one compares
/// first is up to the system. With UndefinedBehaviorSanitizer the input `e` is not
/// here either: its checks compare the pointers of the program, which are others.
#[test]
fn two_processes_at_other_addresses_leave_the_same_log() {
    for name in BUILDS {
        for input in ["n", "s", "S", "b", "e", "v"] {
            let has_ubsan = ["compare-sanitized", "compare-checked"].contains(&name);
            if !(has_ubsan && input == "e") {
                assert_eq!(log(name, input), log(name, input), "{name} {input}");
            }
        }
    }
    assert_eq!(log("compare", "l"), log("compare", "l"));
}

#[test]
fn a_target_without_the_log_says_so() {
    let mut executor = started("coverage");
    assert!(!executor.guards().unwrap().has_log);
    executor.run(b"", &mut Trace::new()).unwrap();
    assert_eq!(executor.comparisons(), &ComparisonLog::Unsupported);
    // Neither does a target of which nobody asks what it reaches.
    let mut blind = ForkExec::new(command("compare", &[]), patient()).unwrap();
    blind.log_comparisons(true);
    blind.run(b"n", &mut Trace::new()).unwrap();
    assert_eq!(blind.comparisons(), &ComparisonLog::Unsupported);
}

/// @brief Creates the three executors of a harness, each of which asks for the
/// comparisons.
///
/// @param name The program.
///
/// @return The name and the executor.
fn every_executor(name: &str) -> (ForkExec, Forkserver, Persistent) {
    let first = started(name);
    let guards = first.guards().unwrap().guards;
    let settings = SessionSettings {
        startup: LONG,
        has_log: true,
        ..SessionSettings::default()
    };
    let many = NonZeroU32::new(1000).unwrap();
    let mut second = Forkserver::new(command(name, &[]), guards, LONG, settings.clone());
    let mut third = Persistent::new(command(name, &[]), guards, LONG, many, settings);
    second.log_comparisons(true);
    third.log_comparisons(true);
    (first, second, third)
}

#[test]
fn an_input_leaves_nothing_for_the_next_one_of_the_same_process() {
    let (mut first, mut second, mut third) = every_executor("compare-harness");
    for input in ["b", "n", "v", "", "s", "S", "e", "b"] {
        let input = input.as_bytes();
        let expected = read(&mut first, input);
        assert_eq!(read(&mut second, input), expected, "{input:?}");
        assert_eq!(read(&mut third, input), expected, "{input:?}");
    }
}

/// @brief Attacks the log of an executor, and looks whether the next execution
/// notices.
///
/// @param executor The executor.
fn attack(executor: &mut impl Executor) {
    let (verdict, expected) = read(executor, b"normal");
    assert_eq!(verdict, completed(0));
    assert!(has(&expected, "nobody"));
    let too_many = LogError::TooMany {
        found: u32::MAX,
        maximum: u32::try_from(LOG_RECORDS).unwrap(),
    };
    let version = splicefuzz_proto::layout::VERSION + 1;
    for (input, refused) in [
        ("g", None),
        ("f", None),
        ("a", None),
        ("r", None),
        ("h", Some(LogError::Magic)),
        ("v", Some(LogError::Version { found: version })),
        ("c", Some(too_many)),
        ("z", Some(LogError::NotWritten)),
    ] {
        for wanted in [true, false] {
            executor.log_comparisons(wanted);
            let execution = executor.run(input.as_bytes(), &mut Trace::new()).unwrap();
            assert_eq!(execution.verdict, completed(0), "{input}");
            match (executor.comparisons(), refused) {
                (ComparisonLog::NotAsked, _) => assert!(!wanted, "{input}"),
                (ComparisonLog::Refused(found), Some(refused)) => assert_eq!(*found, refused),
                (ComparisonLog::Read(found), None) => {
                    let all = found.list.len() as u64 + found.dropped.malformed;
                    assert!(wanted && all <= LOG_RECORDS as u64, "{input}");
                    match input {
                        "g" => assert!(found.dropped.malformed > 4000, "{found:?}"),
                        "f" => assert_eq!(found.list.len(), LOG_RECORDS),
                        _ => {}
                    }
                }
                (other, _) => panic!("{input}: {other:?}"),
            }
            executor.log_comparisons(true);
            let (verdict, found) = read(executor, b"normal");
            assert_eq!(verdict, completed(0));
            assert_eq!(found, expected, "after {input}");
        }
    }
}

#[test]
fn a_hostile_log_is_an_answer_and_changes_nothing_later() {
    let (mut first, mut second, mut third) = every_executor("hostile-log");
    attack(&mut first);
    attack(&mut second);
    attack(&mut third);
}

/// @brief Reads the log while a thread of the target writes in it.
///
/// @param executor The executor.
///
/// @param later Whether that thread is still alive in the next execution.
fn attack_while_it_is_read(executor: &mut impl Executor, later: bool) {
    for _ in 0..5 {
        let execution = executor.run(b"w", &mut Trace::new()).unwrap();
        assert_eq!(execution.verdict, completed(0));
        // Whatever the copy had, it is one of the answers.
        match executor.comparisons() {
            ComparisonLog::Read(found) => assert!(found.list.len() <= LOG_RECORDS),
            ComparisonLog::Refused(_) => {}
            other => panic!("{other:?}"),
        }
        let execution = executor.run(b"normal", &mut Trace::new()).unwrap();
        assert_eq!(execution.verdict, completed(0));
        if !later {
            let ComparisonLog::Read(found) = executor.comparisons() else {
                panic!("{:?}", executor.comparisons());
            };
            assert!(has(found, "nobody"));
            assert_eq!(found.dropped, Dropped::default());
        }
    }
}

#[test]
fn a_target_that_writes_while_the_log_is_read_is_no_danger() {
    let (mut first, mut second, mut third) = every_executor("hostile-log");
    attack_while_it_is_read(&mut first, false);
    attack_while_it_is_read(&mut second, false);
    attack_while_it_is_read(&mut third, true);
}
