/*
 * @file coverage.rs
 * @brief The executor says what an input reaches, however the target ends.
 * @author Santiago Caicedo
 * @date 2026-12-26
 * @since 0.3.0
 * @copyright Apache-2.0
 */

//! @brief The executor says what an input reaches, however the target ends.

use std::collections::BTreeSet;
use std::error::Error as _;
use std::time::Duration;

use splicefuzz_core::Signal;
use splicefuzz_e2e::program;
use splicefuzz_engine::Executor as _;
use splicefuzz_exec::{
    CoverageMode, ExecError, ForkExec, GreetingError, Settings, SpawnError, TargetGuards,
};

use crate::support::{command, completed, crashed, observe, patient, text, with_coverage};

/// @brief Creates an executor of an instrumented program without arguments.
///
/// @param name The program.
///
/// @return The executor.
fn instrumented(name: &str) -> ForkExec {
    with_coverage(command(name, &[]), patient()).unwrap()
}

/// @brief Gives the positions with a count.
///
/// @param counts The counts.
///
/// @return The positions.
fn reached(counts: &[u8]) -> BTreeSet<usize> {
    (0..counts.len()).filter(|at| counts[*at] != 0).collect()
}

/// @brief Finds the position of the function `visit` of `coverage.c`, which is
/// called as often as the input says.
///
/// @param executor The executor of the program.
///
/// @return The position.
fn visit_position(executor: &mut ForkExec) -> usize {
    let table = executor.addresses().unwrap().unwrap();
    let (_, counts) = observe(executor, b"l\x07");
    let found: Vec<usize> = (1..counts.len())
        .filter(|at| counts[*at] == 7)
        .filter(|at| {
            let location = table.locate(u32::try_from(*at).unwrap()).unwrap();
            location.is_function
        })
        .collect();
    assert_eq!(found.len(), 1, "{found:?}");
    found[0]
}

/// @brief Creates an executor that has to fail in its greeting.
///
/// @param name The program.
///
/// @param args Its arguments.
///
/// @param settings How to run it.
///
/// @return Why the greeting is not usable.
fn refusal(name: &str, args: &[&str], settings: Settings) -> GreetingError {
    let error = with_coverage(command(name, args), settings).unwrap_err();
    assert!(error.source().is_some());
    let ExecError::Greeting {
        program: found,
        source,
    } = error
    else {
        panic!("{error:?}");
    };
    assert_eq!(found, program(name));
    source
}

#[test]
fn different_inputs_reach_different_positions() {
    let mut executor = instrumented("coverage");
    let known = executor.guards().unwrap();
    assert_eq!(
        known,
        TargetGuards {
            guards: known.guards,
            late_guards: 0,
            late_module: false,
            unplaced: false,
            has_log: false,
        }
    );
    // The greeting is not an execution.
    assert_eq!((executor.last_pid(), executor.last_sweep()), (None, None));
    assert_eq!(executor.map_len(), known.guards as usize + 1);

    let [a, b, again] = [b"a", b"b", b"a"].map(|input| observe(&mut executor, input));
    assert_eq!((a.0, b.0), (completed(1), completed(2)));
    let (reached_a, reached_b) = (reached(&a.1), reached(&b.1));
    assert!(reached_a.difference(&reached_b).next().is_some());
    assert!(reached_b.difference(&reached_a).next().is_some());
    assert!(reached_a.intersection(&reached_b).next().is_some());
    assert_eq!(again, a);
    // Every guard has a position of its own, so nothing is in the shared one.
    assert_eq!(a.1[0], 0);
    assert_eq!(executor.guards(), Some(known));
}

#[test]
fn without_coverage_there_is_no_greeting_and_no_map() {
    // A greeting would end the program before it reads the input.
    let mut executor = ForkExec::new(command("coverage", &[]), patient()).unwrap();
    assert_eq!((executor.map_len(), executor.guards()), (0, None));
    assert_eq!(executor.addresses().unwrap(), None);
    assert_eq!(observe(&mut executor, b"a"), (completed(1), Vec::new()));
}

#[test]
fn a_count_grows_with_the_hits_and_stops_at_255() {
    let mut executor = instrumented("coverage");
    let visit = visit_position(&mut executor);
    for rounds in [1, 2, 254, 255] {
        assert_eq!(observe(&mut executor, &[b'l', rounds]).1[visit], rounds);
    }
    // 1000 hits, which would be 232 if the byte wrapped around.
    assert_eq!(observe(&mut executor, b"s").1[visit], 255);
    // Four threads at once can lose hits, but not all of 400 000.
    let (verdict, counts) = observe(&mut executor, b"t");
    assert_eq!((verdict, counts[visit]), (completed(0), 255));
}

#[test]
fn the_counts_survive_a_crash_and_an_exit_without_goodbye() {
    let mut executor = instrumented("coverage");
    let visit = visit_position(&mut executor);
    for (input, expected) in [(b"c", crashed(11)), (b"e", completed(3))] {
        let (verdict, counts) = observe(&mut executor, input);
        assert_eq!((verdict, counts[visit]), (expected, 1));
    }
}

#[test]
fn a_child_of_the_target_counts_too() {
    let mut executor = instrumented("coverage");
    let table = executor.addresses().unwrap().unwrap();
    let (verdict, counts) = observe(&mut executor, b"f");
    assert_eq!(verdict, completed(0));
    // `visit` in the parent, and `visit_in_child` in the child. `main` is the
    // third function.
    let functions = reached(&counts).into_iter().filter(|at| {
        let guard = u32::try_from(*at).unwrap();
        table.locate(guard).unwrap().is_function
    });
    assert_eq!(functions.count(), 3);
}

#[test]
fn the_sanitizers_and_the_runtime_live_together() {
    // One byte past the end of a block, and the same block without that.
    let mut asan = instrumented("coverage-asan");
    let (verdict, fine) = observe(&mut asan, b"o0123456789abcdef");
    assert_eq!(verdict, completed(0), "{}", text(&asan));
    let (verdict, crash) = observe(&mut asan, b"o0123456789abcdefg");
    assert_eq!(verdict, crashed(6));
    assert!(text(&asan).contains("heap-buffer-overflow"));
    assert!(reached(&crash).is_subset(&reached(&fine)));
    assert!(!reached(&crash).is_empty());

    let mut ubsan = instrumented("coverage-ubsan");
    let (verdict, fine) = observe(&mut ubsan, b"u\0");
    assert_eq!(verdict, completed(0), "{}", text(&ubsan));
    let (verdict, crash) = observe(&mut ubsan, b"u\x01");
    assert_eq!(verdict, crashed(6), "{}", text(&ubsan));
    assert!(text(&ubsan).contains("signed integer overflow"));
    // The branch to the report is an edge.
    assert!(reached(&crash).difference(&reached(&fine)).next().is_some());

    // Here the sanitizers watch the runtime itself.
    let mut checked = instrumented("coverage-checked");
    let visit = visit_position(&mut checked);
    for input in [b"s", b"t"] {
        let (verdict, counts) = observe(&mut checked, input);
        assert_eq!(verdict, completed(0), "{}", text(&checked));
        assert_eq!(counts[visit], 255);
    }
}

#[test]
fn a_module_that_comes_late_is_remembered_and_is_no_error() {
    let library = program("libcoverage-library.so");
    let target = command("coverage-late", &[library.to_str().unwrap()]);
    let mut executor = with_coverage(target, patient()).unwrap();
    assert!(!executor.guards().unwrap().late_module);
    let (verdict, counts) = observe(&mut executor, b"");
    assert_eq!(verdict, completed(0), "{}", text(&executor));
    let known = executor.guards().unwrap();
    assert!(known.late_module && !known.unplaced);
    assert!(known.late_guards > 2);
    // The constructor, and ten calls of a function with a branch.
    assert_eq!(counts[0], 21);

    // Without the library nothing is late.
    let mut executor = instrumented("coverage-late");
    let (verdict, counts) = observe(&mut executor, b"");
    assert_eq!((verdict, counts[0]), (completed(99), 0));
    let known = executor.guards().unwrap();
    assert_eq!((known.late_module, known.late_guards), (false, 0));
}

#[test]
fn a_target_that_does_not_answer_is_told_from_the_others() {
    let plain = refusal("coverage-plain", &[], patient());
    assert_eq!(plain, GreetingError::NotInstrumented { exit_code: 0 });
    assert!(plain.to_string().contains("splicefuzz cc"), "{plain}");
    assert_eq!(
        refusal("exit-code", &["7"], patient()),
        GreetingError::NotInstrumented { exit_code: 7 }
    );
    let segv = Signal::new(11).unwrap();
    assert_eq!(
        refusal("raise", &["11"], patient()),
        GreetingError::Killed(segv)
    );
    let timeout = Duration::from_millis(200);
    let settings = Settings {
        timeout,
        ..patient()
    };
    let slow = refusal("busy-loop", &[], settings);
    assert_eq!(slow, GreetingError::TimedOut(timeout));
    assert!(slow.to_string().contains("in 200 ms"), "{slow}");
}

#[test]
fn a_target_that_cannot_be_started_fails_before_the_first_input() {
    let error = with_coverage(command("missing", &[]), patient()).unwrap_err();
    assert!(matches!(
        error,
        ExecError::Start {
            source: SpawnError::Execute(_),
            ..
        }
    ));
}

#[test]
fn the_maximum_is_the_last_number_that_is_accepted() {
    let guards = instrumented("coverage").guards().unwrap().guards;
    let create = |maximum| {
        let coverage = CoverageMode::Guards { maximum };
        ForkExec::new(
            command("coverage", &[]),
            Settings {
                coverage,
                ..patient()
            },
        )
    };
    assert_eq!(create(guards).unwrap().map_len(), guards as usize + 1);
    let error = create(guards - 1).unwrap_err();
    let source = error.source().unwrap().to_string();
    assert_eq!(
        source,
        format!(
            "the program announces {guards} guards, and the maximum is {}",
            guards - 1
        )
    );
}
