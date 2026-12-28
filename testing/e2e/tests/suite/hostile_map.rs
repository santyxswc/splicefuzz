/*
 * @file hostile_map.rs
 * @brief Targets that attack the memory that they share with the executor.
 * @author Santiago Caicedo
 * @date 2026-12-26
 * @since 0.3.0
 * @copyright Apache-2.0
 */

//! @brief Targets that attack the memory that they share with the executor.
//!
//! The program is `hostile-map.c`, which has no runtime and no instrumentation.
//! Each attack ends in a verdict or in a typed error. A SIGBUS or a panic would
//! end the process of the test.

use std::fs;

use splicefuzz_exec::{ExecError, ForkExec, GreetingError, Settings};
use splicefuzz_proto::ProtoError;
use splicefuzz_proto::layout::VERSION;

use crate::support::{MAXIMUM, command, completed, observe, patient, text, with_coverage};

/// @brief Guards that the target says it has. The size of the region is then not
/// a number of pages.
const GUARDS: u32 = 10_000;

/// @brief Greets the program, which attacks already then.
///
/// @param words The attack and what it needs.
///
/// @return What the executor makes of it.
///
/// @retval `Err(_)` The greeting was refused.
fn greet(words: &[&str]) -> Result<ForkExec, ExecError> {
    with_coverage(command("hostile-map", words), patient())
}

/// @brief Greets the program and expects a refusal.
///
/// @param words The attack and what it needs.
///
/// @return The refusal.
fn refusal(words: &[&str]) -> GreetingError {
    match greet(words) {
        Err(ExecError::Greeting { source, .. }) => source,
        other => panic!("{words:?}: {other:?}"),
    }
}

/// @brief Creates an executor of the program, which behaves in its greetings.
///
/// @param words The attack and what it needs.
///
/// @return The executor.
fn attacker(words: &[&str]) -> ForkExec {
    let settings = Settings {
        env: vec![("GUARDS".into(), GUARDS.to_string().into())],
        ..patient()
    };
    let executor = with_coverage(command("hostile-map", words), settings).unwrap();
    assert_eq!(executor.guards().unwrap().guards, GUARDS);
    executor
}

/// @brief Attacks the memory of two executions, one after the other.
///
/// @param words The attack and what it needs.
///
/// @param said What the program writes to its standard error in each one.
///
/// @return The counts of each execution.
fn attack(words: &[&str], said: &str) -> [Vec<u8>; 2] {
    let mut executor = attacker(words);
    [(); 2].map(|()| {
        let (verdict, counts) = observe(&mut executor, b"");
        assert_eq!(verdict, completed(0), "{words:?}: {}", text(&executor));
        assert_eq!(text(&executor), said);
        assert_eq!(counts.len(), GUARDS as usize + 1);
        counts
    })
}

/// @brief Tells whether nothing was counted.
///
/// @param counts The counts.
///
/// @return Whether all are zero.
fn is_empty(counts: &[u8]) -> bool {
    counts.iter().all(|count| *count == 0)
}

#[test]
fn the_region_cannot_be_made_smaller_or_larger() {
    // Every attempt is refused with EPERM.
    let counts = attack(
        &["resize"],
        "shrink 1\nshrink-by-one 1\ngrow 1\nallocate 1\ntruncate 1\nopen-and-truncate 1\n",
    );
    assert!(counts.iter().all(|counts| is_empty(counts)));
}

#[test]
fn no_seal_can_be_added() {
    // The second execution can still map the region and write.
    attack(&["seal"], "write 1\nfuture-write 1\nshrink 1\n");
}

#[test]
fn pages_that_the_target_gives_back_are_zeros() {
    let counts = attack(&["hole"], "hole 0\n");
    assert!(counts.iter().all(|counts| is_empty(counts)));
}

#[test]
fn what_the_target_does_to_its_own_mapping_is_its_own_business() {
    let counts = attack(&["unmap"], "protect 0\nreplace 0\nunmap 0\nclose 0\n");
    assert!(counts.iter().all(|counts| is_empty(counts)));
}

#[test]
fn the_counts_are_taken_also_if_the_header_is_damaged() {
    for words in [&["garbage", "3"][..], &["garbage", "3", "believable"]] {
        let [first, second] = attack(words, "");
        assert!(!is_empty(&first));
        assert_eq!(first, second);
    }
    assert!(
        attack(&["silent"], "")
            .iter()
            .all(|counts| is_empty(counts))
    );
}

#[test]
fn what_an_execution_says_about_its_guards_is_remembered() {
    let mut executor = attacker(&["excuses"]);
    observe(&mut executor, b"");
    let known = executor.guards().unwrap();
    assert!(known.late_module && known.unplaced);
    // The number of the greeting stays, whatever an execution announces.
    assert_eq!((known.guards, known.late_guards), (GUARDS, 5));
}

#[test]
fn a_false_number_of_guards_is_a_number_or_an_error() {
    // Fewer than it has. The rest of them have no room in the map.
    for (said, positions) in [("1", 2), ("1048576", MAXIMUM as usize + 1)] {
        let mut executor = greet(&["announce", said]).unwrap();
        let (verdict, counts) = observe(&mut executor, b"");
        assert_eq!((verdict, counts.len()), (completed(0), positions));
    }
    let too_many = |guards| ProtoError::TooManyGuards {
        guards,
        maximum: MAXIMUM,
    };
    for (said, expected) in [
        ("0", ProtoError::NoGuards),
        ("1048577", too_many(MAXIMUM + 1)),
        ("0xffffffff", too_many(u32::MAX)),
    ] {
        assert_eq!(
            refusal(&["announce", said]),
            GreetingError::Answer(expected)
        );
    }
}

#[test]
fn a_greeting_of_another_version_or_of_garbage_is_refused() {
    let version = refusal(&["version"]);
    assert_eq!(
        version,
        GreetingError::Answer(ProtoError::Version { found: VERSION + 1 })
    );
    assert!(version.to_string().contains("build it again"), "{version}");
    for attack in [&["silent"][..], &["hole"], &["garbage", "1"]] {
        assert_eq!(
            refusal(attack),
            GreetingError::NotInstrumented { exit_code: 0 }
        );
    }
    for seed in ["1", "2", "3", "4", "5", "6", "7", "8"] {
        // Behind the right start it is a value or an error, whatever it says.
        match greet(&["garbage", seed, "believable"]) {
            Ok(executor) => assert!(executor.guards().unwrap().guards <= MAXIMUM),
            Err(ExecError::Greeting { source, .. }) => {
                assert!(matches!(source, GreetingError::Answer(_)), "{source:?}");
            }
            Err(error) => panic!("{error:?}"),
        }
    }
}

#[test]
fn a_table_that_is_missing_or_makes_no_sense_is_an_error() {
    let table = |attack: &str| match attacker(&[attack]).addresses() {
        Err(ExecError::Table { source, .. }) => source,
        other => panic!("{attack}: {other:?}"),
    };
    assert_eq!(table("silent"), ProtoError::NoMagic);
    assert!(matches!(
        table("table-garbage"),
        ProtoError::UnknownFlags { .. }
    ));
    assert_eq!(
        table("table-other-guards"),
        ProtoError::OtherGuards {
            found: GUARDS - 1,
            expected: GUARDS,
        }
    );
}

/// @brief Counts the processes with a mark in their arguments.
///
/// @param mark The mark.
///
/// @return How many there are.
fn marked(mark: &str) -> usize {
    fs::read_dir("/proc")
        .unwrap()
        .filter_map(|entry| fs::read(entry.ok()?.path().join("cmdline")).ok())
        .filter(|line| {
            line.split(|byte| *byte == 0)
                .any(|word| word == mark.as_bytes())
        })
        .count()
}

#[test]
fn a_child_that_outlives_the_target_writes_in_no_later_execution() {
    let mark = format!("outlive-{}", std::process::id());
    let mut executor = attacker(&["outlive", &mark]);
    // nextest gives each test a process of its own, and says so. There this
    // sweep is the one that finds the child. In the threads of one process all
    // the executors share the list of children, and the sweep of another test
    // can find it first.
    let alone = std::env::var_os("NEXTEST").is_some();
    for _ in 0..3 {
        let (verdict, _) = observe(&mut executor, b"");
        assert_eq!(verdict, completed(0));
        let sweep = executor.last_sweep().unwrap();
        assert!(sweep.complete, "{sweep:?}");
        assert!(sweep.killed > 0 || !alone, "{sweep:?}");
        assert_eq!(marked(&mark), 0);
    }
    // The same in a greeting. The child writes while the parent ends, so what
    // the answer says depends on the moment.
    let mark = format!("outlive-greeting-{}", std::process::id());
    let _ = greet(&["outlive", &mark]);
    assert_eq!(marked(&mark), 0);
}
