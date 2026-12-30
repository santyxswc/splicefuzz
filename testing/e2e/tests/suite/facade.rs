/*
 * @file facade.rs
 * @brief The library, called as another program would.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

//! @brief The library, called as another program would.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use splicefuzz::repro::Symbolizer;
use splicefuzz::triage::ErrorKind;
use splicefuzz::{
    Budget, CoreDumps, Error, ErrorClass, FuzzOptions, ReadError, ReportOutcome, ReproOptions,
    ReproReport, Verdict,
};
use splicefuzz_e2e::program;
use splicefuzz_store::StoreError;

use crate::cmin::Never;
use crate::support::{LONG, completed, crashed};

/// @brief Writes an input for one test.
///
/// @param name A name that is unique among the tests.
///
/// @param contents Its bytes.
///
/// @return Its path.
fn input(name: &str, contents: &[u8]) -> PathBuf {
    let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("facade-{name}"));
    std::fs::write(&path, contents).unwrap();
    path
}

/// @brief Describes a run with a long deadline and no core dump.
///
/// @param path The input.
///
/// @param name The test program.
///
/// @return The options.
fn options(path: PathBuf, name: &str) -> ReproOptions {
    ReproOptions {
        timeout: LONG,
        core_dumps: CoreDumps::Suppress,
        ..ReproOptions::new(path, program(name))
    }
}

/// @brief Runs a target.
///
/// @param options What to run, and how.
///
/// @return What is known about the run.
fn run(options: ReproOptions) -> ReproReport {
    splicefuzz::repro(options).unwrap()
}

#[test]
fn the_defaults_are_the_documented_ones() {
    let options = ReproOptions::new("input", "target");
    assert_eq!(options.max_len, 1 << 20);
    assert_eq!(options.timeout, Duration::from_secs(5));
    assert_eq!(options.core_dumps, CoreDumps::Allow);
    assert!(options.symbolize && options.env.is_empty() && options.args.is_empty());
}

#[test]
fn a_crash_comes_with_its_report_and_nothing_odd() {
    let path = input("crash", b"abc");
    let report = run(options(path.clone(), "use-after-free"));
    assert_eq!(report.result.verdict, crashed(6));
    let ReportOutcome::Asan(asan) = &report.result.report else {
        panic!("{:?}", report.result.report);
    };
    assert_eq!(asan.kind, ErrorKind::HeapUseAfterFree);
    assert_eq!(report.pid, Some(asan.pid));
    assert_eq!(report.report_pid_matches(), Some(true));
    assert_eq!((report.input, report.input_len), (path, 3));
    assert_eq!(report.target, program("use-after-free"));
    assert!(report.cleanup_complete && !report.capture_near_limit);
}

#[test]
fn nobody_symbolizes_if_the_options_say_so() {
    let report = run(ReproOptions {
        symbolize: false,
        ..options(input("off", b""), "heap-overflow")
    });
    assert_eq!(report.symbolizer, Symbolizer::Disabled);
    assert_eq!(report.symbolized(), Some(false));
    assert!(report.why_not_symbolized().is_some());
    assert_eq!(report.warnings(), [""; 0]);
}

#[test]
fn a_symbolizer_that_gives_no_names_is_not_said_to_be_missing() {
    // The report is forged, so nobody was asked for its names.
    let text = b"==1==ERROR: AddressSanitizer: SEGV on unknown address 0x0 (pc 0x1 bp 0x2 sp 0x3 T0)\n    #0 0x1  (/a+0x1)\n";
    let report = run(options(input("no-names", text), "echo-input"));
    if let Symbolizer::Program(_) = report.symbolizer {
        let why = report.why_not_symbolized().unwrap();
        assert!(why.starts_with("the symbolizer gave no names"), "{why}");
    }
    // It completed with a report of another process.
    assert!(report.result.is_contradictory());
    assert_eq!(report.warnings().len(), 2);
}

#[test]
fn a_report_that_cannot_be_read_is_not_hidden() {
    let text = b"==1==ERROR: AddressSanitizer: SEGV on unknown address nowhere\n";
    let report = run(options(input("malformed", text), "echo-input"));
    assert!(matches!(report.result.report, ReportOutcome::Malformed(_)));
    assert!(report.result.is_contradictory());
    assert_eq!(report.symbolized(), None);
    assert_eq!(report.report_pid_matches(), None);
}

#[test]
fn a_capture_that_may_have_lost_something_is_told() {
    // Writes of 4096 bytes: none fits in the first, and all fill the second.
    for (capture_capacity, length) in [(100, 0), (8192, 8192)] {
        let report = run(ReproOptions {
            capture_capacity,
            args: vec!["16".into()],
            ..options(input("full", b""), "flood")
        });
        assert_eq!(report.result.verdict, completed(0));
        assert_eq!(report.result.diagnostics.len(), length);
        assert!(report.capture_near_limit);
    }
}

#[test]
fn a_run_that_times_out_leaves_nothing_behind() {
    let report = run(ReproOptions {
        timeout: Duration::from_millis(200),
        args: vec!["hang".into()],
        ..options(input("hang", b""), "new-session")
    });
    assert_eq!(report.result.verdict, Verdict::TimedOut);
    assert!(report.cleanup_complete);
}

#[test]
fn an_input_is_refused_before_the_target_is_looked_for() {
    let error = splicefuzz::repro(ReproOptions::new("/dev/zero", "no-such-program")).unwrap_err();
    assert_eq!(error.class(), ErrorClass::Rejected);
    assert!(matches!(
        error,
        Error::Input {
            source: ReadError::NotRegular,
            ..
        }
    ));
    let path = input("no-target", b"");
    let error = splicefuzz::repro(ReproOptions::new(path, "no-such-program")).unwrap_err();
    assert_eq!(error.class(), ErrorClass::Environment);
}

#[test]
fn an_engine_with_several_threads_is_not_confined_and_that_is_an_error() {
    if splicefuzz_e2e::landlock().is_none() {
        return;
    }
    // The harness of the tests has a thread of its own, which would keep its rights.
    let mut options = options(input("engine-threads", b""), "exit-code");
    options.sandbox.launcher = Some(env!("CARGO_BIN_EXE_runner").into());
    options.sandbox.confine_engine = true;
    let error = splicefuzz::repro(options).unwrap_err();
    assert!(matches!(error, Error::Engine { .. }), "{error:?}");
    assert_eq!(error.class(), ErrorClass::Infrastructure);
    // Nothing was confined: this process can still open what it likes.
    assert!(std::fs::read_dir("/").is_ok());
}

#[test]
fn nothing_of_a_checkpoint_is_read_before_the_engine_is_confined() {
    if splicefuzz_e2e::landlock().is_none() {
        return;
    }
    let root = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("facade-order");
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("seeds")).unwrap();
    std::fs::write(root.join("seeds/a"), "x").unwrap();
    let options = |confine_engine| {
        let mut options = FuzzOptions::new(
            root.join("seeds"),
            root.join("out"),
            program("harness-nothing"),
        );
        options.budget = Some(Budget::Executions(20));
        options.sandbox.launcher = Some(env!("CARGO_BIN_EXE_runner").into());
        options.sandbox.confine_engine = confine_engine;
        options
    };
    splicefuzz::fuzz(options(false), Never, ()).unwrap();
    // With the other tests in one process, the directory can be in use for a moment
    // after its campaign ended. A child that another test starts has the descriptor
    // of the lock from when it was forked until it executes its program.
    let resume = |confine_engine| {
        let start = Instant::now();
        loop {
            let resumed = splicefuzz::resume(options(confine_engine), &[], Never, ());
            let error = resumed.unwrap_err();
            let in_use = matches!(error, Error::Output(StoreError::InUse { .. }));
            if !in_use || start.elapsed() > LONG {
                return error;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    };
    // Whoever reads one of these finds an error. An engine with the threads of this
    // process cannot be confined, so that is the error of one that is confined first.
    let mut queue = std::fs::read_dir(root.join("out/queue")).unwrap();
    let entry = queue.next().unwrap().unwrap().path();
    let names = ["out/splicefuzz/checkpoint", "out/events.jsonl"];
    let places = names.into_iter().map(|name| root.join(name));
    for place in places.chain([entry]) {
        let name = place.display();
        let kept = root.join("kept");
        std::fs::rename(&place, &kept).unwrap();
        let error = resume(true);
        assert!(matches!(error, Error::Engine { .. }), "{name}: {error:?}");
        let error = resume(false);
        assert!(
            matches!(error, Error::Output(_) | Error::Resume(_)),
            "{name}: {error:?}"
        );
        std::fs::rename(&kept, &place).unwrap();
    }
    std::fs::remove_dir_all(root).unwrap();
}
