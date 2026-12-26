/*
 * @file failures.rs
 * @brief Failures of the setup, which are never verdicts.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

//! @brief Failures of the setup, which are never verdicts.

use std::error::Error as _;
use std::io::ErrorKind;
use std::path::PathBuf;

use splicefuzz_core::coverage::Trace;
use splicefuzz_e2e::program;
use splicefuzz_engine::Executor as _;
use splicefuzz_exec::sanitizer_options::OptionsError;
use splicefuzz_exec::{ExecError, ForkExec, Settings, SpawnError, Step, TargetCommand};

use crate::support::{command, completed, patient};

#[test]
fn a_program_that_cannot_be_executed_has_no_verdict() {
    let cases = [
        (program("missing"), ErrorKind::NotFound),
        (program("not-executable"), ErrorKind::PermissionDenied),
        (program(""), ErrorKind::PermissionDenied),
        // Not looked up in PATH.
        (PathBuf::from("true"), ErrorKind::NotFound),
    ];
    for (path, kind) in cases {
        let target = TargetCommand {
            program: path.clone(),
            args: Vec::new(),
        };
        let mut executor = ForkExec::new(target, patient()).unwrap();
        let error = executor.run(b"", &mut Trace::new()).unwrap_err();
        assert!(error.source().is_some());
        assert!(error.to_string().starts_with("cannot start "), "{error}");
        let ExecError::Start {
            program,
            source: SpawnError::Execute(source),
        } = error
        else {
            panic!("{}: {error:?}", path.display());
        };
        assert_eq!(program, path);
        assert_eq!(source.kind(), kind, "{}", path.display());
        assert_eq!(executor.diagnostics(), b"");
        assert_eq!(executor.last_sweep(), None);
        assert_eq!(executor.last_pid(), None);
    }
}

#[test]
fn a_file_that_is_not_a_program_is_not_given_to_the_shell() {
    // It has the text `exit 0`, so a shell would turn it into a verdict.
    let mut executor = ForkExec::new(command("not-a-program", &[]), patient()).unwrap();
    let error = executor.run(b"", &mut Trace::new()).unwrap_err();
    let ExecError::Start {
        source: SpawnError::Execute(source),
        ..
    } = error
    else {
        panic!("{error:?}");
    };
    // ENOEXEC has no kind of its own.
    assert_eq!(source.raw_os_error(), Some(8));
}

#[test]
fn a_failed_run_does_not_spoil_the_next_one() {
    let mut broken = ForkExec::new(command("missing", &[]), patient()).unwrap();
    broken.run(b"", &mut Trace::new()).unwrap_err();
    let mut executor = ForkExec::new(command("exit-code", &["3"]), patient()).unwrap();
    assert_eq!(
        executor.run(b"", &mut Trace::new()).unwrap().verdict,
        completed(3)
    );
}

#[test]
fn options_that_contradict_the_fuzzer_are_an_error() {
    let settings = Settings {
        env: vec![("ASAN_OPTIONS".into(), "abort_on_error=0".into())],
        ..patient()
    };
    let error = ForkExec::new(command("exit-code", &[]), settings).unwrap_err();
    assert!(matches!(
        error,
        ExecError::Options(OptionsError::Conflict {
            variable: "ASAN_OPTIONS",
            key: "abort_on_error",
            ..
        })
    ));
    assert_eq!(
        error.to_string(),
        "ASAN_OPTIONS sets abort_on_error=0, and the fuzzer needs abort_on_error=1"
    );
}

#[test]
fn a_capture_that_no_file_can_hold_is_an_error() {
    let settings = Settings {
        capture_capacity: u64::MAX,
        ..patient()
    };
    let mut executor = ForkExec::new(command("exit-code", &[]), settings).unwrap();
    let error = executor.run(b"", &mut Trace::new()).unwrap_err();
    assert!(matches!(
        error,
        ExecError::System {
            step: Step::Capture,
            ..
        }
    ));
}
