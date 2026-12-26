/*
 * @file crashes.rs
 * @brief Exit codes, signals and sanitizers.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

//! @brief Exit codes, signals and sanitizers.

use splicefuzz_core::Verdict;
use splicefuzz_core::coverage::Trace;
use splicefuzz_e2e::SYMBOLIZER;
use splicefuzz_engine::Executor as _;
use splicefuzz_exec::sanitizer_options::Symbolize;
use splicefuzz_exec::{ForkExec, SanitizerPolicy, Settings};

use crate::support::{command, completed, crashed, patient, run, text};

const SIGABRT: u8 = 6;

#[test]
fn an_exit_code_is_never_a_crash() {
    for code in [0, 1, 77, 134, 139, 255] {
        let args = [&*code.to_string()];
        let (verdict, _) = run(command("exit-code", &args), patient(), b"");
        assert_eq!(verdict, completed(code));
    }
}

#[test]
fn every_signal_that_ends_a_process_is_reported() {
    // ILL, TRAP, ABRT, BUS, FPE, KILL, SEGV, PIPE, TERM.
    for signal in [4, 5, 6, 7, 8, 9, 11, 13, 15] {
        let args = [&*signal.to_string()];
        let (verdict, _) = run(command("raise", &args), patient(), b"");
        assert_eq!(verdict, crashed(signal));
    }
}

/// @brief The programs with a sanitizer, what their report says, and how they
/// end when the options of the sanitizer are not set.
const SANITIZED: [(&str, &str, u8); 6] = [
    ("heap-overflow", "AddressSanitizer: heap-buffer-overflow", 1),
    ("use-after-free", "AddressSanitizer: heap-use-after-free", 1),
    ("null-write", "AddressSanitizer: SEGV", 1),
    ("recursion", "AddressSanitizer: stack-overflow", 1),
    ("signed-overflow", "signed integer overflow", 1),
    ("signed-overflow-recover", "signed integer overflow", 0),
];

#[test]
fn an_error_that_a_sanitizer_finds_is_a_crash_with_its_report() {
    for (name, report, _) in SANITIZED {
        let (verdict, executor) = run(command(name, &[]), patient(), b"");
        assert_eq!(verdict, crashed(SIGABRT), "{name}");
        let text = text(&executor);
        assert!(text.contains(report), "{name}: {text}");
        // The stack is there, with addresses and without names.
        assert!(text.contains("#0 0x"), "{name}: {text}");
        assert!(
            !text.contains(".c:") || name.starts_with("signed"),
            "{name}: {text}"
        );
    }
}

#[test]
fn without_the_options_the_same_errors_look_like_an_ordinary_exit() {
    // This is why the options are required. If a compiler changes it, the
    // options and their documentation have to be looked at again.
    for (name, report, exit_code) in SANITIZED {
        let settings = Settings {
            sanitizers: SanitizerPolicy::Untouched,
            ..patient()
        };
        let (verdict, executor) = run(command(name, &[]), settings, b"");
        assert_eq!(verdict, completed(exit_code), "{name}");
        assert!(text(&executor).contains(report), "{name}");
    }
}

#[test]
fn a_symbolizer_gives_names_to_the_frames() {
    let settings = Settings {
        sanitizers: SanitizerPolicy::Enforce(Symbolize::External(SYMBOLIZER.into())),
        ..patient()
    };
    let (verdict, executor) = run(command("heap-overflow", &[]), settings, b"");
    assert_eq!(verdict, crashed(SIGABRT));
    let text = text(&executor);
    assert!(text.contains("in main"), "{text}");
    assert!(text.contains("heap-overflow.c:"), "{text}");
}

#[test]
fn a_flood_of_output_is_cut_and_does_not_block_the_target() {
    let settings = Settings {
        capture_capacity: 1 << 20,
        ..patient()
    };
    // 16 MiB.
    let (verdict, executor) = run(command("flood", &["4096"]), settings, b"");
    assert_eq!(verdict, completed(0));
    assert_eq!(executor.diagnostics().len(), 1 << 20);
    assert!(executor.diagnostics().iter().all(|byte| *byte == b'x'));
}

#[test]
fn the_results_of_one_run_do_not_reach_the_next() {
    let mut executor = ForkExec::new(command("echo-input", &[]), patient()).unwrap();
    assert_eq!(executor.diagnostics(), b"");
    assert_eq!(executor.last_sweep(), None);
    assert_eq!(executor.last_pid(), None);
    assert_eq!(
        executor.run(b"first", &mut Trace::new()).unwrap().verdict,
        completed(5)
    );
    assert_eq!(executor.diagnostics(), b"first");
    assert!(executor.last_sweep().unwrap().complete);
    let first = executor.last_pid().unwrap();
    assert_eq!(
        executor.run(b"", &mut Trace::new()).unwrap().verdict,
        completed(0)
    );
    assert_eq!(executor.diagnostics(), b"");
    assert_ne!(executor.last_pid(), Some(first));
}

#[test]
fn the_process_of_a_report_is_the_one_that_was_run() {
    let (_, executor) = run(command("heap-overflow", &[]), patient(), b"");
    let header = format!("=={}==ERROR:", executor.last_pid().unwrap());
    assert!(text(&executor).contains(&header), "{header}");
}

#[test]
fn a_target_without_end_times_out() {
    for name in ["busy-loop", "ignore-signals"] {
        let settings = Settings {
            timeout: std::time::Duration::from_millis(200),
            ..Settings::default()
        };
        let timeout = settings.timeout;
        let mut executor = ForkExec::new(command(name, &[]), settings).unwrap();
        let execution = executor.run(b"", &mut Trace::new()).unwrap();
        assert_eq!(execution.verdict, Verdict::TimedOut, "{name}");
        assert!(execution.elapsed >= timeout, "{name}");
    }
}
