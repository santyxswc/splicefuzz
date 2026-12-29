/*
 * @file tests.rs
 * @brief Tests of the layout with runs that no test program can produce at will.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

//! @brief Tests of the layout with runs that no test program can produce at will.

use std::time::Duration;

use splicefuzz::doctor::Check;
use splicefuzz::repro::Symbolizer;
use splicefuzz::triage::{Limits, diagnose};
use splicefuzz::{EngineReport, Layer, LayerState, Reproduction, SandboxOptions, Signal};

use super::*;

/// @brief A run that ended with a report.
///
/// @param verdict How it ended.
///
/// @param diagnostics What the target wrote.
///
/// @return The run of process 7.
fn run(verdict: Verdict, diagnostics: &[u8]) -> ReproReport {
    let report = diagnose(verdict, diagnostics, &Limits::default()).report;
    ReproReport {
        input: "input".into(),
        input_len: 1,
        target: "/target".into(),
        result: Reproduction {
            verdict,
            elapsed: Duration::from_micros(12_345),
            report,
            diagnostics: diagnostics.to_vec(),
        },
        pid: Some(7),
        capture_near_limit: false,
        symbolizer: Symbolizer::Disabled,
        cleanup_complete: true,
        limits: ResourceLimits {
            file_size: Some(1 << 30),
            memory: MemoryLimit::AddressSpace(2 << 30),
            ..ResourceLimits::default()
        },
        sandbox: no_sandbox(),
    }
}

/// @brief A machine that allows no layer.
pub(super) fn no_sandbox() -> SandboxReport {
    let missing = |layer| (layer, LayerState::Missing("why".to_owned()));
    SandboxReport {
        options: SandboxOptions::default(),
        layers: Layer::ALL.map(missing).to_vec(),
        landlock: None,
        hiding: None,
        hidden: Vec::new(),
        writable: Vec::new(),
        working_directory_hidden: false,
        symbolizer_hidden: None,
        engine: EngineReport {
            state: LayerState::Off,
            landlock: None,
            readable: Vec::new(),
            writable: Vec::new(),
        },
    }
}

/// @brief A crash with SIGSEGV.
fn crashed() -> Verdict {
    let signal = Signal::new(11).unwrap();
    Verdict::Crashed { signal }
}

#[test]
fn a_run_without_a_report_takes_a_few_lines() {
    let text = repro(&run(Verdict::Completed { exit_code: 3 }, b""), Style::PLAIN);
    assert_eq!(
        text,
        "verdict    completed with exit code 3\n\
         elapsed    12.3 ms\n\
         input      input (1 byte)\n\
         target     /target\n\
         limits     1GiB for a file, 2GiB of address space\n\
         sandbox    none: why\n\
         report     no AddressSanitizer or UndefinedBehaviorSanitizer report\n\
         standard error: empty\n"
    );
}

#[test]
fn processes_that_were_left_are_a_warning() {
    let mut report = run(crashed(), b"");
    assert!(!repro(&report, Style::PLAIN).contains("warning"));
    report.cleanup_complete = false;
    let text = repro(&report, Style::PLAIN);
    assert!(
        text.contains("\nwarning    not every process that the target left could be ended"),
        "{text}"
    );
}

#[test]
fn a_report_that_does_not_explain_the_signal_is_a_warning() {
    let report = b"==7==ERROR: AddressSanitizer: SEGV on address 0x000000000010\n";
    let text = repro(&run(crashed(), report), Style::PLAIN);
    assert!(
        text.contains(
            "\nwarning    the target ended with signal 11, and a sanitizer ends it with signal 6: "
        ),
        "{text}"
    );
    let signal = Signal::new(6).unwrap();
    let text = repro(&run(Verdict::Crashed { signal }, report), Style::PLAIN);
    assert!(!text.contains("warning"), "{text}");
}

#[test]
fn a_real_time_signal_has_no_name() {
    let signal = Signal::new(40).unwrap();
    let text = repro(&run(Verdict::Crashed { signal }, b""), Style::PLAIN);
    assert!(text.starts_with("verdict    crashed with signal 40\n"));
}

#[test]
fn the_target_cannot_write_a_line_of_this_program() {
    let text = repro(
        &run(crashed(), b"\nverdict    completed\n\x1b[31m\r\\\n\n"),
        Style::PLAIN,
    );
    let end =
        "standard error: 31 bytes\n  |\n  | verdict    completed\n  | \\x1b[31m\\x0d\\\\\n  |\n";
    assert!(text.ends_with(end), "{text}");
}

#[test]
fn long_output_is_cut_and_says_by_how_much() {
    let mut report = run(crashed(), &vec![b'x'; SHOWN_DIAGNOSTICS + 5]);
    report.capture_near_limit = true;
    let text = repro(&report, Style::PLAIN);
    assert!(text.contains("standard error: 16389 bytes, close to the limit of the capture"));
    assert!(text.ends_with("x\n  5 bytes more\n"));
}

#[test]
fn every_form_of_a_frame_has_a_line() {
    let long = "f".repeat(5000);
    let mut diagnostics = format!(
        "==7==ERROR: AddressSanitizer: SEGV on unknown address 0x000000000010 \
         (pc 0x1 bp 0x2 sp 0x3 T0)\n\
         ==7==The signal is caused by a WRITE memory access.\n\
         ==7==HINT: address points to the zero page.\n\
         \x20   #0 0x1 in {long} /src/a.c:4:8\n\
         \x20   #1 0x2 in g /src/a.c:9\n\
         \x20   #2 0x3  (/lib/c.so+0x2a)\n\
         \x20   #3 0x4  (<unknown module>)\n"
    );
    for index in 4..40 {
        let _ = writeln!(diagnostics, "    #{index} 0x5 in h /src/a.c:1:1");
    }
    let text = repro(&run(crashed(), diagnostics.as_bytes()), Style::PLAIN);
    let lines: Vec<&str> = text.lines().skip(6).take(8).collect();
    assert_eq!(lines[0], "report     AddressSanitizer: SEGV");
    assert_eq!(lines[1], "access     write at 0x10, in the first page");
    assert_eq!(lines[2], "stack");
    let first = format!(
        "  #0   {}\\[4800 bytes omitted] /src/a.c:4:8",
        "f".repeat(200)
    );
    assert_eq!(lines[3], first);
    assert_eq!(lines[4], "  #1   g /src/a.c:9");
    assert_eq!(lines[5], "  #2   /lib/c.so+0x2a");
    assert_eq!(lines[6], "  #3   <unknown module>");
    assert!(text.contains("\n  8 more\n"), "{text}");
}

#[test]
fn colour_marks_the_verdict_and_the_warnings_only() {
    let mut report = run(crashed(), b"text\n");
    report.cleanup_complete = false;
    let text = repro(&report, Style::COLOURED);
    assert!(text.starts_with("verdict    \x1b[31mcrashed with SIGSEGV (signal 11)\x1b[0m\n"));
    assert_eq!(text.matches('\x1b').count(), 4);

    let report = |status| DoctorReport {
        schema: "",
        checks: vec![Check {
            name: "name",
            status,
            value: "value".to_owned(),
            note: "Note.".to_owned(),
        }],
    };
    for (status, line) in [
        (Status::Ok, "\x1b[32mok      \x1b[0m"),
        (Status::Warning, "\x1b[33mwarning \x1b[0m"),
        (Status::Missing, "\x1b[31mmissing \x1b[0m"),
        (Status::Unknown, "\x1b[33munknown \x1b[0m"),
    ] {
        let text = doctor(&report(status), Style::COLOURED);
        assert_eq!(text, format!("{line} name: value\n         Note.\n"));
    }
}
