/*
 * @file signature.rs
 * @brief Which crashes have the same signature.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.7.0
 * @copyright Apache-2.0
 */

//! @brief Which crashes have the same signature.

use std::collections::BTreeSet;
use std::fmt::Write as _;

use splicefuzz_core::Verdict;
use splicefuzz_triage::{Diagnosis, Limits, Precision, Signature, SignaturePolicy, diagnose};

use crate::check::is_printable;
use crate::diagnosis::{aborted, crashed};
use crate::{fixtures, ubsan};

/// @brief Signs with a policy.
///
/// @param policy The policy.
///
/// @param diagnosis What happened.
///
/// @return The signature.
///
/// @pre It is a crash.
fn sign_with(policy: SignaturePolicy, diagnosis: &Diagnosis) -> Signature {
    let signature = policy.sign(diagnosis.cause().unwrap());
    let shown = signature.to_string();
    assert_eq!(shown.len(), 16);
    assert!(shown.bytes().all(|byte| byte.is_ascii_hexdigit()));
    assert!(is_printable(signature.kind()));
    assert!(signature.frames().iter().all(|frame| is_printable(frame)));
    assert!(signature.frames().iter().all(|frame| frame.len() < 250));
    signature
}

/// @brief Signs with the default policy.
///
/// @param text The report.
///
/// @return The signature.
fn sign(text: impl AsRef<[u8]>) -> Signature {
    sign_with(SignaturePolicy::default(), &aborted(text))
}

/// @brief Writes a report.
///
/// @param kind The kind of error.
///
/// @param frames What follows the program counter in each frame.
///
/// @return The text.
fn report(kind: &str, frames: &[&str]) -> String {
    let mut text = format!("==1==ERROR: AddressSanitizer: {kind} on address 0x9000\n");
    for (at, frame) in frames.iter().enumerate() {
        writeln!(text, "    #{at} {:#x} {frame}", 0x5000 + at).unwrap();
    }
    text
}

/// @brief Gives the frames of the signature of a stack.
///
/// @param frames As for [`report`].
///
/// @return The frames.
fn frames(frames: &[&str]) -> Vec<String> {
    sign(report("SEGV", frames)).frames().to_vec()
}

#[test]
fn the_signatures_of_real_reports() {
    for (name, kind, frames) in [
        (
            "heap-buffer-overflow-write.symbolized",
            "heap-buffer-overflow write",
            &["main"][..],
        ),
        ("double-free.symbolized", "double-free", &["main"]),
        ("abrt.symbolized", "ABRT", &["main"]),
        ("odr-violation.symbolized", "odr-violation", &[]),
        ("segv-null-call.symbolized", "SEGV read", &["?"]),
        (
            "cxx-names.symbolized",
            "heap-buffer-overflow read",
            &["(anonymous namespace)::Box<>::get", "twice<>", "inlined"],
        ),
    ] {
        let signature = sign(fixtures::read(name));
        assert_eq!(signature.kind(), kind, "{name}");
        assert_eq!(signature.frames(), frames, "{name}");
    }
    let signature = sign(ubsan::read("static.symbolized"));
    assert_eq!(signature.kind(), "signed-integer-overflow");
    assert_eq!(signature.frames(), ["add", "main"]);
    // The same in the dynamic program.
    assert_eq!(signature, sign(ubsan::read("signed-add.symbolized")));
    assert_eq!(signature, sign(ubsan::read("with-asan.symbolized")));
    let unsymbolized = sign(ubsan::read("signed-add.unsymbolized"));
    assert!(unsymbolized.frames()[0].starts_with("signed-add+0x"));
}

#[test]
fn a_signature_does_not_change_between_versions() {
    // A change here is a change of the rules, and needs another number in the hash.
    let signature = sign(report("SEGV", &["in a /a.c:1", "in b /a.c:2"]));
    assert_eq!(signature.to_string(), "f7bb4b6f02d90300");
}

#[test]
fn addresses_and_lines_do_not_matter_and_functions_do() {
    let base = sign(report("SEGV", &["in a /a.c:1", "in b /a.c:2"]));
    let moved = report("SEGV", &["in a /x.c:7", "in b /x.c:8"]).replace("0x50", "0x7f50");
    assert_eq!(sign(moved), base);
    for other in [
        report("SEGV", &["in a /a.c:1", "in c /a.c:2"]),
        report("SEGV", &["in b /a.c:1", "in a /a.c:2"]),
        report("BUS", &["in a /a.c:1", "in b /a.c:2"]),
        report("SEGV", &["in a /a.c:1"]),
        report("SEGV", &["in ab /a.c:1"]),
    ] {
        assert_ne!(sign(&other), base, "{other}");
        assert_ne!(sign(&other).to_string(), base.to_string(), "{other}");
    }
}

#[test]
fn frames_that_are_not_of_the_program_are_left_out() {
    let found = frames(&[
        "in __asan_memcpy (/build/a+0x1)",
        "in __interceptor_strlen (/build/a+0x1)",
        "in __sanitizer::Abort() (/build/a+0x1)",
        "in memmove /build/a.c:3",
        "in __memmove_avx_unaligned_erms (/lib/libc.so.6+0x2)",
        "in __memmove_avx_unaligned_erms memmove.o",
        "in helper (/usr/lib/libc.so.6+0x2)",
        "in clock (linux-vdso.so.1+0x2)",
        "in clock ([vdso]+0x2)",
        "in anything (/lib/ld-linux-x86-64.so.2+0x2)",
        "in x (/lib/libclang_rt.asan-x86_64.so+0x2)",
        "in __wrap_memcmp /src/runtime.c:3",
        "in __memcpy_chk (/build/a+0x1)",
        "in operator new(unsigned long) (/build/a+0x1)",
        "in __assert_fail assert.o",
        "in splicefuzz_run /src/driver.c:3",
        "in mine /src/a.c:3",
        "in libcurl_get (/lib/libcurl.so.4+0x2)",
    ]);
    assert_eq!(found, ["mine", "libcurl_get"]);
    // Names that only start alike are of the program.
    let own = [
        "in memcpy_fast /a.c:1",
        "in readline /a.c:1",
        "in aborted /a.c:1",
    ];
    assert_eq!(frames(&own), ["memcpy_fast", "readline", "aborted"]);
    // So are a version for a processor of something else, and what is only called like
    // the versions of glibc at its start.
    let own = ["in decode_avx2 /a.c:1", "in __memory_pool_get /a.c:1"];
    assert_eq!(frames(&own), ["decode_avx2", "__memory_pool_get"]);
}

#[test]
fn what_calls_the_harness_does_not_take_part() {
    let harness = "in LLVMFuzzerTestOneInput /src/h.c:3";
    let driver = frames(&["in f /a.c:1", harness, "in main /driver.c:3"]);
    let other = frames(&["in f /a.c:1", harness, "in fuzzer::Fuzzer::Run() /b.cpp:3"]);
    assert_eq!(driver, ["f", "LLVMFuzzerTestOneInput"]);
    assert_eq!(driver, other);
}

#[test]
fn frames_without_a_name() {
    assert_eq!(
        frames(&[" (/build/a+0x12)", " (/x/build/a+0x34)", " (a\u{1b}+0x5)"]),
        ["a+0x12", "a+0x34", "a\\xc2\\x9b+0x5"].map(|it| it.replace("\\xc2\\x9b", "\\x1b"))
    );
    // The directory does not take part.
    assert_eq!(
        sign(report("SEGV", &[" (/build/a+0x12)"])),
        sign(report("SEGV", &[" (/other/a+0x12)"]))
    );
    assert_eq!(
        frames(&[" (<unknown module>)", "in main /a.c:1"]),
        ["?", "main"]
    );
    assert_eq!(frames(&["in main /a.c:1", " (<unknown module>)"]), ["main"]);
    assert_eq!(frames(&[]), [""; 0]);
}

#[test]
fn repeated_frames_and_recursion() {
    assert_eq!(
        frames(&["in f /a.c:1", "in f /a.c:2", "in g /a.c:3", "in f /a.c:2"]),
        ["f", "g", "f"]
    );
    // Where the stack ended does not matter if two functions call each other, whichever
    // sanitizer says that it was exhausted.
    for tool in ["AddressSanitizer", "UndefinedBehaviorSanitizer"] {
        let deep = |first: &str, second: &str| {
            let mut stack = vec!["in leaf /a.c:9"];
            stack.extend([first, second].repeat(20));
            sign(report("stack-overflow", &stack).replace("AddressSanitizer", tool))
        };
        let signature = deep("in even /a.c:1", "in odd /a.c:2");
        assert_eq!(signature.kind(), "stack-overflow", "{tool}");
        assert_eq!(signature.frames(), ["even", "odd"], "{tool}");
        assert_eq!(signature, deep("in odd /a.c:2", "in even /a.c:1"), "{tool}");
    }
    // Without a recursion, the frames are the usual ones.
    let large = sign(report(
        "stack-overflow",
        &["in big /a.c:1", "in main /a.c:2"],
    ));
    assert_eq!(large.frames(), ["big", "main"]);
    let undefined = sign(ubsan::read("stack-overflow.symbolized"));
    assert_eq!(undefined.kind(), "stack-overflow");
    assert_eq!(undefined.frames().len(), 1);
}

#[test]
fn the_direction_of_an_access_is_part_of_the_kind() {
    let text = "==1==ERROR: AddressSanitizer: SEGV on unknown address (pc 0x1 bp 0x2 sp 0x3 T0)\n\
                ==1==The signal is caused by a READ memory access.\n";
    assert_eq!(sign(text).kind(), "SEGV read");
    let high = format!(
        "{text}==1==Hint: this fault was caused by a dereference of a high value address\n"
    );
    assert_eq!(sign(high).kind(), "SEGV");
    let null = ubsan::read("null-store.symbolized");
    assert_eq!(sign(null).kind(), "null-pointer-use write");
}

#[test]
fn only_the_stack_of_the_error_takes_part() {
    let with = |freed: &str| {
        let text = report("heap-use-after-free", &["in use /a.c:1"]);
        sign(format!(
            "{text}\nfreed by thread T0 here:\n    #0 0x1 in {freed} /a.c:3\n"
        ))
    };
    assert_eq!(with("close_a"), with("close_b"));
}

#[test]
fn a_policy_is_a_value_that_can_be_compared() {
    let stack = ["in a /a.c:1", "in b /a.c:2", "in c /a.c", "in d /a.c:4"];
    let diagnosis = aborted(report("SEGV", &stack));
    let with = |frames, precision| {
        sign_with(SignaturePolicy { frames, precision }, &diagnosis)
            .frames()
            .to_vec()
    };
    assert_eq!(with(0, Precision::Function), [""; 0]);
    assert_eq!(with(1, Precision::Function), ["a"]);
    assert_eq!(with(usize::MAX, Precision::Function), ["a", "b", "c", "d"]);
    assert_eq!(with(3, Precision::Line), ["a:1", "b:2", "c"]);
    let lines = SignaturePolicy {
        precision: Precision::Line,
        ..SignaturePolicy::default()
    };
    assert_eq!(lines.to_string(), "3-lines");
    assert_ne!(lines, SignaturePolicy::default());
}

#[test]
fn a_very_deep_stack_gives_at_most_64_frames() {
    let stack: Vec<String> = (0..200).map(|at| format!("in f{at} /a.c:1")).collect();
    let stack: Vec<&str> = stack.iter().map(String::as_str).collect();
    let policy = SignaturePolicy {
        frames: usize::MAX,
        precision: Precision::Function,
    };
    let signature = sign_with(policy, &aborted(report("SEGV", &stack)));
    assert_eq!(signature.frames().len(), 64);
}

#[test]
fn a_signal_and_a_timeout_have_no_frames() {
    let policy = SignaturePolicy::default();
    let limits = Limits::default();
    let segv = sign_with(policy, &diagnose(crashed(11), b"", &limits));
    assert_eq!((segv.kind(), segv.frames().len()), ("signal 11", 0));
    let abort = sign_with(policy, &diagnose(crashed(6), b"", &limits));
    assert_ne!(segv, abort);
    // The report of a run that was stopped does not say why it was.
    let text = report("SEGV", &["in a /a.c:1"]);
    let slow = sign_with(
        policy,
        &diagnose(Verdict::TimedOut, text.as_bytes(), &limits),
    );
    assert_eq!((slow.kind(), slow.frames().len()), ("timeout", 0));
}

#[test]
fn hostile_names_are_escaped_and_cut() {
    let evil = "\u{1b}[2J`|<script>";
    let found = frames(&[&format!("in {evil} /a.c:1")]);
    assert!(found[0].starts_with("\\x1b[2J`|<"));
    // A name of a megabyte is cut to be shown, and all of it counts.
    let limits = Limits {
        max_line_len: 1 << 22,
        max_report_len: 1 << 23,
        max_name_len: 1 << 21,
        ..Limits::default()
    };
    let long = |end: &str| {
        let name = "A".repeat(1 << 20) + end;
        let text = report("SEGV", &[&format!("in {name} /a.c:1")]);
        let diagnosis = diagnose(crashed(6), text.as_bytes(), &limits);
        sign_with(SignaturePolicy::default(), &diagnosis)
    };
    let (one, other) = (long("x"), long("y"));
    assert_eq!(one.frames(), other.frames());
    assert!(one.frames()[0].ends_with("A\\[1048377 bytes omitted]"));
    assert_ne!(one.to_string(), other.to_string());
    assert_ne!(one, other);
    // An escape is not cut in two.
    let found = frames(&[&format!("in {}\u{1b}\u{1b} /a.c:1", "A".repeat(198))]);
    assert!(
        found[0].ends_with("A\\x1b\\[4 bytes omitted]"),
        "{}",
        found[0]
    );
    // One that ends after the limit is whole, and then nothing is missing.
    let found = frames(&[&format!("in {}\u{1b} /a.c:1", "A".repeat(198))]);
    assert_eq!(found, ["A".repeat(198) + "\\x1b"]);
    let found = frames(&[&format!("in {}\\\\\\ /a.c:1", "A".repeat(199))]);
    assert!(
        found[0].ends_with("A\\\\\\[4 bytes omitted]"),
        "{}",
        found[0]
    );
}

#[test]
fn every_fixture_has_a_signature() {
    let mut seen = BTreeSet::new();
    for name in fixtures::names() {
        seen.insert(sign(fixtures::read(&name)));
    }
    for name in ubsan::names() {
        seen.insert(sign(ubsan::read(&name)));
    }
    assert!(seen.len() > 60, "{}", seen.len());
}
