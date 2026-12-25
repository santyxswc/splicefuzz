/*
 * @file grammar.rs
 * @brief Forms of a report that no fixture has.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

//! @brief Forms of a report that no fixture has.
//!
//! The headers are the format strings of the runtime of clang 23, with values.

use splicefuzz_triage::{Access, AccessKind, AsanReport, ErrorKind, StackRole};

use crate::fixtures::{describe_frame, describe_header, parse};

/// @brief Parses a report that has only a header.
///
/// @param header What follows the name of the tool.
///
/// @return The report.
fn header(header: &str) -> AsanReport {
    parse(format!("==1==ERROR: AddressSanitizer: {header}\n").as_bytes())
}

/// @brief Parses a report with one frame.
///
/// @param frame The frame after its indentation.
///
/// @return The frame, described.
fn frame(frame: &str) -> String {
    let report = parse(format!("==1==ERROR: AddressSanitizer: SEGV\n    {frame}\n\n").as_bytes());
    describe_frame(&report.error_stack().unwrap().frames[0])
}

#[test]
fn kinds_with_the_common_header() {
    let kinds = [
        (ErrorKind::HeapBufferOverflow, "heap-buffer-overflow"),
        (ErrorKind::StackBufferOverflow, "stack-buffer-overflow"),
        (ErrorKind::StackBufferUnderflow, "stack-buffer-underflow"),
        (
            ErrorKind::DynamicStackBufferOverflow,
            "dynamic-stack-buffer-overflow",
        ),
        (ErrorKind::GlobalBufferOverflow, "global-buffer-overflow"),
        (ErrorKind::ContainerOverflow, "container-overflow"),
        (ErrorKind::IntraObjectOverflow, "intra-object-overflow"),
        (ErrorKind::HeapUseAfterFree, "heap-use-after-free"),
        (ErrorKind::StackUseAfterReturn, "stack-use-after-return"),
        (ErrorKind::StackUseAfterScope, "stack-use-after-scope"),
        (ErrorKind::UseAfterPoison, "use-after-poison"),
        (ErrorKind::UnknownCrash, "unknown-crash"),
        (
            ErrorKind::InitializationOrderFiasco,
            "initialization-order-fiasco",
        ),
    ];
    for (kind, name) in kinds {
        let report = header(&format!(
            "{name} on address 0x1a at pc 0x2b bp 0x3c sp 0x4d"
        ));
        assert_eq!(report.kind, kind);
        assert_eq!(kind.to_string(), name);
        assert_eq!(
            [report.address, report.pc, report.bp, report.sp],
            [Some(0x1a), Some(0x2b), Some(0x3c), Some(0x4d)]
        );
        assert_eq!(report.thread, None);
    }
}

#[test]
fn kinds_of_signals() {
    let kinds = [
        (ErrorKind::Segv, "SEGV"),
        (ErrorKind::Bus, "BUS"),
        (ErrorKind::Fpe, "FPE"),
        (ErrorKind::Ill, "ILL"),
        (ErrorKind::Abrt, "ABRT"),
        (ErrorKind::Trap, "TRAP"),
    ];
    for (kind, name) in kinds {
        let report = header(&format!(
            "{name} on unknown address 0xffffffffffffffff (pc 0x2b bp 0x3c sp 0x4d T12)"
        ));
        assert_eq!(report.kind, kind);
        assert_eq!(kind.to_string(), name);
        assert_eq!(report.address, Some(u64::MAX));
        assert_eq!(report.sp, Some(0x4d));
        assert_eq!(report.thread, Some(12));
    }
}

#[test]
fn headers_with_their_own_form() {
    let registers = "pc -; bp -; sp -";
    let cases = [
        (
            "invalid-pointer-pair: 0x10 0x20",
            "invalid-pointer-pair; access -; address 0x000000000010",
            "-",
        ),
        (
            "out of memory: allocator is trying to allocate 0x1000 bytes",
            "out-of-memory; access -; address -",
            "-",
        ),
        (
            "allocator is out of memory trying to allocate 0x1000 bytes",
            "out-of-memory; access -; address -",
            "-",
        ),
        (
            "requested allocation size 0x10 exceeds maximum supported size of 0x8",
            "allocation-size-too-big; access -; address -",
            "-",
        ),
        (
            "invalid allocation alignment: 3, alignment must be a power of two (thread T2)",
            "invalid allocation alignment; access -; address -",
            "2",
        ),
        (
            "specified RSS limit exceeded, currently set to soft_rss_limit_mb=64",
            "specified RSS limit exceeded, currently set to soft_rss_limit_mb=64; access -; address -",
            "-",
        ),
        (
            "bad parameters to __sanitizer_annotate_contiguous_container:",
            "bad parameters to __sanitizer_annotate_contiguous_container; access -; address -",
            "-",
        ),
        (
            "a-kind-of-the-future on something else",
            "a-kind-of-the-future; access -; address -",
            "-",
        ),
        (
            "alloc-dealloc-mismatch",
            "alloc-dealloc-mismatch; access -; address -",
            "-",
        ),
        ("SEGV on unknown address", "SEGV; access -; address -", "-"),
    ];
    for (text, start, thread) in cases {
        assert_eq!(
            describe_header(&header(text)),
            format!("{start}; {registers}; thread {thread}; hints -")
        );
    }
}

#[test]
fn the_name_of_a_thread_is_not_read_as_a_value() {
    let name = "x at pc 0xzz bp 1 sp 2 (thread T9) on address zz";
    for (text, thread) in [
        (
            format!("attempting double-free on 0x10 in thread T3 ({name}):"),
            3,
        ),
        (
            format!(
                "attempting free on address which was not malloc()-ed: 0x10 in thread T4 ({name})"
            ),
            4,
        ),
    ] {
        let report = header(&text);
        assert_eq!(report.address, Some(0x10));
        assert_eq!(report.pc, None);
        assert_eq!(report.thread, Some(thread));
    }
    let report = header(&format!(
        "calloc parameters overflow: count * size (-1 * 2) cannot be represented in type size_t \
         (thread T5 ({name}))"
    ));
    assert_eq!(report.kind, ErrorKind::CallocOverflow);
    assert_eq!(report.thread, Some(5));
}

#[test]
fn an_unknown_thread_has_no_number() {
    for thread in ["-1", "4294967295"] {
        let report = header(&format!(
            "SEGV on unknown address (pc 0x1 bp 0x2 sp 0x3 T{thread})"
        ));
        assert_eq!(report.pc, Some(1));
        assert_eq!(report.thread, None);
    }
}

#[test]
fn the_line_of_the_access_completes_the_header() {
    let report = parse(
        b"==1==ERROR: AddressSanitizer: unknown-crash\nWRITE of size 32 at 0x10 thread T2 (a)\n",
    );
    assert_eq!(
        report.access,
        Some(Access {
            kind: AccessKind::Write,
            size: Some(32)
        })
    );
    assert_eq!(report.address, Some(0x10));
    assert_eq!(report.thread, Some(2));

    let report = parse(b"==1==ERROR: AddressSanitizer: a\nACCESS of size 0 at 0x10 thread T2\n");
    assert_eq!(report.access, None);
    assert_eq!(report.thread, Some(2));

    let report = parse(b"==1==ERROR: AddressSanitizer: a\nREAD of size 5\n");
    assert_eq!(report.access.unwrap().size, Some(5));
    assert_eq!(report.address, None);
}

#[test]
fn an_access_of_unknown_direction_is_missing() {
    let report = parse(
        b"==1==ERROR: AddressSanitizer: SEGV\n\
          ==1==The signal is caused by a UNKNOWN memory access.\n",
    );
    assert_eq!(report.access, None);
}

#[test]
fn what_follows_a_stack_does_not_describe_the_access() {
    let report = parse(
        b"==1==ERROR: AddressSanitizer: SEGV\n    #0 0x1 in f /a.c:1\n\n\
          READ of size zz\n==1==HINT: address points to the zero page.\n",
    );
    assert_eq!(report.access, None);
    assert!(!report.hints.address_in_zero_page);
}

#[test]
fn frames() {
    let cases = [
        ("#0 0x1", "#0 0x000000000001"),
        ("#7 0xAB in f", "#7 0x0000000000ab fn=f"),
        (
            "#0 0x1 in f(int, char const*)",
            "#0 0x000000000001 fn=f(int, char const*)",
        ),
        (
            "#0 0x1 in f(void (*)(int))",
            "#0 0x000000000001 fn=f(void (*)(int))",
        ),
        (
            "#0 0x1 in ns::S<int, 3>::operator()(int) const /src/a b (c)/d.cc:3:4",
            "#0 0x000000000001 fn=ns::S<int, 3>::operator()(int) const \
             source=/src/a b (c)/d.cc:3:4",
        ),
        (
            "#0 0x1 in operator new(unsigned long) (/opt/a (b)/c+0x1f) (BuildId: 0aF)",
            "#0 0x000000000001 fn=operator new(unsigned long) module=/opt/a (b)/c offset=0x1f \
             build=0aF",
        ),
        (
            "#0 0x1 in free+0x2a (/b/p+0x3)",
            "#0 0x000000000001 fn=free module=/b/p offset=0x3",
        ),
        (
            "#0 0x1 in f(int) src/a.c:3",
            "#0 0x000000000001 fn=f(int) source=src/a.c:3:-",
        ),
        (
            "#0 0x1 in f <null>:3:1",
            "#0 0x000000000001 fn=f source=<null>:3:1",
        ),
        (
            "#0 0x1 in start(void*) start.cpp.o",
            "#0 0x000000000001 fn=start(void*) source=start.cpp.o:0:-",
        ),
        (
            "#0 0x1  /src/a.c:3:1",
            "#0 0x000000000001 source=/src/a.c:3:1",
        ),
        (
            "#0 0x1  ([vdso]+0x9c5)",
            "#0 0x000000000001 module=[vdso] offset=0x9c5",
        ),
        (
            "#0 0x1  (linux-vdso.so.1+0x9c5)",
            "#0 0x000000000001 module=linux-vdso.so.1 offset=0x9c5",
        ),
        (
            "#0 0x1 in f (<unknown module>)",
            "#0 0x000000000001 fn=f module=<unknown module>",
        ),
        ("#0 0x1  (/b/a+0xzz)", "#0 0x000000000001 module=/b/a+0xzz"),
    ];
    for (text, expected) in cases {
        assert_eq!(frame(text), expected, "{text}");
    }
}

#[test]
fn names_are_bytes() {
    let report = parse(
        b"==1==ERROR: AddressSanitizer: SEGV\n    #0 0x1 in \xff\x1b[31m\0 /\xe2\x80\xae.c:1\n",
    );
    let frame = &report.error_stack().unwrap().frames[0];
    assert_eq!(
        frame.function.as_ref().unwrap().as_bytes(),
        b"\xff\x1b[31m\0"
    );
    assert_eq!(
        describe_frame(frame),
        r"#0 0x000000000001 fn=\xff\x1b[31m\x00 source=/\xe2\x80\xae.c:1:-"
    );
}

#[test]
fn roles() {
    let report = parse(
        b"==1==ERROR: AddressSanitizer: heap-use-after-free\n\
              #1 0x1\n\
          \x20   #0 0x1\n\
          noise of another thread\n\
          \x20   #1 0x2\n\
          freed by thread T1 (worker) here:\n    #0 0x3\n\n\
          previously allocated by thread T0 here:\n    #0 0x4\n\n\
          allocated by thread T0 here:\n    #0 0x5\n    #0 0x6\n\n\
          Memory was manually poisoned by thread T0:\n    #0 0x7\n\n\
          freed by thread T1 here:\n    <empty stack>\n\n    #0 0x8\n",
    );
    let roles: Vec<_> = report
        .stacks
        .iter()
        .map(|stack| (stack.role, stack.frames.iter().map(|f| f.pc).collect()))
        .collect::<Vec<(_, Vec<u64>)>>();
    assert_eq!(
        roles,
        [
            (StackRole::Error, vec![1, 2]),
            (StackRole::FreedBy, vec![3]),
            (StackRole::AllocatedBy, vec![4]),
            (StackRole::AllocatedBy, vec![5]),
            (StackRole::Other, vec![6]),
            (StackRole::Other, vec![7]),
            (StackRole::Other, vec![8]),
        ]
    );
}

#[test]
fn an_error_without_stack() {
    let report = parse(
        b"==1==ERROR: AddressSanitizer: SEGV\n    <empty stack>\n\n\
          Thread T1 created by T0 here:\n    #0 0x1\n",
    );
    assert_eq!(report.error_stack(), None);
    assert_eq!(report.stacks[0].role, StackRole::Other);
}

#[test]
fn a_summary_loses_the_spaces_around_it() {
    // The runtime leaves one at the end when there is no function.
    let report =
        parse(b"==1==ERROR: AddressSanitizer: SEGV\nSUMMARY: AddressSanitizer: SEGV (/a+0x1) \n");
    assert_eq!(report.summary.unwrap().as_bytes(), b"SEGV (/a+0x1)");
}
