/*
 * @file standalone.rs
 * @brief Without a fuzzer, an instrumented program is like any other.
 * @author Santiago Caicedo
 * @date 2026-12-26
 * @since 0.3.0
 * @copyright Apache-2.0
 */

//! @brief Without a fuzzer, an instrumented program is like any other.

use splicefuzz_os::spawn::Exit;
use splicefuzz_proto::layout::LOG_LEN;

use crate::support::{target, tool};

#[test]
fn it_does_the_same_as_the_plain_one() {
    let (plain, instrumented) = (target("coverage-plain"), target("coverage"));
    for input in [
        &b""[..],
        b"a",
        b"b",
        b"l\x07",
        b"s",
        b"c",
        b"e",
        b"t",
        b"f",
        b"o0123456789abcdef",
        b"u\0",
        b"v",
    ] {
        assert_eq!(instrumented.alone(input), plain.alone(input), "{input:?}");
    }
    let late = target("coverage-late").arg(splicefuzz_e2e::program("libcoverage-library.so"));
    assert_eq!(late.alone(b"").stdout, "69\n");
}

#[test]
fn a_region_that_cannot_be_used_is_said_once_and_ignored() {
    let not_a_number = "it is not the number of a descriptor";
    let not_a_region = "it does not name a sealed memory file";
    for (value, reason) in [
        ("x", not_a_number),
        ("-1", not_a_number),
        ("7 ", not_a_number),
        ("99999999999999999999", not_a_number),
        ("2147483648", not_a_number),
        // Not open.
        ("2147483647", not_a_region),
        ("1000", not_a_region),
        // Its standard output, which is a sealed memory file here, and is only
        // open for writing.
        ("1", "the memory file cannot be mapped"),
    ] {
        let ended = target("coverage")
            .env("SPLICEFUZZ_MAP_FD", value)
            .alone(b"a");
        assert_eq!(ended.exit, Exit::Code(1), "{value}");
        assert_eq!(ended.stdout, "main\na\n", "{value}");
        assert_eq!(
            ended.stderr,
            format!("splicefuzz: ignoring SPLICEFUZZ_MAP_FD: {reason}\n")
        );
    }
    // Empty is the same as absent, and the table alone asks for nothing.
    for variable in ["SPLICEFUZZ_MAP_FD", "SPLICEFUZZ_TABLE_FD"] {
        let value = if variable.contains("MAP") { "" } else { "x" };
        let ended = target("coverage").env(variable, value).alone(b"a");
        assert_eq!((ended.exit, ended.stderr.as_str()), (Exit::Code(1), ""));
    }
}

#[test]
fn a_region_that_is_smaller_than_the_header_is_ignored() {
    let map = splicefuzz_os::shared::SharedRegion::new(4095).unwrap();
    let ended = target("coverage")
        .start(b"a", Some(&map), None)
        .wait(crate::support::LONG);
    assert_eq!(ended.exit, Exit::Code(1));
    assert!(ended.stderr.ends_with("the memory file has a wrong size\n"));
    assert!(crate::support::bytes(&map).iter().all(|byte| *byte == 0));
}

#[test]
fn a_program_that_the_target_executes_finds_no_region() {
    // The variables are empty, and the descriptors are closed: the next one
    // that is free is the one that it is without a fuzzer.
    let seen = target("coverage").observe(b"v");
    assert_eq!(seen.ended.stdout, "main\n[] [] 3\n");
}

#[test]
fn a_pipe_that_cannot_be_used_is_ignored_with_a_reason() {
    // The standard input is a memory file, and the numbers are of no pipe.
    for (variable, value, reason) in [
        (
            "SPLICEFUZZ_CONTROL_FD",
            "x",
            "it is not the number of a descriptor",
        ),
        (
            "SPLICEFUZZ_CONTROL_FD",
            "0",
            "it does not name that end of a pipe",
        ),
        (
            "SPLICEFUZZ_STATUS_FD",
            "1",
            "it does not name that end of a pipe",
        ),
        (
            "SPLICEFUZZ_STATUS_FD",
            "1000",
            "it does not name that end of a pipe",
        ),
        (
            "SPLICEFUZZ_INPUT_FD",
            "1000",
            "it does not name a sealed memory file",
        ),
    ] {
        let ended = target("coverage").env(variable, value).alone(b"a");
        assert_eq!(
            (ended.exit, ended.stdout.as_str()),
            (Exit::Code(1), "main\na\n")
        );
        assert_eq!(
            ended.stderr,
            format!("splicefuzz: ignoring {variable}: {reason}\n")
        );
    }
}

#[test]
fn a_target_with_the_comparison_log_does_its_work_without_a_fuzzer() {
    for name in [
        "compare",
        "compare-static",
        "compare-sanitized",
        "compare-checked",
        "compare-cxx",
    ] {
        for input in ["", "n", "s", "S", "b", "e", "v", "t", "i", "c"] {
            // Without a map, nobody looks at this.
            let program = target(name).env("SPLICEFUZZ_LOG_FD", "x");
            let ended = program.alone(input.as_bytes());
            assert_eq!(
                ended.exit,
                Exit::Code(0),
                "{name} {input}: {}",
                ended.stderr
            );
            assert_eq!((ended.stdout.as_str(), ended.stderr.as_str()), ("", ""));
        }
    }
}

#[test]
fn a_log_that_cannot_be_used_is_said_once_and_ignored() {
    let map = target("compare").map();
    let small = splicefuzz_os::shared::SharedRegion::new(4096).unwrap();
    let started = target("compare").start_with(
        b"b",
        &[("SPLICEFUZZ_MAP_FD", &map), ("SPLICEFUZZ_LOG_FD", &small)],
    );
    let ended = started.wait(crate::support::LONG);
    assert_eq!(ended.exit, Exit::Code(0));
    assert_eq!(
        ended.stderr,
        "splicefuzz: ignoring SPLICEFUZZ_LOG_FD: the memory file has a wrong size\n"
    );
    assert!(crate::support::bytes(&small).iter().all(|byte| *byte == 0));
}

#[test]
fn a_target_without_the_log_leaves_it_as_it_was() {
    let map = target("coverage").map();
    let log = splicefuzz_os::shared::SharedRegion::new(LOG_LEN).unwrap();
    let regions = [("SPLICEFUZZ_MAP_FD", &map), ("SPLICEFUZZ_LOG_FD", &log)];
    let ended = target("coverage")
        .start_with(b"a", &regions)
        .wait(crate::support::LONG);
    assert_eq!((ended.exit, ended.stderr.as_str()), (Exit::Code(1), ""));
    assert!(crate::support::bytes(&log).iter().all(|byte| *byte == 0));
}

#[test]
fn the_log_needs_nothing_that_could_come_back_to_it() {
    let object = splicefuzz_e2e::program("splicefuzz-log.o");
    let words = [
        "--undefined-only".into(),
        "--just-symbol-name".into(),
        object.into(),
    ];
    let mut names: Vec<String> = tool("llvm-nm", &words).lines().map(str::to_owned).collect();
    names.sort_unstable();
    assert_eq!(
        names,
        [
            "__errno_location",
            "__real_bcmp",
            "__real_memcmp",
            "__real_strcasecmp",
            "__real_strcmp",
            "__real_strncasecmp",
            "__real_strncmp",
            "dl_iterate_phdr",
            "getpid",
            "splicefuzz_map_region",
            "syscall",
        ]
    );
}
