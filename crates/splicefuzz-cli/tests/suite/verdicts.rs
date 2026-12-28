/*
 * @file verdicts.rs
 * @brief How each kind of ending is reported, and with which exit code.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

//! @brief How each kind of ending is reported, and with which exit code.

use crate::support::{has_symbolizer, input, json, repro, run, splicefuzz, stdout};

#[test]
fn an_exit_code_is_not_a_finding() {
    for code in ["0", "3", "139"] {
        let output = run(&format!("exit-{code}"), &[], "exit-code", &[code]);
        let text = stdout(&output, 0);
        assert!(
            text.starts_with(&format!("verdict    completed with exit code {code}\n")),
            "{text}"
        );
        assert!(
            text.contains(
                "\nreport     no AddressSanitizer or UndefinedBehaviorSanitizer report\n"
            )
        );
        assert_eq!(output.stderr, b"");
    }
}

#[test]
fn a_signal_is_a_finding_with_its_name() {
    for (number, name) in [
        ("4", "SIGILL"),
        ("5", "SIGTRAP"),
        ("6", "SIGABRT"),
        ("7", "SIGBUS"),
        ("8", "SIGFPE"),
        ("9", "SIGKILL"),
        ("11", "SIGSEGV"),
        ("13", "SIGPIPE"),
        ("15", "SIGTERM"),
    ] {
        let text = stdout(
            &run(&format!("signal-{number}"), &[], "raise", &[number]),
            1,
        );
        let expected = format!("verdict    crashed with {name} (signal {number})\n");
        assert!(text.starts_with(&expected), "{text}");
    }
}

/// @brief The programs that AddressSanitizer stops: their kind of error, the
/// access and its size.
const ASAN: [(&str, &str, &str, Option<u64>); 3] = [
    ("heap-overflow", "heap-buffer-overflow", "write", Some(1)),
    ("use-after-free", "heap-use-after-free", "read", Some(1)),
    ("null-write", "SEGV", "write", None),
];

#[test]
fn a_report_is_read_with_names_if_there_is_a_symbolizer() {
    for (program, kind, access, size) in ASAN {
        let result = json(&format!("names-{program}"), &[], program, &[], 1);
        assert_eq!(result["verdict"]["signal_name"], "SIGABRT", "{program}");
        assert_eq!(result["sanitizer"]["status"], "asan", "{program}");
        let report = &result["sanitizer"]["report"];
        assert_eq!(report["kind"], kind);
        assert_eq!(report["access"], access);
        assert_eq!(report["access_size"].as_u64(), size);
        assert_eq!(report["reports_seen"], 1);
        assert_eq!(result["report_pid_matches"], true);
        assert_eq!(result["contradictory"], false);
        assert_eq!(result["warnings"].as_array().unwrap().len(), 0);

        let stack = &report["stacks"][0];
        assert_eq!(stack["role"], "error");
        let names = &result["symbolization"];
        assert_eq!(names["symbolized"], has_symbolizer(), "{names}");
        if has_symbolizer() {
            let frame = &stack["frames"][0];
            assert_eq!(frame["function"], "main");
            let file = frame["file"].as_str().unwrap();
            assert!(file.ends_with(&format!("{program}.c")), "{file}");
            assert!(frame["line"].as_u64().unwrap() > 10);
            assert_eq!(names["symbolizer"], "program");
            assert!(names["reason"].is_null());
        }
    }
}

#[test]
fn without_a_symbolizer_a_report_has_addresses_and_the_reason() {
    for (program, kind, _, _) in ASAN {
        let options = ["--no-symbolize"];
        let result = json(&format!("off-{program}"), &options, program, &[], 1);
        let report = &result["sanitizer"]["report"];
        assert_eq!(report["kind"], kind);
        let frame = &report["stacks"][0]["frames"][0];
        assert!(frame["function"].is_null() && frame["file"].is_null());
        let module = frame["module"].as_str().unwrap();
        assert!(module.ends_with(program), "{module}");
        let offset = frame["module_offset"].as_str().unwrap();
        assert!(offset.starts_with("0x"), "{offset}");
        let names = &result["symbolization"];
        assert_eq!(names["symbolizer"], "disabled");
        assert_eq!(names["symbolized"], false);
        assert_eq!(names["reason"], "symbolization was turned off");
    }

    let output = repro()
        .env("PATH", "/nonexistent")
        .arg(input("no-symbolizer", b""))
        .arg("--")
        .arg(splicefuzz_e2e::program("heap-overflow"))
        .output()
        .unwrap();
    let text = stdout(&output, 1);
    assert!(
        text.contains("\nstack (no names: there is no llvm-symbolizer in PATH)\n  #0   /"),
        "{text}"
    );
}

#[test]
fn the_text_of_a_report_is_short_and_then_the_output_follows() {
    let output = run("text-report", &["--no-symbolize"], "heap-overflow", &[]);
    let text = stdout(&output, 1);
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines[0], "verdict    crashed with SIGABRT (signal 6)");
    assert!(lines[1].starts_with("elapsed    ") && lines[1].ends_with(" ms"));
    assert!(lines[2].starts_with("input      /") && lines[2].ends_with(" (0 bytes)"));
    assert!(lines[3].starts_with("target     /") && lines[3].ends_with("/heap-overflow"));
    assert!(lines[5].starts_with("sandbox    "), "{text}");
    assert_eq!(
        lines[6],
        "report     AddressSanitizer: heap-buffer-overflow"
    );
    assert!(lines[7].starts_with("access     write of 1 byte at 0x"));
    assert_eq!(lines[8], "stack (no names: symbolization was turned off)");
    let title = lines
        .iter()
        .position(|line| line.starts_with("standard error: "))
        .unwrap();
    assert!(lines.len() > title + 10);
    assert!(
        lines[title + 1..]
            .iter()
            .all(|line| line.starts_with("  |"))
    );
    assert_eq!(output.stderr, b"");
}

#[test]
fn undefined_behavior_has_a_report_too() {
    for program in ["signed-overflow", "signed-overflow-recover"] {
        let result = json(program, &[], program, &[], 1);
        assert_eq!(result["verdict"]["signal_name"], "SIGABRT");
        assert_eq!(result["sanitizer"]["status"], "ubsan");
        let report = &result["sanitizer"]["report"];
        assert_eq!(report["kind"], "signed-integer-overflow");
        let message = report["message"].as_str().unwrap();
        assert!(message.starts_with("signed integer overflow: 2147483647 + "));
        // The place comes from the compiler, with or without a symbolizer.
        let file = report["file"].as_str().unwrap();
        assert!(file.ends_with("/signed-overflow.c"), "{file}");
        assert!(report["line"].as_u64().unwrap() > 10 && report["column"].is_u64());
        assert_eq!(report["stacks"][0]["role"], "error");
        assert_eq!(report["reports_seen"], 1);
        // This report does not name its process.
        assert!(report["pid"].is_null() && result["report_pid_matches"].is_null());
        assert_eq!(result["symbolization"]["symbolized"], has_symbolizer());
        assert_eq!(result["warnings"].as_array().unwrap().len(), 0);
    }

    let output = run("text-ubsan", &["--no-symbolize"], "signed-overflow", &[]);
    let text = stdout(&output, 1);
    let lines: Vec<&str> = text.lines().skip(6).take(5).collect();
    assert_eq!(
        lines[0],
        "report     UndefinedBehaviorSanitizer: signed-integer-overflow"
    );
    assert!(lines[1].starts_with("message    signed integer overflow: 2147483647 + "));
    assert!(lines[2].starts_with("place      /") && lines[2].contains("/signed-overflow.c:"));
    assert_eq!(lines[3], "stack (no names: symbolization was turned off)");
    assert!(lines[4].starts_with("  #0   /"), "{}", lines[4]);
}

#[test]
fn a_target_that_does_not_end_is_a_finding() {
    let output = splicefuzz()
        .args(["repro", "--timeout", "200ms", "--no-core"])
        .arg(input("hang", b""))
        .arg("--")
        .arg(splicefuzz_e2e::program("busy-loop"))
        .output()
        .unwrap();
    let text = stdout(&output, 1);
    assert!(
        text.starts_with("verdict    timed out, and was killed\n"),
        "{text}"
    );
}

#[test]
fn the_input_reaches_the_target_by_either_way() {
    let path = input("either-way", b"a\nb");
    for arguments in [&[][..], &["@@"]] {
        let output = repro()
            .args(["--format", "json"])
            .arg(&path)
            .arg("--")
            .arg(splicefuzz_e2e::program("echo-input"))
            .args(arguments)
            .output()
            .unwrap();
        let result = crate::support::parse(&stdout(&output, 0));
        assert_eq!(result["verdict"]["exit_code"], 3);
        assert_eq!(result["input"]["size"], 3);
        assert_eq!(result["diagnostics"]["text"], r"a\x0ab");
    }
}

#[test]
fn a_target_without_a_slash_is_looked_up_in_the_path() {
    let program = splicefuzz_e2e::program("exit-code");
    let output = repro()
        .env("PATH", program.parent().unwrap())
        .arg(input("lookup", b""))
        .args(["--", "exit-code", "5"])
        .output()
        .unwrap();
    let text = stdout(&output, 0);
    assert!(text.starts_with("verdict    completed with exit code 5\n"));
    assert!(
        text.contains(&format!("\ntarget     {}\n", program.display())),
        "{text}"
    );

    // With a slash it is a path, from the current directory, and the report
    // has the absolute one.
    let output = repro()
        .current_dir(program.parent().unwrap())
        .arg(input("relative", b""))
        .args(["--", "./exit-code", "5"])
        .output()
        .unwrap();
    let text = stdout(&output, 0);
    assert!(
        text.contains(&format!("\ntarget     {}\n", program.display())),
        "{text}"
    );
}

#[test]
fn the_target_has_only_the_variables_it_was_given() {
    let output = repro()
        .env("GITHUB_TOKEN", "example")
        // A sandbox adds `TMPDIR`, which has a test of its own.
        .args(["--sandbox", "off", "--no-symbolize"])
        .args(["--env", "A=1", "--env", "B=x=y"])
        .arg(input("variables", b""))
        .arg("--")
        .arg(splicefuzz_e2e::program("environment"))
        .output()
        .unwrap();
    let text = stdout(&output, 0);
    let names: Vec<&str> = text
        .lines()
        .filter_map(|line| line.strip_prefix("  | "))
        .map(|line| line.split('=').next().unwrap())
        .collect();
    assert_eq!(names, ["A", "ASAN_OPTIONS", "B", "UBSAN_OPTIONS"]);
    assert!(text.contains("\n  | B=x=y\n"));
}

#[test]
fn core_dumps_follow_the_limits_of_the_user_unless_they_are_suppressed() {
    // This program does not crash: it prints its limits.
    let limits = |options: &[&str]| {
        let output = splicefuzz()
            .arg("repro")
            .args(options)
            .arg(input(&format!("core-{}", options.len()), b""))
            .arg("--")
            .arg(splicefuzz_e2e::program("limits"))
            .output()
            .unwrap();
        let text = stdout(&output, 0);
        let line = text.lines().find(|line| line.starts_with("  | core "));
        line.unwrap().to_owned()
    };
    let own = std::fs::read_to_string("/proc/self/limits").unwrap();
    let own = own
        .lines()
        .find_map(|line| line.strip_prefix("Max core file size"))
        .unwrap();
    let own: Vec<String> = own
        .split_whitespace()
        .take(2)
        .map(|limit| limit.replace("unlimited", "-1"))
        .collect();
    assert_eq!(limits(&[]), format!("  | core {}", own.join(" ")));
    if own[1] != "0" {
        assert_eq!(limits(&["--no-core"]), "  | core 1 1");
    }
}
