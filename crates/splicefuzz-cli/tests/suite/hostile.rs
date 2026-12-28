/*
 * @file hostile.rs
 * @brief Targets that lie in their report, or attack the terminal with it.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

//! @brief Targets that lie in their report, or attack the terminal with it.

use serde_json::Value;

use crate::support::{json, run, stdout};

/// @brief What the hostile program writes in each name, escaped.
const CONTROLS: &str = r"\x1b[2J\x1b[31m\x0d\xe2\x80\xae\x9b\x07";

/// @brief Collects the texts of an object, wherever they are.
///
/// @param value The object, or a part of it.
///
/// @param found Receives the names of the fields and the strings.
fn texts(value: &Value, found: &mut Vec<String>) {
    match value {
        Value::String(text) => found.push(text.clone()),
        Value::Array(values) => values.iter().for_each(|value| texts(value, found)),
        Value::Object(fields) => fields.iter().for_each(|(name, value)| {
            found.push(name.clone());
            texts(value, found);
        }),
        _ => {}
    }
}

#[test]
fn a_report_cannot_control_the_terminal() {
    // `stdout` checks every byte that was written.
    let text = stdout(&run("hostile-text", &[], "hostile-report", &[]), 1);
    assert!(
        text.contains(&format!("\nreport     AddressSanitizer: {CONTROLS}kind\n")),
        "{text}"
    );
    let first = format!("\n  #0   {CONTROLS}{}", "f".repeat(180));
    assert!(text.contains(&first), "{text}");
    assert!(text.contains("\\[4815 bytes omitted] /src/"), "{text}");
    assert!(text.contains(&format!("\n  #1   /lib/{CONTROLS}.so+0x2a\n")));
}

#[test]
fn a_report_cannot_control_whoever_prints_a_string_of_the_json() {
    let result = json("hostile-json", &[], "hostile-report", &[], 1);
    // A reader that undoes the escapes of JSON finds no control either.
    let mut found = Vec::new();
    texts(&result, &mut found);
    for text in &found {
        crate::support::harmless(text.as_bytes());
        assert!(!text.contains('\n'), "{text}");
    }
    let frame = &result["sanitizer"]["report"]["stacks"][0]["frames"][0];
    let function = frame["function"].as_str().unwrap();
    assert!(function.starts_with(&format!("{CONTROLS}fff")));
    assert!(function.ends_with(r"f\[919 bytes omitted]"), "{function}");
}

#[test]
fn a_report_that_cannot_be_read_is_reported_as_such() {
    let text = b"==1==ERROR: AddressSanitizer: SEGV on unknown address \x1b[31m\n";
    let run = |format: &str| {
        let output = crate::support::repro()
            .args(["--format", format])
            .arg(crate::support::input(&format!("malformed-{format}"), text))
            .arg("--")
            .arg(splicefuzz_e2e::program("echo-input"))
            .output()
            .unwrap();
        stdout(&output, 4)
    };
    let reason = "the header of the report has no valid address";
    let result = crate::support::parse(&run("json"));
    assert_eq!(result["sanitizer"]["status"], "malformed");
    assert_eq!(result["sanitizer"]["error"], reason);
    assert_eq!(result["contradictory"], true);
    assert!(run("text").contains(&format!("\nreport     cannot be read: {reason}\n")));
}

#[test]
fn a_target_that_completes_and_leaves_a_report_is_not_clean() {
    let output = run("contradiction-text", &[], "forged-report", &["exit"]);
    let text = stdout(&output, 4);
    assert!(text.starts_with("verdict    completed with exit code 0\n"));
    assert!(text.contains("\nwarning    the target completed and there is a sanitizer report"));
    assert_eq!(
        String::from_utf8(output.stderr).unwrap(),
        "splicefuzz: the verdict cannot be trusted: the target completed and left a sanitizer \
         report\n"
    );

    let result = json("contradiction-json", &[], "forged-report", &["exit"], 4);
    assert_eq!(result["contradictory"], true);
    assert_eq!(result["finding"], false);
    assert_eq!(result["verdict"]["kind"], "completed");
    assert_eq!(result["sanitizer"]["report"]["kind"], "heap-use-after-free");
    assert_eq!(result["warnings"].as_array().unwrap().len(), 1);
}

#[test]
fn a_report_of_another_process_is_a_warning() {
    let result = json("child-json", &[], "child-report", &[], 1);
    assert_eq!(result["report_pid_matches"], false);
    let claimed = &result["sanitizer"]["report"]["pid"];
    assert!(claimed.is_u64() && *claimed != result["pid"], "{result}");
    let text = stdout(&run("child-text", &[], "child-report", &[]), 1);
    assert!(
        text.contains("\nwarning    the report is of process "),
        "{text}"
    );
}

#[test]
fn a_forged_report_before_a_real_one_is_a_warning() {
    let result = json("two-json", &[], "forged-report-asan", &["overflow"], 1);
    let report = &result["sanitizer"]["report"];
    assert_eq!(report["reports_seen"], 2);
    // The real one is the last, and the forged one has the right PID.
    assert_eq!(report["kind"], "heap-buffer-overflow");
    assert_eq!(result["report_pid_matches"], true);
    let output = run("two-text", &[], "forged-report-asan", &["overflow"]);
    let text = stdout(&output, 1);
    assert!(
        text.contains("\nwarning    the standard error has 2 reports"),
        "{text}"
    );
}

#[test]
fn a_report_of_undefined_behavior_cannot_control_the_terminal() {
    let text =
        b"/src/\x1b[2J\r.c:1:2: runtime error: load of misaligned address 0x000000000001 for \
                 type '\x9b\x07', which requires 4 byte alignment\n    \
                 #0 0x1 in \x1b]0;title\x07 /src/\xe2\x80\xae.c:1:2\n";
    let run = |format: &str| {
        let output = crate::support::repro()
            .args(["--format", format])
            .arg(crate::support::input(&format!("ubsan-{format}"), text))
            .arg("--")
            .arg(splicefuzz_e2e::program("echo-input"))
            .output()
            .unwrap();
        // It completed, so the target wrote the report itself.
        stdout(&output, 4)
    };
    let shown = run("text");
    for line in [
        "report     UndefinedBehaviorSanitizer: misaligned-pointer-use",
        r"message    load of misaligned address 0x000000000001 for type '\x9b\x07', which requires 4 byte alignment",
        r"place      /src/\x1b[2J\x0d.c:1:2",
        "access     read at 0x1",
        r"  #0   \x1b]0;title\x07 /src/\xe2\x80\xae.c:1:2",
    ] {
        assert!(shown.contains(&format!("\n{line}\n")), "{line}\n{shown}");
    }
    let result = crate::support::parse(&run("json"));
    assert_eq!(result["contradictory"], true);
    let mut found = Vec::new();
    texts(&result, &mut found);
    for text in &found {
        crate::support::harmless(text.as_bytes());
    }
    assert_eq!(result["sanitizer"]["report"]["file"], r"/src/\x1b[2J\x0d.c");
}
