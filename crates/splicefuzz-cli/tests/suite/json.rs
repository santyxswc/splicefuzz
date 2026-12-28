/*
 * @file json.rs
 * @brief The fields that `docs/cli.md` promises.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

//! @brief The fields that `docs/cli.md` promises.

use serde_json::Value;

use crate::support::json;

/// @brief Gives the names of the fields of an object, in alphabetical order.
///
/// @param value The object.
///
/// @return The names.
fn fields(value: &Value) -> Vec<&str> {
    let mut names: Vec<&str> = value
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    names.sort_unstable();
    names
}

#[test]
fn a_run_with_a_report_has_every_documented_field() {
    let result = json("fields", &[], "null-write", &[], 1);
    assert_eq!(
        fields(&result),
        [
            "cleanup_complete",
            "contradictory",
            "diagnostics",
            "elapsed_us",
            "finding",
            "input",
            "limits",
            "pid",
            "report_pid_matches",
            "sandbox",
            "sanitizer",
            "schema",
            "symbolization",
            "target",
            "verdict",
            "warnings",
        ]
    );
    assert_eq!(result["schema"], "splicefuzz.repro/1");
    assert_eq!(result["finding"], true);
    assert_eq!(result["cleanup_complete"], true);
    assert!(result["elapsed_us"].as_u64().unwrap() > 0);
    assert_eq!(
        fields(&result["verdict"]),
        ["kind", "signal", "signal_name"]
    );
    assert_eq!(result["verdict"]["kind"], "crashed");
    assert_eq!(result["verdict"]["signal"], 6);
    assert_eq!(fields(&result["input"]), ["path", "size"]);
    assert_eq!(
        fields(&result["symbolization"]),
        ["path", "reason", "symbolized", "symbolizer"]
    );
    let diagnostics = &result["diagnostics"];
    assert_eq!(fields(diagnostics), ["near_limit", "size", "text"]);
    assert_eq!(diagnostics["near_limit"], false);

    let report = &result["sanitizer"]["report"];
    assert_eq!(fields(&result["sanitizer"]), ["report", "status"]);
    assert_eq!(
        fields(report),
        [
            "access",
            "access_size",
            "address",
            "hints",
            "kind",
            "omitted_lines",
            "omitted_stacks",
            "pc",
            "pid",
            "reports_seen",
            "stacks",
            "summary",
            "thread",
            "truncated",
        ]
    );
    assert_eq!(report["address"], "0x0");
    assert_eq!(report["hints"]["address_in_zero_page"], true);
    assert_eq!(
        fields(&report["hints"]),
        ["address_in_zero_page", "high_address", "pc_in_zero_page"]
    );
    let stack = &report["stacks"][0];
    assert_eq!(fields(stack), ["frames", "omitted_frames", "role"]);
    assert_eq!(
        fields(&stack["frames"][0]),
        [
            "build_id",
            "column",
            "file",
            "function",
            "index",
            "line",
            "module",
            "module_offset",
            "pc",
        ]
    );
}

#[test]
fn the_other_endings_have_their_own_fields() {
    let result = json("fields-exit", &[], "exit-code", &["3"], 0);
    let expected: Value = serde_json::from_str(r#"{"kind":"completed","exit_code":3}"#).unwrap();
    assert_eq!(result["verdict"], expected);
    let expected: Value = serde_json::from_str(r#"{"status":"none"}"#).unwrap();
    assert_eq!(result["sanitizer"], expected);

    let options = ["--timeout", "200ms"];
    let output = crate::support::splicefuzz()
        .args(["repro", "--no-core", "--format", "json"])
        .args(options)
        .arg(crate::support::input("fields-hang", b""))
        .arg("--")
        .arg(splicefuzz_e2e::program("busy-loop"))
        .output()
        .unwrap();
    let result = crate::support::parse(&crate::support::stdout(&output, 1));
    let expected: Value = serde_json::from_str(r#"{"kind":"timed_out"}"#).unwrap();
    assert_eq!(result["verdict"], expected);
    assert!(result["elapsed_us"].as_u64().unwrap() >= 200_000);
}
