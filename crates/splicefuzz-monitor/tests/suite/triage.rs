/*
 * @file triage.rs
 * @brief Tests of the report of a triage as JSON and as SARIF.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.7.0
 * @copyright Apache-2.0
 */

//! @brief Tests of the report of a triage as JSON and as SARIF.
//!
//! The structure of the log is checked against the text of SARIF 2.1.0, errata 01,
//! section by section. The test of `splicefuzz triage` uses the official schema.

use std::collections::BTreeSet;
use std::io;

use serde_json::{Value, json};
use splicefuzz_core::{Signal, Verdict};
use splicefuzz_monitor::{sarif, triage};
use splicefuzz_triage::{Limits, SignaturePolicy, TriageLimits, TriageReport, diagnose};

/// @brief Writes a report of AddressSanitizer about a write.
///
/// @param function The function of the first frame.
///
/// @param file Its file.
///
/// @return The text.
fn write_in(function: &str, file: &str) -> String {
    format!(
        "==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x9000 at pc 0x1 bp 0x1 \
         sp 0x1\nWRITE of size 4 at 0x9000 thread T0\n    #0 0x1 in {function} {file}:4:8\n"
    )
}

/// @brief Makes a report of runs that ended with SIGABRT.
///
/// @param runs The name of each input, and what the run wrote.
///
/// @return The report.
fn report_of(runs: &[(&str, &str)]) -> TriageReport {
    let policy = SignaturePolicy::default();
    let mut report = TriageReport::new(b"target", policy, TriageLimits::default());
    let signal = Signal::new(6).unwrap();
    for (name, text) in runs {
        let verdict = Verdict::Crashed { signal };
        let diagnosis = diagnose(verdict, text.as_bytes(), &Limits::default());
        report.add(name.as_bytes(), &diagnosis).unwrap();
    }
    report
}

/// @brief Writes a report as SARIF and checks its structure.
///
/// @param report The report.
///
/// @param root The directory with the code.
///
/// @return The only run of the log.
fn log(report: &TriageReport, root: Option<&str>) -> Value {
    let mut bytes = Vec::new();
    sarif::write(report, root.map(str::as_bytes), &mut bytes).unwrap();
    assert!(
        bytes
            .iter()
            .all(|byte| *byte == b'\n' || (0x20..0x7f).contains(byte))
    );
    let log: Value = serde_json::from_slice(&bytes).unwrap();
    // 3.13.2 to 3.13.4.
    assert_eq!(log["version"], "2.1.0");
    assert!(
        log["$schema"]
            .as_str()
            .unwrap()
            .ends_with("/sarif-schema-2.1.0.json")
    );
    assert_eq!(log["runs"].as_array().unwrap().len(), 1);
    let run = log["runs"][0].clone();
    // 3.19.8, 3.19.12 and 3.19.17.
    let driver = &run["tool"]["driver"];
    assert_eq!(driver["name"], "splicefuzz");
    assert_eq!(driver["semanticVersion"], env!("CARGO_PKG_VERSION"));
    assert!(
        driver["informationUri"]
            .as_str()
            .unwrap()
            .starts_with("https://")
    );
    // 3.14.14: without a `uri`, there is no `uriBaseId` either.
    let base = &run["originalUriBaseIds"]["%SRCROOT%"];
    assert!(base["description"]["text"].is_string());
    assert_eq!(base.as_object().unwrap().len(), 1);
    // 3.14.27 and 3.30.6: no columns, and so no unit.
    assert_eq!(run["columnKind"], Value::Null);

    // 3.49.3 and 3.7.3: the rules are different from each other.
    let rules = driver["rules"].as_array().unwrap();
    let ids: BTreeSet<&str> = rules.iter().map(|it| it["id"].as_str().unwrap()).collect();
    assert_eq!(ids.len(), rules.len());
    for rule in rules {
        assert!(rule["shortDescription"]["text"].is_string());
        let text = rule["fullDescription"]["text"].as_str().unwrap();
        assert!(text.contains("heuristic"));
        // 3.8.2: the tags are different from each other.
        let tags = rule["properties"]["tags"].as_array().unwrap();
        let unique: BTreeSet<&str> = tags.iter().map(|it| it.as_str().unwrap()).collect();
        assert_eq!(unique.len(), tags.len());
        assert_eq!(rule["properties"]["security-severity"], Value::Null);
    }
    // 3.14.23: the results are there also if there is none.
    for result in run["results"].as_array().unwrap() {
        // 3.27.6 and 3.52.5: the index is the one of the rule with that name.
        let index = usize::try_from(result["ruleIndex"].as_u64().unwrap()).unwrap();
        assert_eq!(rules[index]["id"], result["ruleId"]);
        // 3.27.10.
        let level = result["level"].as_str().unwrap();
        assert!(["error", "warning", "note"].contains(&level));
        // 3.11.5 and 3.11.6: no links and no places for arguments.
        let text = result["message"]["text"].as_str().unwrap();
        assert!(!text.contains(['[', ']', '{', '}']), "{text}");
        assert!(text.contains("heuristic"));
        // 3.27.17 and 3.5.4.2.
        let fingerprint = &result["partialFingerprints"]["splicefuzzSignature/v1"];
        assert_eq!(fingerprint.as_str().unwrap().len(), 16);
        // 3.27.31.
        assert!(result["occurrenceCount"].as_u64().unwrap() > 0);
        for location in result["locations"].as_array().unwrap() {
            if let Some(physical) = location.get("physicalLocation") {
                let artifact = &physical["artifactLocation"];
                assert_eq!(artifact["uriBaseId"], "%SRCROOT%");
                check_uri(artifact["uri"].as_str().unwrap());
                // 3.30.5.
                assert!(physical["region"]["startLine"].as_u64().unwrap() > 0);
            }
            for logical in location["logicalLocations"]
                .as_array()
                .into_iter()
                .flatten()
            {
                // 3.33.5 and 3.33.7.
                assert!(logical["fullyQualifiedName"].is_string());
                assert_eq!(logical["kind"], "function");
            }
        }
    }
    run
}

/// @brief Asserts that a reference stays in the directory (3.4.3, and RFC 3986, 4.2).
///
/// @param uri The reference.
fn check_uri(uri: &str) {
    assert!(!uri.is_empty() && !uri.starts_with('/'), "{uri}");
    assert!(
        uri.split('/').all(|part| !["", ".", ".."].contains(&part)),
        "{uri}"
    );
    let allowed = |byte: u8| byte.is_ascii_alphanumeric() || b"-._~/%".contains(&byte);
    assert!(uri.bytes().all(allowed), "{uri}");
}

/// @brief Gives the reference to a file in the log.
///
/// @param file The path that the target wrote.
///
/// @param root The directory with the code.
///
/// @return The reference, or `None` if the result has no file.
fn uri(file: &str, root: Option<&str>) -> Option<String> {
    let run = log(&report_of(&[("x", &write_in("f", file))]), root);
    let location = &run["results"][0]["locations"][0];
    // The function is there in any case.
    assert_eq!(location["logicalLocations"][0]["fullyQualifiedName"], "f");
    location["physicalLocation"]["artifactLocation"]["uri"]
        .as_str()
        .map(str::to_owned)
}

#[test]
fn a_group_is_a_result() {
    let write = write_in("put", "/work/src/a.c");
    let read = write.replace("WRITE", "READ");
    let division = "/work/src/b.c:7:3: runtime error: division by zero\n";
    let report = report_of(&[
        ("a", &write),
        ("b", &write),
        ("c", &read),
        ("d", division),
        ("e", ""),
    ]);
    let run = log(&report, Some("/work"));

    let rules = run["tool"]["driver"]["rules"].as_array().unwrap();
    let ids: Vec<&Value> = rules.iter().map(|rule| &rule["id"]).collect();
    assert_eq!(
        ids,
        [
            "asan-heap-buffer-overflow-cwe-122",
            "asan-heap-buffer-overflow-cwe-125",
            "signal-signal",
            "ubsan-divide-by-zero-cwe-369",
        ]
        .iter()
        .collect::<Vec<_>>()
    );
    assert_eq!(
        rules[0]["properties"]["tags"],
        json!(["security", "external/cwe/cwe-122", "external/cwe/cwe-787"])
    );
    assert_eq!(rules[2]["properties"]["tags"], json!(["security"]));

    let first = &run["results"][0];
    assert_eq!(first["level"], "error");
    assert_eq!(
        first["message"]["text"],
        "heap-buffer-overflow write in put. Class: memory-corruption (heuristic). 2 inputs, such \
         as a"
    );
    assert_eq!(first["occurrenceCount"], 2);
    assert_eq!(
        first["locations"],
        json!([{
            "physicalLocation": {
                "artifactLocation": { "uri": "src/a.c", "uriBaseId": "%SRCROOT%" },
                "region": { "startLine": 4 },
            },
            "logicalLocations": [{ "fullyQualifiedName": "put", "kind": "function" }],
        }])
    );
    let signature = report.groups()[0].signature.to_string();
    assert_eq!(
        first["partialFingerprints"]["splicefuzzSignature/v1"],
        signature
    );

    // Of a signal nothing is known, and of the division only the place.
    let results = run["results"].as_array().unwrap();
    let signal = results
        .iter()
        .find(|it| it["ruleId"] == "signal-signal")
        .unwrap();
    assert_eq!(signal["locations"], json!([]));
    let division = results
        .iter()
        .find(|it| it["ruleId"] == "ubsan-divide-by-zero-cwe-369")
        .unwrap();
    let location = &division["locations"][0];
    assert_eq!(location["physicalLocation"]["region"]["startLine"], 7);
    assert_eq!(location.get("logicalLocations"), None);
    assert_eq!(run["properties"]["findings"], 5);
}

#[test]
fn a_result_only_names_files_of_the_source_root() {
    let root = Some("/work/project/");
    for (file, expected) in [
        ("/work/project/src/a.c", Some("src/a.c")),
        ("/work/project/./src//b/../a.c", Some("src/a.c")),
        ("/work/project/a b#?%.c", Some("a%20b%23%3F%25.c")),
        ("/work/project/a\u{1b}\u{e9}.c", Some("a%1B%C3%A9.c")),
        ("src/a.c", Some("src/a.c")),
        ("/work/projects/a.c", None),
        ("/work/project/../other/a.c", None),
        ("/work/project/../../etc/passwd", None),
        ("/etc/passwd", None),
        ("../../etc/passwd", None),
        ("src/../../a.c", None),
        ("/work/project", None),
        ("/../../work/project/a.c", None),
        // With the colon encoded they are odd names of a directory, not a scheme.
        ("file:///etc/passwd", Some("file%3A/etc/passwd")),
        ("https://example.org/x", Some("https%3A/example.org/x")),
        ("//example.org/x", None),
    ] {
        assert_eq!(uri(file, root).as_deref(), expected, "{file}");
    }
    // Without a root, nothing says which absolute paths are of the project.
    assert_eq!(uri("/work/project/src/a.c", None), None);
    assert_eq!(uri("src/a.c", None).as_deref(), Some("src/a.c"));
    // A root that makes no sense accepts nothing.
    assert_eq!(uri("/work/a.c", Some("/..")), None);
    let long = format!("/work/project/{}.c", "a".repeat(5000));
    assert_eq!(uri(&long, root), None);
}

#[test]
fn text_of_the_target_does_not_change_the_structure() {
    let evil = "[x](https://evil) {0} \"},{\u{1b}[31m\\";
    let text = write_in(evil, "/work/a.c").replace("heap-buffer-overflow", "evil\"kind");
    let mut report = report_of(&[(evil, &text)]);
    let completed = Verdict::Completed { exit_code: 0 };
    let fine = diagnose(completed, b"", &Limits::default());
    report.add(evil.as_bytes(), &fine).unwrap();
    let run = log(&report, Some("/work"));
    // A kind that is not known gives no name of a rule.
    assert_eq!(run["results"][0]["ruleId"], "asan-unknown-error");
    let message = run["results"][0]["message"]["text"].as_str().unwrap();
    assert!(
        message.contains("\\x5bx\\x5d(https://evil) \\x7b0\\x7d"),
        "{message}"
    );

    let mut bytes = Vec::new();
    triage::write(&report, &mut bytes).unwrap();
    let object: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        object["groups"][0]["inputs"][0],
        object["not_reproduced"][0]["input"]
    );
    assert!(!object["groups"][0].to_string().contains("\\u001b"));
}

#[test]
fn the_object() {
    let write = write_in("put", "/work/a.c");
    let policy = SignaturePolicy::default();
    let limits = TriageLimits {
        max_groups: 1,
        ..TriageLimits::default()
    };
    let mut report = TriageReport::new(b"target", policy, limits);
    let signal = Signal::new(6).unwrap();
    for (name, verdict, text) in [
        ("a", Verdict::Crashed { signal }, write.as_str()),
        ("b", Verdict::TimedOut, ""),
        ("c", Verdict::Completed { exit_code: 0 }, ""),
    ] {
        let diagnosis = diagnose(verdict, text.as_bytes(), &Limits::default());
        report.add(name.as_bytes(), &diagnosis).unwrap();
    }
    report.add_not_run(b"d", "it is a link").unwrap();
    report.omit(3);
    let mut bytes = Vec::new();
    triage::write(&report, &mut bytes).unwrap();
    assert!(bytes.ends_with(b"}\n"));
    let object: Value = serde_json::from_slice(&bytes).unwrap();
    // What somebody else knows about the runs comes after all of this.
    let mut more = Vec::new();
    triage::write_with(&report, json!({ "sandbox": [1] }), &mut more).unwrap();
    let own = bytes.strip_suffix(b"}\n").unwrap();
    let rest = more.strip_prefix(own).unwrap();
    assert_eq!(rest, b",\"sandbox\":[1]}\n");
    let expected = json!({
        "schema": "splicefuzz.triage/1",
        "target": "target",
        "policy": { "name": "3-functions", "frames": 3, "precision": "function" },
        "class_note": splicefuzz_triage::CLASS_NOTE,
        "findings": 2,
        "classes": [
            { "class": "memory-corruption", "groups": 1 },
            { "class": "invalid-read", "groups": 0 },
            { "class": "unknown", "groups": 0 },
            { "class": "undefined-behavior", "groups": 0 },
            { "class": "stop", "groups": 0 },
            { "class": "hang", "groups": 0 },
        ],
        "groups": [{
            "id": report.groups()[0].id,
            "signature": report.groups()[0].signature.to_string(),
            "kind": "heap-buffer-overflow write",
            "frames": ["put"],
            "class": "memory-corruption",
            "worst": {
                "input": "a", "reported_by": "asan", "kind": "heap-buffer-overflow",
                "class": "memory-corruption", "cwes": [122, 787], "function": "put",
                "file": "/work/a.c", "line": 4, "column": 8,
            },
            "count": 1,
            "inputs": ["a"],
        }],
        "ungrouped": [{
            "input": "b", "reported_by": "timeout", "kind": "timeout", "class": "hang",
            "cwes": [], "function": null, "file": null, "line": null, "column": null,
        }],
        "not_reproduced": [{
            "input": "c", "verdict": { "kind": "completed", "exit_code": 0 },
            "contradictory": false,
        }],
        "not_run": [{ "input": "d", "reason": "it is a link" }],
        "omitted": 3,
    });
    assert_eq!(object, expected);
    let run = log(&report, None);
    assert_eq!(run["properties"]["ungroupedFindings"], 1);
    assert_eq!(run["properties"]["notReproduced"], 1);
    assert_eq!(run["properties"]["notRun"], 1);
    assert_eq!(run["properties"]["omitted"], 3);
}

#[test]
fn a_line_that_is_not_known_gives_no_file() {
    let text = "a.c:0:0: runtime error: division by zero\n";
    let run = log(&report_of(&[("x", text)]), None);
    assert_eq!(run["results"][0]["locations"], json!([]));
}

#[test]
fn a_destination_that_fails_is_an_error() {
    let report = report_of(&[("x", "")]);
    let mut none: [u8; 0] = [];
    let error = sarif::write(&report, None, &mut none[..]).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::WriteZero);
    let error = triage::write(&report, &mut none[..]).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::WriteZero);
}
