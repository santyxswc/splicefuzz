/*
 * @file sarif.rs
 * @brief The report of a triage as SARIF, for the services that show code findings.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.7.0
 * @copyright Apache-2.0
 */

//! @brief The report of a triage as SARIF, for the services that show code findings.
//!
//! The format is SARIF 2.1.0 with the first errata, and the numbers here are the ones of
//! its sections. There is one result for each group, because a result is a problem to
//! solve and not an input.
//!
//! Three decisions differ from what a reader could expect:
//!
//! * The weaknesses are tags, `external/cwe/cwe-122`. 3.8.2.1 recommends taxonomies
//!   instead, but the tags are what GitHub reads.
//! * There is no `security-severity`, which GitHub turns into "critical" or "high". A
//!   heuristic must not look like a measured score.
//! * There is no column. Clang counts bytes, and 3.14.27 only knows units of UTF-16 and
//!   code points.

use std::fmt::Write as _;
use std::io::{self, Write};

use serde::Serialize;
use splicefuzz_triage::{CLASS_NOTE, Class, Finding, Group, Text, TriageReport};

/// @brief The schema of the format.
const SCHEMA: &str =
    "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json";

/// @brief The name of the directory to which every path is relative (3.4.4). GitHub
/// reads it as the root of the repository.
const SOURCE_ROOT: &str = "%SRCROOT%";

/// @brief The whole log (3.13).
#[derive(Serialize)]
struct Log {
    /// @brief 3.13.3.
    #[serde(rename = "$schema")]
    schema: &'static str,
    /// @brief 3.13.2.
    version: &'static str,
    /// @brief 3.13.4.
    runs: [Run; 1],
}

/// @brief A run of the tool (3.14).
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Run {
    /// @brief 3.14.6.
    tool: Tool,
    /// @brief 3.14.14.
    original_uri_base_ids: Bases,
    /// @brief 3.14.23. It is there also if it is empty.
    results: Vec<Outcome>,
    /// @brief What the format has no field for (3.8).
    properties: Totals,
}

/// @brief The directories to which paths are relative.
#[derive(Serialize)]
struct Bases {
    /// @brief The only one. It has no `uri`, so as not to tell where the user keeps the
    /// code.
    #[serde(rename = "%SRCROOT%")]
    source: Described,
}

/// @brief Something that only has a description.
#[derive(Serialize)]
struct Described {
    /// @brief The description.
    description: Message,
}

/// @brief The tool (3.18).
#[derive(Serialize)]
struct Tool {
    /// @brief 3.18.2.
    driver: Driver,
}

/// @brief The program (3.19).
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Driver {
    /// @brief 3.19.8.
    name: &'static str,
    /// @brief 3.19.12.
    semantic_version: &'static str,
    /// @brief 3.19.17.
    information_uri: &'static str,
    /// @brief 3.19.23.
    rules: Vec<Rule>,
}

/// @brief A rule (3.49): a kind of error with a weakness.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Rule {
    /// @brief 3.49.3.
    id: String,
    /// @brief 3.49.9.
    short_description: Message,
    /// @brief 3.49.10.
    full_description: Message,
    /// @brief The tags (3.8.2).
    properties: Tags,
}

/// @brief The tags of a rule.
#[derive(Serialize)]
struct Tags {
    /// @brief The tags.
    tags: Vec<String>,
}

/// @brief A text (3.11).
#[derive(Serialize)]
struct Message {
    /// @brief 3.11.8.
    text: String,
}

/// @brief A result (3.27).
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Outcome {
    /// @brief 3.27.5.
    rule_id: String,
    /// @brief 3.27.6.
    rule_index: usize,
    /// @brief 3.27.10.
    level: &'static str,
    /// @brief 3.27.11.
    message: Message,
    /// @brief 3.27.12. Empty if nothing is known.
    locations: Vec<Location>,
    /// @brief 3.27.17.
    partial_fingerprints: Fingerprints,
    /// @brief 3.27.31.
    occurrence_count: usize,
}

/// @brief What tells that two results are the same.
#[derive(Serialize)]
struct Fingerprints {
    /// @brief The signature. The number is the one of the rules that made it.
    #[serde(rename = "splicefuzzSignature/v1")]
    signature: String,
}

/// @brief A place (3.28).
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Location {
    /// @brief 3.28.3.
    #[serde(skip_serializing_if = "Option::is_none")]
    physical_location: Option<Physical>,
    /// @brief 3.28.4.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    logical_locations: Vec<Logical>,
}

/// @brief A place in a file (3.29).
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Physical {
    /// @brief 3.29.3.
    artifact_location: Artifact,
    /// @brief 3.29.4.
    region: Region,
}

/// @brief A file (3.4).
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Artifact {
    /// @brief 3.4.3. A relative reference, without `..`.
    uri: String,
    /// @brief 3.4.4.
    uri_base_id: &'static str,
}

/// @brief A part of a file (3.30).
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Region {
    /// @brief 3.30.5. From 1.
    start_line: u32,
}

/// @brief A function (3.33).
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Logical {
    /// @brief 3.33.5.
    fully_qualified_name: String,
    /// @brief 3.33.7.
    kind: &'static str,
}

/// @brief The numbers of the report.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Totals {
    /// @brief The target.
    target: String,
    /// @brief How the signatures were made.
    signature_policy: String,
    /// @brief Inputs that made it fail.
    findings: usize,
    /// @brief Those that are in no result, because the report has no more groups.
    ungrouped_findings: usize,
    /// @brief Inputs that did not do again what they are known for.
    not_reproduced: usize,
    /// @brief Inputs that were not run.
    not_run: usize,
    /// @brief Inputs over a limit.
    omitted: u64,
}

/// @brief Writes a report as a log of SARIF 2.1.0.
///
/// **The paths come from the target**, which can name any file. A result only has a
/// file if its path is inside the source root after `.` and `..` are resolved, and is
/// then written relative to it. Nothing is opened or looked up. Any other result keeps
/// its function and loses its file: a service that shows a finding on `/etc/passwd`, or
/// follows a `file://`, would be doing what the target says.
///
/// @param report The report.
///
/// @param source_root The absolute path of the directory with the code, as the compiler
/// saw it. Without one, only paths that are already relative are kept.
///
/// @param to Destination.
///
/// @return Nothing.
///
/// @retval `Err(_)` The destination failed.
///
/// @example
///
/// ```
/// use splicefuzz_triage::{SignaturePolicy, TriageLimits, TriageReport};
///
/// let policy = SignaturePolicy::default();
/// let report = TriageReport::new(b"parser", policy, TriageLimits::default());
/// let mut log = Vec::new();
/// splicefuzz_monitor::sarif::write(&report, Some(b"/src"), &mut log)?;
/// let log: serde_json::Value = serde_json::from_slice(&log)?;
/// assert_eq!(log["version"], "2.1.0");
/// assert_eq!(log["runs"][0]["results"], serde_json::json!([]));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn write(
    report: &TriageReport,
    source_root: Option<&[u8]>,
    mut to: impl Write,
) -> io::Result<()> {
    let mut rules: Vec<Rule> = Vec::new();
    let mut results = Vec::new();
    for group in report.groups() {
        let Some(worst) = group.worst() else { continue };
        let id = rule_id(worst);
        let known = rules.iter().position(|rule| rule.id == id);
        let rule_index = known.unwrap_or_else(|| {
            rules.push(rule(id.clone(), worst));
            rules.len().saturating_sub(1)
        });
        results.push(Outcome {
            rule_id: id,
            rule_index,
            level: level(group.class()),
            message: Message {
                text: message(group, worst),
            },
            locations: location(worst, source_root).into_iter().collect(),
            partial_fingerprints: Fingerprints {
                signature: group.signature.to_string(),
            },
            occurrence_count: group.findings.len(),
        });
    }
    let run = Run {
        tool: Tool {
            driver: Driver {
                name: "splicefuzz",
                semantic_version: env!("CARGO_PKG_VERSION"),
                information_uri: env!("CARGO_PKG_REPOSITORY"),
                rules,
            },
        },
        original_uri_base_ids: Bases {
            source: Described {
                description: Message {
                    text: "The directory with the source code of the target.".to_owned(),
                },
            },
        },
        results,
        properties: Totals {
            target: report.target().to_string(),
            signature_policy: report.policy().to_string(),
            findings: report.findings(),
            ungrouped_findings: report.ungrouped().len(),
            not_reproduced: report.not_reproduced().len(),
            not_run: report.not_run().len(),
            omitted: report.omitted(),
        },
    };
    let log = Log {
        schema: SCHEMA,
        version: "2.1.0",
        runs: [run],
    };
    serde_json::to_writer(&mut to, &log)?;
    to.write_all(b"\n")
}

/// @brief Names the rule of a finding.
///
/// @param finding The finding.
///
/// @return Who reported it, the kind, and the first weakness: `asan-segv-cwe-476`. A
/// read and a write of the same kind are two rules, because their weaknesses differ.
fn rule_id(finding: &Finding) -> String {
    let mut id = format!("{}-{}", finding.origin.name(), finding.kind).to_ascii_lowercase();
    if let Some(cwe) = finding.assessment.cwes.first() {
        id.push_str(&format!("-{cwe}").to_ascii_lowercase());
    }
    id
}

/// @brief Describes the rule of a finding.
///
/// @param id The name of the rule.
///
/// @param finding The finding.
///
/// @return The rule.
fn rule(id: String, finding: &Finding) -> Rule {
    let cwes = finding.assessment.cwes;
    let origin = finding.origin.name();
    let names: Vec<String> = cwes.iter().map(ToString::to_string).collect();
    let weakness = if names.is_empty() {
        "No weakness of the CWE fits this kind of error.".to_owned()
    } else {
        format!("Usual weaknesses: {}.", names.join(", "))
    };
    // Three digits at least, as in the rules of CodeQL.
    let tags = cwes
        .iter()
        .map(|cwe| format!("external/cwe/cwe-{:03}", cwe.number()));
    Rule {
        id,
        short_description: Message {
            text: format!("{} ({origin})", finding.kind),
        },
        full_description: Message {
            text: format!("{weakness} {CLASS_NOTE}"),
        },
        properties: Tags {
            tags: std::iter::once("security".to_owned()).chain(tags).collect(),
        },
    }
}

/// @brief Translates a class to a level (3.27.10).
///
/// @param class The class.
///
/// @return `error`, `warning` or `note`.
const fn level(class: Class) -> &'static str {
    match class {
        Class::Corruption | Class::InvalidRead => "error",
        Class::Unknown | Class::Undefined | Class::Stop => "warning",
        Class::Hang => "note",
    }
}

/// @brief Writes the message of a result.
///
/// @param group The group.
///
/// @param worst The finding that describes it.
///
/// @return A sentence. In a message, brackets make links (3.11.6) and braces are places
/// for arguments (3.11.5), so the ones of the target are written as bytes.
fn message(group: &Group, worst: &Finding) -> String {
    let mut text = group.signature.kind().to_owned();
    if let Some(function) = &worst.function {
        text.push_str(" in ");
        text.push_str(&function.to_string());
    }
    let count = group.findings.len();
    let inputs = if count == 1 { "input" } else { "inputs" };
    // Writing to a `String` does not fail.
    let _ = write!(
        text,
        ". Class: {} (heuristic). {count} {inputs}, such as {}",
        group.class().name(),
        worst.name
    );
    let mut safe = String::with_capacity(text.len());
    for letter in text.chars() {
        match letter {
            '[' => safe.push_str("\\x5b"),
            ']' => safe.push_str("\\x5d"),
            '{' => safe.push_str("\\x7b"),
            '}' => safe.push_str("\\x7d"),
            _ => safe.push(letter),
        }
    }
    safe
}

/// @brief Describes where the error is.
///
/// @param finding The finding.
///
/// @param source_root The directory with the code.
///
/// @return The place, or `None` if neither a file nor a function is known.
fn location(finding: &Finding, source_root: Option<&[u8]>) -> Option<Location> {
    let physical_location = finding.place.as_ref().and_then(|place| {
        Some(Physical {
            artifact_location: Artifact {
                uri: relative_uri(&place.file, source_root)?,
                uri_base_id: SOURCE_ROOT,
            },
            region: Region {
                // The first line is 1, and the place of a check can say 0.
                start_line: Some(place.line).filter(|line| *line > 0)?,
            },
        })
    });
    let logical_locations: Vec<Logical> = finding
        .function
        .iter()
        .map(|function| Logical {
            fully_qualified_name: function.to_string(),
            kind: "function",
        })
        .collect();
    (physical_location.is_some() || !logical_locations.is_empty()).then_some(Location {
        physical_location,
        logical_locations,
    })
}

/// @brief Turns a path of the target into a relative reference (RFC 3986, 4.2).
///
/// @param file The path.
///
/// @param source_root The directory in which it has to be.
///
/// @return The reference, or `None` if the path is cut, or is not inside.
fn relative_uri(file: &Text, source_root: Option<&[u8]>) -> Option<String> {
    if file.omitted() > 0 {
        return None;
    }
    let path = file.as_bytes();
    let mut parts = resolve(path)?;
    if path.starts_with(b"/") {
        for part in resolve(source_root?)? {
            if parts.is_empty() || parts.remove(0) != part {
                return None;
            }
        }
    }
    if parts.is_empty() {
        return None;
    }
    let parts: Vec<String> = parts.into_iter().map(percent_encoded).collect();
    Some(parts.join("/"))
}

/// @brief Splits a path and resolves `.` and `..`, without looking at any file.
///
/// @param path The path.
///
/// @return Its parts, or `None` if it goes above where it starts.
fn resolve(path: &[u8]) -> Option<Vec<&[u8]>> {
    let mut parts = Vec::new();
    for part in path.split(|byte| *byte == b'/') {
        match part {
            b"" | b"." => {}
            b".." => {
                parts.pop()?;
            }
            _ => parts.push(part),
        }
    }
    Some(parts)
}

/// @brief Encodes a part of a path (RFC 3986, 2.1).
///
/// @param part The part.
///
/// @return The unreserved characters as they are, and the other bytes as `%` and two
/// digits. A colon too, so that the first part does not look like a scheme.
fn percent_encoded(part: &[u8]) -> String {
    let mut text = String::new();
    for byte in part {
        if byte.is_ascii_alphanumeric() || b"-._~".contains(byte) {
            text.push(char::from(*byte));
        } else {
            let _ = write!(text, "%{byte:02X}");
        }
    }
    text
}
