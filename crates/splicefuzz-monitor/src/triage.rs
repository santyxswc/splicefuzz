/*
 * @file triage.rs
 * @brief The report of a triage as JSON.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.7.0
 * @copyright Apache-2.0
 */

//! @brief The report of a triage as JSON.
//!
//! The names of the fields are part of the interface. Text of the target is always a
//! value, escaped, and never a name.

use std::io::{self, Write};

use serde::Serialize;
use splicefuzz_triage::{
    CLASS_NOTE, Class, Cwe, Finding, Group, Precision, Signature, SourceLocation, Text,
    TriageReport,
};

use crate::json::Ending;

/// @brief Name and version of the format.
pub const SCHEMA: &str = "splicefuzz.triage/1";

/// @brief The whole object.
#[derive(Serialize)]
struct Document<'a> {
    /// @brief Name and version of the format.
    schema: &'static str,
    /// @brief The target.
    target: String,
    /// @brief How the signatures were made.
    policy: Policy,
    /// @brief What a class is not.
    class_note: &'static str,
    /// @brief How many inputs made the target fail.
    findings: usize,
    /// @brief How many groups each class has, the worst first.
    classes: Vec<Count>,
    /// @brief The groups, in the order in which they should be read.
    groups: Vec<Bug<'a>>,
    /// @brief The findings for which there was no room in the groups.
    ungrouped: Vec<Crash>,
    /// @brief The inputs that did not do again what they are known for.
    not_reproduced: Vec<Unlike>,
    /// @brief The inputs that were not run.
    not_run: Vec<Left<'a>>,
    /// @brief How many inputs were over a limit.
    omitted: u64,
}

/// @brief An input that did not do again what it is known for.
#[derive(Serialize)]
struct Unlike {
    /// @brief The name of the input.
    input: String,
    /// @brief How the run ended.
    verdict: Ending,
    /// @brief Whether the target completed and left a report.
    contradictory: bool,
}

/// @brief An input that was not run.
#[derive(Serialize)]
struct Left<'a> {
    /// @brief The name of the input.
    input: String,
    /// @brief The reason.
    reason: &'a str,
}

/// @brief How the signatures were made.
#[derive(Serialize)]
struct Policy {
    /// @brief Its name.
    name: String,
    /// @brief How many frames take part.
    frames: usize,
    /// @brief `function` or `line`.
    precision: &'static str,
}

/// @brief How many groups a class has.
#[derive(Serialize)]
struct Count {
    /// @brief The class.
    class: &'static str,
    /// @brief The number.
    groups: usize,
}

/// @brief A group.
#[derive(Serialize)]
struct Bug<'a> {
    /// @brief The name of the group, which no other one has.
    id: &'a str,
    /// @brief The short form of the signature.
    signature: String,
    /// @brief The kind of error in it, with the direction of the access.
    kind: &'a str,
    /// @brief The frames in it.
    frames: &'a [String],
    /// @brief The worst class of its findings.
    class: &'static str,
    /// @brief The finding that describes it.
    worst: Option<Crash>,
    /// @brief How many findings it has.
    count: usize,
    /// @brief The names of their inputs.
    inputs: Vec<String>,
}

/// @brief A finding.
#[derive(Serialize)]
struct Crash {
    /// @brief The name of the input.
    input: String,
    /// @brief `asan`, `ubsan`, `signal` or `timeout`.
    reported_by: &'static str,
    /// @brief The kind of error, never in words of the target.
    kind: &'static str,
    /// @brief The class.
    class: &'static str,
    /// @brief The numbers of the weaknesses, the most precise first.
    cwes: Vec<u16>,
    /// @brief The function of the first frame of the program.
    function: Option<String>,
    /// @brief The file of the place of the error.
    file: Option<String>,
    /// @brief The line.
    line: Option<u32>,
    /// @brief The column, in bytes.
    column: Option<u32>,
}

impl From<&Finding> for Crash {
    /// @brief Describes a finding.
    ///
    /// @param finding The finding.
    ///
    /// @return Its serialized form.
    fn from(finding: &Finding) -> Self {
        let place: Option<&SourceLocation> = finding.place.as_ref();
        let cwes = finding.assessment.cwes;
        Self {
            input: finding.name.to_string(),
            reported_by: finding.origin.name(),
            kind: finding.kind,
            class: finding.assessment.class.name(),
            cwes: cwes.iter().copied().map(Cwe::number).collect(),
            function: finding.function.as_ref().map(Text::to_string),
            file: place.map(|place| place.file.to_string()),
            line: place.map(|place| place.line),
            column: place.and_then(|place| place.column),
        }
    }
}

impl<'a> From<&'a Group> for Bug<'a> {
    /// @brief Describes a group.
    ///
    /// @param group The group.
    ///
    /// @return Its serialized form.
    fn from(group: &'a Group) -> Self {
        let signature: &Signature = &group.signature;
        Self {
            id: &group.id,
            signature: signature.to_string(),
            kind: signature.kind(),
            frames: signature.frames(),
            class: group.class().name(),
            worst: group.worst().map(Into::into),
            count: group.findings.len(),
            inputs: group
                .findings
                .iter()
                .map(|finding| finding.name.to_string())
                .collect(),
        }
    }
}

/// @brief Writes a report as the JSON object `splicefuzz.triage/1`.
///
/// @param report The report.
///
/// @param to Destination. It gets the object in one line, and a line feed.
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
/// let mut json = Vec::new();
/// splicefuzz_monitor::triage::write(&report, &mut json)?;
/// assert!(json.starts_with(b"{\"schema\":\"splicefuzz.triage/1\",\"target\":\"parser\""));
/// # Ok::<(), std::io::Error>(())
/// ```
pub fn write(report: &TriageReport, mut to: impl Write) -> io::Result<()> {
    serde_json::to_writer(&mut to, &document(report))?;
    to.write_all(b"\n")
}

/// @brief A report, and what else is known about its runs.
#[derive(Serialize)]
struct Extended<'a, Runs> {
    /// @brief The report, whose fields come first.
    #[serde(flatten)]
    report: Document<'a>,
    /// @brief The rest.
    #[serde(flatten)]
    runs: Runs,
}

/// @brief Writes a report as [`write()`] does, with more fields after the ones that it has.
///
/// @param report The report.
///
/// @param runs What else is known about the runs. It is serialized as an object, and none
/// of its fields has the name of one of the report.
///
/// @param to Destination.
///
/// @return Nothing.
///
/// @retval `Err(_)` The destination failed.
pub fn write_with(
    report: &TriageReport,
    runs: impl Serialize,
    mut to: impl Write,
) -> io::Result<()> {
    let extended = Extended {
        report: document(report),
        runs,
    };
    serde_json::to_writer(&mut to, &extended)?;
    to.write_all(b"\n")
}

/// @brief Describes a report.
///
/// @param report The report.
///
/// @return Its serialized form.
fn document(report: &TriageReport) -> Document<'_> {
    let policy = report.policy();
    Document {
        schema: SCHEMA,
        target: report.target().to_string(),
        policy: Policy {
            name: policy.to_string(),
            frames: policy.frames,
            precision: match policy.precision {
                Precision::Function => "function",
                Precision::Line => "line",
            },
        },
        class_note: CLASS_NOTE,
        findings: report.findings(),
        classes: Class::ALL
            .iter()
            .map(|class| Count {
                class: class.name(),
                groups: report.groups_of(*class),
            })
            .collect(),
        groups: report.groups().into_iter().map(Into::into).collect(),
        ungrouped: report.ungrouped().iter().map(Into::into).collect(),
        not_reproduced: report
            .not_reproduced()
            .iter()
            .map(|run| Unlike {
                input: run.name.to_string(),
                verdict: run.verdict.into(),
                contradictory: run.contradictory,
            })
            .collect(),
        not_run: report
            .not_run()
            .iter()
            .map(|input| Left {
                input: input.name.to_string(),
                reason: &input.reason,
            })
            .collect(),
        omitted: report.omitted(),
    }
}
