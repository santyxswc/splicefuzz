/*
 * @file triage.rs
 * @brief Lays out groups of findings and smaller inputs as text for people.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.7.0
 * @copyright Apache-2.0
 */

//! @brief Lays out groups of findings and smaller inputs as text for people.

use std::fmt::Write as _;

use splicefuzz::repro::Symbolizer;
use splicefuzz::triage::{Class, Group};
use splicefuzz::{Kept, TminEnd, TminReport, TriagedCampaign};

use super::campaign::plural;
use super::{bytes, limits, line, name, path, sandbox, verdict};
use crate::output::{Style, Tone};

/// @brief Most groups that have a line. The other forms of the report have them all.
const SHOWN_GROUPS: usize = 50;

/// @brief Most inputs of a list that have a line.
const SHOWN_INPUTS: usize = 10;

/// @brief Writes a number and what it counts.
///
/// @param number The number.
///
/// @param noun What it counts, in the singular.
///
/// @return The words.
fn count(number: usize, noun: &str) -> String {
    plural(u64::try_from(number).unwrap_or(u64::MAX), noun)
}

/// @brief Lays out what came out of the findings of a campaign.
///
/// @param campaign The findings.
///
/// @param style Whether there is colour.
///
/// @return The text, with a line feed at the end. The warnings are not in it.
pub fn triage(campaign: &TriagedCampaign, style: Style) -> String {
    let report = &campaign.report;
    let groups = report.groups();
    let tone = if campaign.has_findings() {
        Tone::Bad
    } else {
        Tone::Good
    };
    let found = format!(
        "{} in {}",
        count(report.findings(), "finding"),
        count(groups.len(), "group")
    );
    let mut lines = vec![format!("found      {}", style.paint(tone, found))];
    for group in groups.iter().take(SHOWN_GROUPS) {
        lines.push(format!("  {}", summary(group, style)));
    }
    let more = groups.len().saturating_sub(SHOWN_GROUPS);
    if more > 0 {
        lines.push(format!("  {}", count(more, "more group")));
    }
    let mut list = |title: &str, all: Vec<String>| {
        if all.is_empty() {
            return;
        }
        lines.push(format!("{title}{}", count(all.len(), "input")));
        let more = all.len().saturating_sub(SHOWN_INPUTS);
        lines.extend(all.into_iter().take(SHOWN_INPUTS));
        if more > 0 {
            lines.push(format!("  {}", count(more, "more input")));
        }
    };
    list(
        "no group   ",
        report
            .ungrouped()
            .iter()
            .map(|finding| format!("  {}: {}", name(&finding.name), finding.kind))
            .collect(),
    );
    list(
        "not again  ",
        report
            .not_reproduced()
            .iter()
            .map(|run| {
                let how = verdict(run.verdict, run.contradictory, style);
                format!("  {}: {how}", name(&run.name))
            })
            .collect(),
    );
    list(
        "not run    ",
        report
            .not_run()
            .iter()
            .map(|input| format!("  {}: {}", name(&input.name), input.reason))
            .collect(),
    );
    lines.push(format!("signature  {}", report.policy()));
    lines.push(match &campaign.symbolizer {
        Symbolizer::Program(program) => format!("names      from {}", path(program)),
        Symbolizer::NotFound => "names      none: there is no llvm-symbolizer in PATH".to_owned(),
        Symbolizer::Disabled => "names      none: symbolization was turned off".to_owned(),
    });
    lines.push(format!("campaign   {}", path(&campaign.directory)));
    lines.push(format!("target     {}", path(&campaign.target)));
    lines.push(limits(&campaign.limits));
    lines.push(sandbox(&campaign.sandbox));
    if let Some(written) = &campaign.written {
        lines.push(format!("report     {}", path(written)));
    }
    lines.push(String::new());
    lines.join("\n")
}

/// @brief Describes a group in one line.
///
/// @param group The group.
///
/// @param style Whether there is colour.
///
/// @return The line.
fn summary(group: &Group, style: Style) -> String {
    let class = group.class();
    let tone = match class {
        Class::Corruption | Class::InvalidRead => Tone::Bad,
        Class::Unknown | Class::Undefined | Class::Stop | Class::Hang => Tone::Attention,
    };
    let mut text = format!(
        "{} {}: {}",
        group.id,
        style.paint(tone, class.name()),
        group.signature.kind()
    );
    // Writing to a `String` does not fail.
    if let Some(worst) = group.worst() {
        if let Some(function) = &worst.function {
            let _ = write!(text, " in {}", name(function));
        }
        if let Some(place) = &worst.place {
            let _ = write!(text, " at {}", line(place));
        }
    }
    let inputs = count(group.findings.len(), "input");
    if let Some(first) = group.findings.first() {
        let _ = write!(text, " ({inputs}, such as {})", name(&first.name));
    }
    text
}

/// @brief Lays out what became of an input that was made smaller.
///
/// @param report The input.
///
/// @param style Whether there is colour.
///
/// @return The text, with a line feed at the end. The warnings are not in it.
pub fn tmin(report: &TminReport, style: Style) -> String {
    let result = &report.result;
    let kept = match &result.kept {
        Kept::Signature { signature, policy } => {
            let mut kept = format!("signature {signature} ({policy}): {}", signature.kind());
            if let Some(frame) = signature.frames().first() {
                let _ = write!(kept, " in {frame}");
            }
            kept
        }
        Kept::Edges(positions) => count(positions.always.len(), "edge"),
    };
    let end = match result.end {
        TminEnd::FixedPoint => style.paint(Tone::Good, "at a fixed point"),
        TminEnd::Budget => style.paint(Tone::Attention, "at the end of the budget"),
    };
    let lines = [
        format!(
            "size       {} of {}",
            result.bytes.len(),
            bytes(report.input_len)
        ),
        format!("kept       {kept}"),
        format!("verdict    {}", verdict(result.verdict, false, style)),
        format!(
            "ran        {} of the input and {}: {} did the same, and {} failed in another way",
            plural(result.checks.into(), "execution"),
            plural(result.candidates, "smaller or simpler one"),
            result.accepted,
            result.others
        ),
        format!("stopped    {end}"),
        format!("input      {}", path(&report.input)),
        format!("target     {}", path(&report.target)),
        sandbox(&report.sandbox),
        format!("output     {}", path(&report.output)),
        String::new(),
    ];
    lines.join("\n")
}
