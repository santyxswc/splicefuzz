/*
 * @file campaign.rs
 * @brief Lays out a campaign, and the history of an input, as text for people.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

//! @brief Lays out a campaign, and the history of an input, as text for people.

use std::collections::BTreeMap;
use std::time::Duration;

use splicefuzz::{
    FindingCounts, FindingKind, FuzzReport, LineageReport, Reproducibility, StopReason, signal_name,
};

use super::{bytes, path, tenths};
use crate::output::{Style, Tone};

/// @brief The findings of each kind.
type Findings = BTreeMap<FindingKind, FindingCounts>;

/// @brief Writes the line for the start of a campaign. It has the seed, which is
/// enough to repeat the campaign if the program is killed.
///
/// @param seed The seed of the random decisions.
///
/// @param entries How many seeds the queue has.
///
/// @return The line, with its line feed.
pub fn started(seed: u64, entries: u32) -> String {
    let seeds = plural(entries.into(), "seed");
    format!("started    --seed {seed}, {seeds} in the queue\n")
}

/// @brief Writes a line that says how a campaign is going.
///
/// @param executions Executions so far.
///
/// @param findings The findings so far.
///
/// @param elapsed The time so far.
///
/// @return The line, with its line feed.
pub fn progress(executions: u64, findings: &Findings, elapsed: Duration) -> String {
    format!(
        "progress   {}, {}\n",
        pace(executions, elapsed),
        totals(findings)
    )
}

/// @brief Lays out what a campaign did.
///
/// @param report The campaign.
///
/// @param style Whether there is colour.
///
/// @return The text, with a line feed at the end. The warnings are not in it.
pub fn fuzz(report: &FuzzReport, style: Style) -> String {
    let summary = &report.summary;
    let stop = match summary.stop {
        StopReason::BudgetSpent => "the budget is spent",
        StopReason::StopRequested => "a signal asked for it",
    };
    let tone = if report.has_findings() {
        Tone::Bad
    } else {
        Tone::Good
    };
    let mut lines = vec![
        format!("seed       {}", report.seed),
        format!("ended      {stop}"),
        format!("ran        {}", pace(summary.executions, summary.elapsed)),
        format!(
            "findings   {}",
            style.paint(tone, totals(&summary.findings))
        ),
    ];
    for (kind, counts) in &summary.findings {
        lines.push(format!(
            "  {}: {} saved, {} repeated, {} over the limit",
            ending(*kind),
            counts.recorded,
            counts.duplicates,
            counts.over_limit
        ));
    }
    let again = format!("--seed {} --budget {}x", report.seed, summary.executions);
    lines.push(match summary.reproducibility {
        // The program refuses a budget of zero.
        Reproducibility::Kept if summary.executions == 0 => "repeat     nothing was run".to_owned(),
        Reproducibility::Kept => format!("repeat     {again}"),
        Reproducibility::Lost { execution } => format!(
            "repeat     {}: execution {execution} timed out, and what follows it may differ",
            style.paint(Tone::Attention, "not exactly")
        ),
    });
    lines.push(format!(
        "seeds      {} used, {} skipped",
        report.seeds_used,
        report.skipped.len()
    ));
    lines.push(format!("target     {}", path(&report.target)));
    lines.push(format!("output     {}", path(&report.output)));
    lines.push(String::new());
    lines.join("\n")
}

/// @brief Lays out how an input was made.
///
/// @param report The input and its steps.
///
/// @return The text, with a line feed at the end. An operation has the text that
/// it has in the lineage record.
pub fn lineage(report: &LineageReport) -> String {
    let mut lines = Vec::new();
    for (index, step) in report.chain.iter().enumerate() {
        if index == 0 {
            lines.push(format!("seed       {}", step.input));
            continue;
        }
        let count = u64::try_from(step.ops.len()).unwrap_or(u64::MAX);
        lines.push(format!(
            "input      {}, after {}",
            step.input,
            plural(count, "operation")
        ));
        lines.extend(step.ops.iter().map(|op| format!("  {op}")));
    }
    lines.push(format!(
        "rebuilt    {}, equal to the stored file",
        bytes(report.bytes.len())
    ));
    lines.push(String::new());
    lines.join("\n")
}

/// @brief Writes how an execution ended.
///
/// @param kind The kind of the finding.
///
/// @return The words.
fn ending(kind: FindingKind) -> String {
    match kind {
        FindingKind::Crashed { signal } => {
            let number = signal.number();
            signal_name(signal).map_or_else(
                || format!("signal {number}"),
                |name| format!("{name} (signal {number})"),
            )
        }
        FindingKind::TimedOut => "timeout".to_owned(),
    }
}

/// @brief Adds the findings of all kinds.
///
/// @param findings The findings.
///
/// @return How many were saved and how many were not.
fn totals(findings: &Findings) -> String {
    if findings.is_empty() {
        return "no findings".to_owned();
    }
    let sum = |count: fn(&FindingCounts) -> u64| {
        findings
            .values()
            .map(count)
            .fold(0_u64, u64::saturating_add)
    };
    format!(
        "{} saved, {} more not saved",
        plural(sum(|counts| counts.recorded), "finding"),
        sum(FindingCounts::dropped)
    )
}

/// @brief Writes a number of executions, their time and their speed.
///
/// @param executions The number.
///
/// @param elapsed The time.
///
/// @return The words. There is no speed if no time has passed.
fn pace(executions: u64, elapsed: Duration) -> String {
    let count = plural(executions, "execution");
    let millis = elapsed.as_millis();
    let time = tenths(millis);
    u128::from(executions)
        .saturating_mul(1000)
        .checked_div(millis)
        .map_or_else(
            || format!("{count} in {time} s"),
            |speed| format!("{count} in {time} s ({speed} per second)"),
        )
}

/// @brief Writes a number and what it counts.
///
/// @param count The number.
///
/// @param noun The word, for one of them.
///
/// @return The words.
fn plural(count: u64, noun: &str) -> String {
    let end = if count == 1 { "" } else { "s" };
    format!("{count} {noun}{end}")
}

#[cfg(test)]
mod tests;
