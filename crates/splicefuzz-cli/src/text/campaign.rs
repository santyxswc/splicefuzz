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
use std::fmt::Write as _;
use std::num::NonZeroU32;
use std::time::Duration;

use splicefuzz::sandbox::RESTART;
use splicefuzz::{
    BlockSizes, ComparisonReport, Cost, Coverage, ExecutorKind, FindingCounts, FindingKind,
    FuzzReport, LimitOptions, LineageReport, QueueWork, Reproducibility, Resumption, Schedule,
    Signal, StopReason, Summary, signal_name,
};

use super::{bytes, limits, path, sandbox, tenths};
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
/// @param map_len How many positions the executor reports.
///
/// @param executor How the inputs are run, if it is known.
///
/// @return The line, with its line feed.
pub fn started(seed: u64, entries: u32, map_len: usize, executor: Option<ExecutorKind>) -> String {
    let seeds = plural(entries.into(), "seed");
    let map = if map_len == 0 {
        String::new()
    } else {
        format!(", {map_len} positions in the map")
    };
    let executor = executor.map_or_else(String::new, |kind| format!(", {} executor", kind.name()));
    format!("started    --seed {seed}, {seeds} in the queue{map}{executor}\n")
}

/// @brief Writes the line for a campaign that goes on.
///
/// @param seed The seed of the random decisions.
///
/// @param entries How many entries the queue has.
///
/// @param from From where it goes on.
///
/// @param executor How the inputs are run, if it is known.
///
/// @return The line, with its line feed.
pub fn resumed(
    seed: u64,
    entries: u32,
    from: &Resumption,
    executor: Option<ExecutorKind>,
) -> String {
    let entries = if entries == 1 {
        "1 entry".to_owned()
    } else {
        format!("{entries} entries")
    };
    let executor = executor.map_or_else(String::new, |kind| format!(", {} executor", kind.name()));
    format!(
        "resumed    --seed {seed}, {}, {entries} in the queue{executor}\n",
        whence(from)
    )
}

/// @brief Says from where a campaign went on.
///
/// @param from What is known.
///
/// @return The words.
fn whence(from: &Resumption) -> String {
    let removed = match (from.taken_back.entries, from.taken_back.findings) {
        (0, 0) => String::new(),
        (entries, findings) => format!(
            ", without {} that came after it",
            plural(entries.saturating_add(findings), "input")
        ),
    };
    format!(
        "from execution {}{removed}, {} so far",
        from.executions,
        plural(from.times.into(), "resume")
    )
}

/// @brief Writes a line that says how a campaign is going.
///
/// @param executions Executions so far.
///
/// @param findings The findings so far.
///
/// @param coverage What was reached so far, and how the queue was gone through, if
/// the campaign has coverage.
///
/// @param elapsed The time so far.
///
/// @return The line, with its line feed.
pub fn progress(
    executions: u64,
    findings: &Findings,
    coverage: Option<(&Coverage, &QueueWork)>,
    elapsed: Duration,
) -> String {
    let coverage = coverage.map_or_else(String::new, |(coverage, queue)| {
        let cycle = match queue.cycle {
            0 => String::new(),
            cycle => format!(", cycle {cycle} with {} favored", queue.favored),
        };
        format!(", {}{cycle}", reached(coverage))
    });
    format!(
        "progress   {}, {}{coverage}\n",
        pace(executions, elapsed),
        totals(findings)
    )
}

/// @brief Writes what a campaign has reached.
///
/// @param coverage The numbers.
///
/// @return The words.
fn reached(coverage: &Coverage) -> String {
    let entries = if coverage.entries == 1 {
        "entry"
    } else {
        "entries"
    };
    let stability = coverage.stability();
    format!(
        "{} {entries}, {} of {} positions seen, {}.{}% stable",
        coverage.entries,
        coverage.positions,
        coverage.map_len,
        stability / 10,
        stability % 10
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
    let mut lines = vec![format!("seed       {}", report.seed)];
    if let Some(from) = &report.resumed {
        lines.push(format!("resumed    {}", whence(from)));
    }
    lines.extend([
        format!("ended      {stop}"),
        format!("ran        {}", pace(summary.executions, summary.elapsed)),
        format!(
            "findings   {}",
            style.paint(tone, totals(&summary.findings))
        ),
    ]);
    for (kind, counts) in &summary.findings {
        let known = if summary.coverage.is_some() {
            format!(", {} with nothing new", counts.known_trace)
        } else {
            String::new()
        };
        lines.push(format!(
            "  {}: {} saved, {} repeated, {} over the limit{known}",
            ending(*kind),
            counts.recorded,
            counts.duplicates,
            counts.over_limit
        ));
    }
    if let Some(guards) = &report.guards {
        lines.push(format!("guards     {} in the target", guards.guards));
    }
    if let Some(coverage) = &summary.coverage {
        lines.push(format!("coverage   {}", reached(coverage)));
        lines.extend(queue(report));
    }
    if !report.dictionaries.is_empty() {
        let words = u64::try_from(report.config.mutations.tokens).unwrap_or(u64::MAX);
        lines.push(format!("dictionary {}", plural(words, "word")));
    }
    lines.extend(compared(report));
    lines.extend(forgotten(summary));
    let iterations = report
        .iterations
        .map_or_else(String::new, |most| format!(" --iterations {most}"));
    let executor = format!("{}{iterations}", report.executor.name());
    let confirmed = match report.confirmations {
        0 => String::new(),
        count => format!(
            ", and {} run again in a new process",
            plural(count, "input")
        ),
    };
    lines.push(format!(
        "executor   {}, with a deadline of {} ms{confirmed}",
        report.executor.name(),
        report.timeout.as_millis(),
    ));
    lines.push(limits(&report.limits));
    let replaced = report.replaced_after().map_or_else(String::new, |most| {
        format!("; a new one after {}", plural(most.get().into(), "input"))
    });
    lines.push(format!("{}{replaced}", sandbox(&report.sandbox)));
    let again = format!(
        "--seed {} --budget {}x{} --executor {executor}",
        report.seed,
        summary.executions,
        choices(report)
    );
    lines.push(match summary.reproducibility {
        // The program refuses a budget of zero.
        Reproducibility::Kept if summary.executions == 0 => "repeat     nothing was run".to_owned(),
        _ if report.config.schedule_has_clock() => format!(
            "repeat     {}: how long an entry takes decided how often it was changed. A campaign \
             with --deterministic or --cost work can be repeated",
            style.paint(Tone::Attention, "not exactly")
        ),
        Reproducibility::Kept => format!("repeat     {again}"),
        Reproducibility::Lost { execution } => format!(
            "repeat     {}: execution {execution} reached its deadline, and what follows it may \
             differ",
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

/// @brief Writes how many inputs were run and forgotten, and why.
///
/// @param summary What the engine did.
///
/// @return One line for each reason.
fn forgotten(summary: &Summary) -> Vec<String> {
    let mut lines = Vec::new();
    if summary.slow > 0 {
        lines.push(format!(
            "slow       {} needed more than the deadline and ended, and {} not saved",
            plural(summary.slow, "input"),
            if summary.slow == 1 { "is" } else { "are" }
        ));
    }
    if summary.limited > 0 {
        lines.push(format!(
            "over limit {} went over the limit on the size of a file, and {} not saved",
            plural(summary.limited, "input"),
            if summary.limited == 1 { "is" } else { "are" }
        ));
    }
    lines
}

/// @brief Writes what the comparisons of the target were used for.
///
/// @param report The campaign.
///
/// @return One line, or `None` in a blind campaign.
fn compared(report: &FuzzReport) -> Option<String> {
    let guards = report.guards?;
    let text = match &report.comparisons {
        _ if !guards.has_log => "nothing: the target was built without --cmp".to_owned(),
        None => "nothing: neither --cmp nor --auto-dictionary was given".to_owned(),
        Some(ComparisonReport { work, words, .. }) => {
            let entries = if work.entries == 1 {
                "entry"
            } else {
                "entries"
            };
            format!(
                "{} {entries}: {} from comparisons, {} learned",
                work.entries,
                plural(work.inputs, "input"),
                plural(u64::try_from(*words).unwrap_or(u64::MAX), "word")
            )
        }
    };
    Some(format!("compared   {text}"))
}

/// @brief Writes how the queue was gone through.
///
/// @param report A campaign with coverage.
///
/// @return One line for the schedule, and one for the trimming if there was any.
fn queue(report: &FuzzReport) -> Vec<String> {
    let QueueWork {
        cycle,
        favored,
        trimmed,
    } = report.summary.queue;
    let schedule = report.config.schedule.name();
    let mut lines = vec![match (cycle, report.config.favored) {
        (0, _) => format!("queue      {schedule}"),
        (_, true) => format!("queue      {schedule}, in cycle {cycle}, {favored} favored"),
        (_, false) => format!("queue      {schedule}, in cycle {cycle}, none favored"),
    }];
    if report.config.trim.is_some() {
        lines.push(format!(
            "trimming   {} removed from {}, in {}",
            plural(trimmed.bytes, "byte"),
            if trimmed.entries == 1 {
                "1 entry".to_owned()
            } else {
                format!("{} entries", trimmed.entries)
            },
            plural(trimmed.executions, "execution")
        ));
    }
    lines
}

/// @brief Writes the options that decide which inputs a campaign makes.
///
/// @param report The campaign.
///
/// @return The options, each one after a space. The ones that have their default are
/// left out, except for the schedule. A blind campaign has none about its queue.
fn choices(report: &FuzzReport) -> String {
    let mut text = String::new();
    if report.deterministic {
        text.push_str(" --deterministic");
    }
    if report.summary.coverage.is_some() {
        text.push_str(" --schedule ");
        text.push_str(report.config.schedule.name());
        let cycles = report.config.schedule != Schedule::Uniform;
        if cycles && !report.config.favored {
            text.push_str(" --no-favored");
        }
        if report.config.trim.is_some() {
            text.push_str(" --trim");
        }
        if cycles && report.config.cost == Cost::Work && !report.deterministic {
            text.push_str(" --cost work");
        }
        if cycles && !report.config.mutations.splice {
            text.push_str(" --no-splice");
        }
    }
    // Without the log both are off, also if they were asked for.
    if report.config.mutations.comparisons {
        text.push_str(" --cmp");
    }
    if report.config.mutations.auto_dictionary {
        text.push_str(" --auto-dictionary");
    }
    if report.config.mutations.walk.is_some() {
        text.push_str(" --walk");
    }
    if report.config.mutations.blocks == BlockSizes::Even {
        text.push_str(" --block-sizes even");
    }
    for dictionary in &report.dictionaries {
        // Writing to a string does not fail.
        let _ = write!(text, " -x {}", path(dictionary));
    }
    text.push_str(&LimitOptions::from(&report.limits).arguments());
    text.push_str(&report.sandbox.options.arguments());
    if report.sandbox_restart != Some(RESTART) {
        let restart = report.sandbox_restart.map(NonZeroU32::get);
        let restart = restart.map_or_else(|| "none".to_owned(), |inputs| inputs.to_string());
        let _ = write!(text, " --sandbox-restart {restart}");
    }
    text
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
        lines.extend(step.ops.iter().map(|op| format!("  {}", op.shown())));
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
        FindingKind::Crashed { signal } => name(signal),
        FindingKind::TimedOut => "timeout".to_owned(),
        FindingKind::NotReproduced { signal } => {
            format!("{}, not reproduced in a new process", name(signal))
        }
    }
}

/// @brief Names a signal.
///
/// @param signal The signal.
///
/// @return Its name and its number.
pub(super) fn name(signal: Signal) -> String {
    let number = signal.number();
    signal_name(signal).map_or_else(
        || format!("signal {number}"),
        |name| format!("{name} (signal {number})"),
    )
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
pub(super) fn plural(count: u64, noun: &str) -> String {
    let end = if count == 1 { "" } else { "s" };
    format!("{count} {noun}{end}")
}

#[cfg(test)]
mod tests;
