/*
 * @file corpus.rs
 * @brief Lays out what became of a corpus as text for people.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.5.0
 * @copyright Apache-2.0
 */

//! @brief Lays out what became of a corpus as text for people.

use splicefuzz::{CminReport, Verdict};

use super::campaign::{name as signal, plural};
use super::{bytes, path, sandbox, verdict};
use crate::output::{Style, Tone};

/// @brief Lays out what became of a corpus.
///
/// @param report The corpus.
///
/// @param style Whether there is colour.
///
/// @return The text, with a line feed at the end. The warnings are not in it. A file
/// that is kept has a line only if it has another name now.
pub fn cmin(report: &CminReport, style: Style) -> String {
    let count = |number: usize, noun| plural(u64::try_from(number).unwrap_or(u64::MAX), noun);
    let findings = report.crashed.len().saturating_add(report.timed_out.len());
    let tone = if report.has_findings() {
        Tone::Bad
    } else {
        Tone::Good
    };
    let mut lines = vec![
        format!(
            "kept       {} of {} ({} of {})",
            report.kept.len(),
            count(report.files, "file"),
            report.kept_size(),
            bytes(report.size)
        ),
        format!(
            "reached    {} with {}, the same as the whole corpus",
            count(report.positions, "position"),
            count(report.pairs, "bucket")
        ),
        format!(
            "findings   {}",
            style.paint(
                tone,
                format!(
                    "{}: {} crashed and {} timed out",
                    count(findings, "file"),
                    report.crashed.len(),
                    report.timed_out.len()
                )
            )
        ),
    ];
    let crashed = report.crashed.iter();
    lines.extend(crashed.map(|(name, number)| format!("  {name}: {}", signal(*number))));
    let timed_out = report.timed_out.iter();
    lines.extend(timed_out.map(|name| format!("  {name}: timed out")));
    if !report.limited.is_empty() {
        lines.push(format!(
            "over limit {}",
            count(report.limited.len(), "file")
        ));
        lines.extend(report.limited.iter().map(|(name, resource)| {
            let resource = *resource;
            let ended = verdict(Verdict::LimitReached { resource }, false, style);
            format!("  {name}: {ended}")
        }));
    }
    let renamed: Vec<_> = report
        .kept
        .iter()
        .filter(|file| file.name != file.from)
        .collect();
    if !renamed.is_empty() {
        lines.push(format!("renamed    {}", count(renamed.len(), "file")));
        lines.extend(
            renamed
                .iter()
                .map(|file| format!("  {}: from {}", file.name, file.from)),
        );
    }
    lines.push(format!(
        "ran        {}",
        plural(report.executions, "execution")
    ));
    lines.push(format!("target     {}", path(&report.target)));
    lines.push(sandbox(&report.sandbox));
    lines.push(format!("output     {}", path(&report.output)));
    lines.push(String::new());
    lines.join("\n")
}
