/*
 * @file map.rs
 * @brief Lays out what an input reaches as text for people.
 * @author Santiago Caicedo
 * @date 2026-12-26
 * @since 0.3.0
 * @copyright Apache-2.0
 */

//! @brief Lays out what an input reaches as text for people.

use splicefuzz::ShowmapReport;

use super::{bytes, line, name, path, verdict};
use crate::output::Style;

/// @brief Lays out the positions that an input reached.
///
/// There is no time and no process number in it, so that the texts of two inputs
/// can be compared with `diff`.
///
/// @param report The run.
///
/// @param style Whether there is colour.
///
/// @return The text, with a line feed at the end. The warnings are not in it.
pub fn showmap(report: &ShowmapReport, style: Style) -> String {
    let mut lines = vec![
        format!("verdict    {}", verdict(report.verdict, false, style)),
        format!(
            "input      {} ({})",
            path(&report.input),
            bytes(report.input_len)
        ),
        format!("target     {}", path(&report.target)),
        format!(
            "reached    {} of {} edges",
            report
                .reached
                .iter()
                .filter(|reached| reached.position != 0)
                .count(),
            report.guards.guards
        ),
        "position  count  place".to_owned(),
    ];
    for reached in &report.reached {
        let place = match (&reached.place, reached.position) {
            (None, 0) => "guards without a position".to_owned(),
            (None, _) => "unknown address".to_owned(),
            (Some(place), _) => {
                let mut words = vec![format!("{}+{:#x}", report.module(place), place.offset)];
                if let Some(symbol) = &place.symbol {
                    words.extend(symbol.function.as_ref().map(name));
                    words.extend(symbol.source.as_ref().map(line));
                }
                words.join(" ")
            }
        };
        lines.push(format!(
            "{:>8}  {:>5}  {place}",
            reached.position, reached.count
        ));
    }
    lines.push(String::new());
    lines.join("\n")
}
