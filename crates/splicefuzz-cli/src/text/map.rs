/*
 * @file map.rs
 * @brief Lays out what an input reaches as text for people.
 * @author Santiago Caicedo
 * @date 2026-12-26
 * @since 0.3.0
 * @copyright Apache-2.0
 */

//! @brief Lays out what an input reaches, and what it makes the target compare, as
//! text for people.

use splicefuzz::comparison::{Comparison, Kind, Operand};
use splicefuzz::{ComparisonsReport, Escaped, ShowmapReport};

use super::{bytes, line, name, path, sandbox, verdict};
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
        sandbox(&report.sandbox),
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

/// @brief Lays out what an input made the target compare.
///
/// There is no time and no process number in it, as in [`showmap`].
///
/// @param report The run.
///
/// @param style Whether there is colour.
///
/// @return The text, with a line feed at the end. The warnings are not in it.
pub fn comparisons(report: &ComparisonsReport, style: Style) -> String {
    let (repeated, dropped) = report.left_out();
    let mut lines = vec![
        format!("verdict    {}", verdict(report.verdict, false, style)),
        format!(
            "input      {} ({})",
            path(&report.input),
            bytes(report.input_len)
        ),
        format!("target     {}", path(&report.target)),
        sandbox(&report.sandbox),
        format!(
            "compared   {} at {} places, and {repeated} again",
            report.compared.len(),
            report.sites()
        ),
        format!("dropped    {}", dropped.total()),
        "kind        size  operands, place".to_owned(),
    ];
    for compared in &report.compared {
        let comparison = &compared.comparison;
        let (kind, size) = kind(comparison);
        let [first, second] = operands(comparison);
        let module = report
            .module(compared)
            .map_or_else(|| "unknown module".to_owned(), |module| module.to_string());
        let mut place = vec![format!("{module}+{:#x}", compared.place.offset)];
        if let Some(symbol) = &compared.place.symbol {
            place.extend(symbol.function.as_ref().map(name));
            place.extend(symbol.source.as_ref().map(line));
        }
        lines.push(format!("{kind:<10}{size:>6}  {first} {second}"));
        lines.push(format!("{:18}{}", "", place.join(" ")));
    }
    lines.push(String::new());
    lines.join("\n")
}

/// @brief Names the kind of a comparison.
///
/// @param comparison The comparison.
///
/// @return The name, and the size: of the numbers or blocks, or the limit of the
/// strings.
fn kind(comparison: &Comparison) -> (&'static str, String) {
    match comparison.kind {
        Kind::Integer { width, .. } => ("integer", width.bytes().to_string()),
        Kind::Case { width } => ("case", width.bytes().to_string()),
        Kind::Memory { len } => ("memory", len.to_string()),
        Kind::Text {
            limit,
            ignores_case,
        } => (
            if ignores_case { "text-case" } else { "text" },
            limit.map_or_else(|| "-".to_owned(), |limit| limit.to_string()),
        ),
    }
}

/// @brief Writes the operands of a comparison.
///
/// @param comparison The comparison.
///
/// @return Both: numbers in hexadecimal, and bytes escaped and in quotes. A
/// constant is named as one, and two dots follow what is not complete.
fn operands(comparison: &Comparison) -> [String; 2] {
    let (is_number, constant) = match comparison.kind {
        Kind::Integer {
            is_first_constant, ..
        } => (true, is_first_constant),
        Kind::Case { .. } => (true, true),
        Kind::Memory { .. } | Kind::Text { .. } => (false, false),
    };
    let write = |operand: &Operand| {
        if let Some(number) = operand.number().filter(|_| is_number) {
            return format!("{number:#x}");
        }
        let more = if operand.is_cut() { ".." } else { "" };
        format!("{}{more}", quoted(operand.bytes()))
    };
    let first = write(&comparison.first);
    [
        if constant {
            format!("constant {first}")
        } else {
            first
        },
        write(&comparison.second),
    ]
}

/// @brief Writes bytes in quotes, so that they cannot pass for something else of
/// the line.
///
/// @param bytes The bytes.
///
/// @return Printable ASCII. A quote of the bytes has a backslash before it.
fn quoted(bytes: &[u8]) -> String {
    let escaped = Escaped::new(bytes).to_string();
    format!("\"{}\"", escaped.replace('"', "\\\""))
}
