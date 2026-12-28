/*
 * @file markdown.rs
 * @brief The report of a triage as a page for people.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.7.0
 * @copyright Apache-2.0
 */

//! @brief The report of a triage as a page for people.
//!
//! **Text of the target cannot become markup.** All of it goes into code spans. In one,
//! `CommonMark` (section 6.1) gives no meaning to anything but the backtick that ends
//! it, and the tables of GitHub (section 4.10 of its specification) also split a row at
//! a vertical bar in a code span. Those two are escaped as bytes, `\x60` and `\x7c`,
//! after everything that is not printable ASCII.

use alloc::string::{String, ToString as _};
use alloc::vec::Vec;
use core::fmt::{self, Write as _};

use crate::{CLASS_NOTE, Class, Finding, Group, SourceLocation, TriageReport};

/// @brief Most inputs that are listed of a group, or of a list at the end. The page
/// says how many there are.
const LISTED: usize = 20;

/// @brief Writes a report as Markdown.
///
/// The page has the counts, a table with a row for each group, a section for each one,
/// the findings without a group and the inputs that did not reproduce. It says how the
/// signatures were made, and that the class is a heuristic. It has no date, so the same
/// report gives the same page.
///
/// @param report The report.
///
/// @return The page, in printable ASCII and line feeds.
///
/// @example
///
/// ```
/// use splicefuzz_triage::{SignaturePolicy, TriageLimits, TriageReport, markdown};
///
/// let policy = SignaturePolicy::default();
/// let report = TriageReport::new(b"a`b", policy, TriageLimits::default());
/// assert!(markdown(&report).starts_with("# Triage of `a\\x60b`\n"));
/// ```
#[must_use]
pub fn markdown(report: &TriageReport) -> String {
    let mut page = String::new();
    // Writing to a `String` does not fail.
    let _ = write_page(&mut page, report);
    page
}

/// @brief Writes the page.
///
/// @param page Destination.
///
/// @param report The report.
///
/// @return The result of writing.
///
/// @retval `Err(_)` The destination failed.
fn write_page(page: &mut String, report: &TriageReport) -> fmt::Result {
    let groups = report.groups();
    writeln!(page, "# Triage of {}\n", Code(report.target()))?;
    writeln!(page, "| | |\n| --- | ---: |")?;
    writeln!(page, "| Findings | {} |", report.findings())?;
    writeln!(page, "| Groups | {} |", groups.len())?;
    for class in Class::ALL {
        let count = report.groups_of(class);
        if count > 0 {
            writeln!(page, "| Groups of class {} | {count} |", class.name())?;
        }
    }
    writeln!(
        page,
        "| Findings without a group | {} |\n| Inputs that did not reproduce | {} |\n",
        report.ungrouped().len(),
        report.not_reproduced().len()
    )?;
    writeln!(page, "{CLASS_NOTE}\n")?;
    writeln!(
        page,
        "A group has the findings with the same signature (`{}`), which are probably one \
         bug. The kinds, the names and the places are what the target wrote.\n",
        report.policy()
    )?;
    if !groups.is_empty() {
        writeln!(
            page,
            "| Signature | Class | Kind | CWE | Function | Findings |\n\
             | --- | --- | --- | --- | --- | ---: |"
        )?;
        for group in &groups {
            let Some(worst) = group.worst() else { continue };
            writeln!(
                page,
                "| [`{0}`](#{0}) | {1} | {2} | {3} | {4} | {5} |",
                group.signature,
                group.class().name(),
                Code(group.signature.kind()),
                Cwes(worst),
                OrDash(worst.function.as_ref()),
                group.findings.len()
            )?;
        }
        writeln!(page)?;
    }
    for group in &groups {
        write_group(page, group)?;
    }
    if !report.ungrouped().is_empty() {
        writeln!(page, "## Findings without a group\n")?;
        writeln!(page, "The report has as many groups as its limits allow.\n")?;
        write_list(page, report.ungrouped(), |finding| {
            let (kind, class) = (finding.kind, finding.assessment.class.name());
            alloc::format!("{}: {kind}, {class}", Code(&finding.name))
        })?;
    }
    if !report.not_reproduced().is_empty() {
        writeln!(page, "## Inputs that did not reproduce\n")?;
        write_list(page, report.not_reproduced(), |name| Code(name).to_string())?;
    }
    // Every part ends with an empty line, and the page does not.
    page.pop();
    Ok(())
}

/// @brief Writes the section of a group.
///
/// @param page Destination.
///
/// @param group The group.
///
/// @return The result of writing.
///
/// @retval `Err(_)` The destination failed.
fn write_group(page: &mut String, group: &Group) -> fmt::Result {
    let Some(worst) = group.worst() else {
        return Ok(());
    };
    writeln!(page, "## {}\n", group.signature)?;
    writeln!(page, "- Kind: {}", Code(group.signature.kind()))?;
    writeln!(page, "- Reported by: {}", worst.origin.name())?;
    writeln!(page, "- Class: {} (heuristic)", group.class().name())?;
    writeln!(page, "- CWE: {}", Cwes(worst))?;
    if let Some(place) = &worst.place {
        writeln!(page, "- Place: {}", Code(Place(place)))?;
    }
    let frames: Vec<String> = group
        .signature
        .frames()
        .iter()
        .map(|frame| Code(frame).to_string())
        .collect();
    if !frames.is_empty() {
        writeln!(page, "- Frames of the signature: {}", frames.join(", "))?;
    }
    writeln!(page, "- Findings: {}\n", group.findings.len())?;
    write_list(page, &group.findings, |finding| {
        Code(&finding.name).to_string()
    })
}

/// @brief Writes the first elements of a list, and how many more there are.
///
/// @param page Destination.
///
/// @param items The elements.
///
/// @param show Writes one, as Markdown.
///
/// @return The result of writing.
///
/// @retval `Err(_)` The destination failed.
fn write_list<T>(page: &mut String, items: &[T], show: impl Fn(&T) -> String) -> fmt::Result {
    for item in items.iter().take(LISTED) {
        writeln!(page, "- {}", show(item))?;
    }
    let more = items.len().saturating_sub(LISTED);
    if more > 0 {
        writeln!(page, "- and {more} more")?;
    }
    writeln!(page)
}

/// @brief Writes a text of the target as a code span.
struct Code<T>(T);

impl<T: fmt::Display> fmt::Display for Code<T> {
    /// @brief Writes the span.
    ///
    /// @param f Destination.
    ///
    /// @return The result of writing.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = self.0.to_string();
        // Two backticks without anything between them are not a span, and a span of
        // spaces alone is hard to see.
        if text.trim().is_empty() {
            return f.write_str("(empty)");
        }
        f.write_char('`')?;
        for letter in text.chars() {
            match letter {
                '`' => f.write_str("\\x60")?,
                '|' => f.write_str("\\x7c")?,
                _ => f.write_char(letter)?,
            }
        }
        f.write_char('`')
    }
}

/// @brief Writes a text of the target as a code span, or a dash if there is none.
struct OrDash<T>(Option<T>);

impl<T: fmt::Display> fmt::Display for OrDash<T> {
    /// @brief Writes the span or the dash.
    ///
    /// @param f Destination.
    ///
    /// @return The result of writing.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.0 {
            Some(text) => Code(text).fmt(f),
            None => f.write_str("-"),
        }
    }
}

/// @brief Writes a place as compilers do.
struct Place<'a>(&'a SourceLocation);

impl fmt::Display for Place<'_> {
    /// @brief Writes `file:line` or `file:line:column`.
    ///
    /// @param f Destination.
    ///
    /// @return The result of writing.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.0.file, self.0.line)?;
        match self.0.column {
            Some(column) => write!(f, ":{column}"),
            None => Ok(()),
        }
    }
}

/// @brief Writes the weaknesses of a finding, with a link to each one.
struct Cwes<'a>(&'a Finding);

impl fmt::Display for Cwes<'_> {
    /// @brief Writes the links, or a dash if there is none.
    ///
    /// @param f Destination.
    ///
    /// @return The result of writing.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let cwes = self.0.assessment.cwes;
        if cwes.is_empty() {
            return f.write_str("-");
        }
        for (at, cwe) in cwes.iter().enumerate() {
            let comma = if at == 0 { "" } else { ", " };
            let number = cwe.number();
            write!(
                f,
                "{comma}[{cwe}](https://cwe.mitre.org/data/definitions/{number}.html)"
            )?;
        }
        Ok(())
    }
}
