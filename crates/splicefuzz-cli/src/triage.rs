/*
 * @file triage.rs
 * @brief The `triage` command.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.7.0
 * @copyright Apache-2.0
 */

//! @brief The `triage` command.

use splicefuzz::triage::TriageLimits;
use splicefuzz::{CoreDumps, ReproOptions, TriageOptions, TriagedCampaign};

use crate::args::{ReportFormat, TriageArguments};
use crate::exit::Exit;
use crate::output::{self, Style};
use crate::text;

/// @brief Triages the findings of a campaign and writes what came out.
///
/// @param arguments The arguments of the command.
///
/// @return The exit code.
pub fn run(arguments: TriageArguments) -> Exit {
    let format = arguments.format;
    let mut words = arguments.target.into_iter();
    // The argument parser requires at least one word. An empty name is refused
    // like any other that does not exist.
    let target = words.next().unwrap_or_default();
    let run = ReproOptions {
        max_len: arguments.max_len.into(),
        limits: arguments.limits.into(),
        sandbox: arguments.sandbox.into(),
        args: words.collect(),
        timeout: arguments.timeout,
        env: arguments.env,
        symbolize: !arguments.no_symbolize,
        core_dumps: if arguments.no_core {
            CoreDumps::Suppress
        } else {
            CoreDumps::Allow
        },
        ..ReproOptions::new(arguments.directory, target)
    };
    let options = TriageOptions {
        hang_timeout: arguments.hang_timeout,
        policy: arguments.signature.into(),
        limits: TriageLimits {
            max_findings: arguments.max_findings.get(),
            max_groups: arguments.max_groups.get(),
            ..TriageLimits::default()
        },
        report: arguments.report,
        source_root: arguments.source_root,
        ..TriageOptions::new(run)
    };
    let campaign = match splicefuzz::triage(&options) {
        Ok(campaign) => campaign,
        Err(error) => {
            output::complain(&output::chain(&error));
            return error.class().into();
        }
    };
    for warning in campaign.warnings() {
        output::complain(&format!("warning: {warning}"));
    }
    let written = render(&campaign, format).and_then(|text| output::print(&text));
    output::finish(written, Exit::from(&campaign))
}

/// @brief Gives the output.
///
/// @param campaign What came out of the triage.
///
/// @param format The form.
///
/// @return The text, with a line feed at the end.
///
/// @retval `Err(io::Error)` It cannot be serialized.
fn render(campaign: &TriagedCampaign, format: ReportFormat) -> std::io::Result<String> {
    let mut bytes = Vec::new();
    match format {
        ReportFormat::Text => return Ok(text::triage(campaign, Style::detect())),
        ReportFormat::Md => return Ok(campaign.markdown()),
        ReportFormat::Json => campaign.write_json(&mut bytes)?,
        ReportFormat::Sarif => campaign.write_sarif(&mut bytes)?,
    }
    String::from_utf8(bytes).map_err(std::io::Error::other)
}
