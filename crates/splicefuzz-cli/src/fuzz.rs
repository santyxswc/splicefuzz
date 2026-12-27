/*
 * @file fuzz.rs
 * @brief The `fuzz` command.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

//! @brief The `fuzz` command.

use splicefuzz::{
    CoverageMode, Error, Event, EventSink, ExecError, FuzzOptions, GreetingError, StopOnSignal,
};

use crate::args::{Format, FuzzArguments};
use crate::exit::Exit;
use crate::output::{self, Style};
use crate::text;

/// @brief Tells a person how the campaign is going, on the standard error.
///
/// The engine decides how often: once per second, or every 1000 executions in
/// a deterministic campaign.
#[derive(Debug)]
struct Progress;

impl EventSink for Progress {
    /// @brief Writes a line for the start and for each report of progress.
    ///
    /// @param event The event.
    fn emit(&mut self, event: &Event) {
        match event {
            Event::Started {
                config,
                entries,
                map_len,
            } => output::print_error(&text::started(config.seed, *entries, *map_len)),
            Event::Progress {
                executions,
                findings,
                coverage,
                elapsed,
            } => {
                let text = text::progress(*executions, findings, coverage.as_ref(), *elapsed);
                output::print_error(&text);
            }
            // The log has the others.
            _ => {}
        }
    }
}

/// @brief Says what to do about a target that has no usable coverage.
///
/// @param error Why the campaign did not start.
///
/// @return What follows the error, or nothing if it is about something else.
fn hint(error: &Error) -> &'static str {
    let Error::Execution(ExecError::Greeting { source, .. }) = error else {
        return "";
    };
    match source {
        GreetingError::NotInstrumented { .. }
        | GreetingError::TimedOut(_)
        | GreetingError::Killed(_) => {
            ". Build it with splicefuzz cc, or fuzz it without coverage with --blind"
        }
        _ => "",
    }
}

/// @brief Fuzzes a target and writes the summary.
///
/// @param arguments The arguments of the command.
///
/// @return The exit code.
pub fn run(arguments: FuzzArguments) -> Exit {
    let mut words = arguments.target.into_iter();
    // The argument parser requires at least one word. An empty name is refused
    // like any other that does not exist.
    let target = words.next().unwrap_or_default();
    let options = FuzzOptions {
        args: words.collect(),
        env: arguments.env,
        timeout: arguments.timeout,
        max_len: arguments.max_len,
        seed: arguments.seed,
        budget: arguments.budget,
        deterministic: arguments.deterministic,
        max_findings: arguments.max_findings,
        coverage: if arguments.blind {
            CoverageMode::Off
        } else {
            CoverageMode::Guards {
                maximum: arguments.max_edges,
            }
        },
        buckets: arguments.buckets.into(),
        ..FuzzOptions::new(arguments.input, arguments.output, target)
    };
    // From here on a first Ctrl-C ends the campaign and not the program, also
    // if it comes while the seeds are read.
    let result = StopOnSignal::install().and_then(|stop| {
        if arguments.quiet {
            splicefuzz::fuzz(options, stop, ())
        } else {
            splicefuzz::fuzz(options, stop, Progress)
        }
    });
    let report = match result {
        Ok(report) => report,
        Err(error) => {
            let hint = hint(&error);
            output::complain(&format!("{}{hint}", output::chain(&error)));
            return error.class().into();
        }
    };
    for warning in report.warnings() {
        output::complain(&format!("warning: {warning}"));
    }
    let written = match arguments.format {
        Format::Text => output::print(&text::fuzz(&report, Style::detect())),
        Format::Json => output::print_json(serde_json::to_string_pretty(&report)),
    };
    output::finish(written, Exit::from(&report))
}
