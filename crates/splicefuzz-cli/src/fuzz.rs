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
    CoverageMode, Error, Event, EventSink, ExecError, ExecutorKind, FuzzOptions, GreetingError,
    Mutations, ResumeError, Resumption, SandboxReport, SessionError, Setting, StopOnSignal,
    StoreError, Watcher,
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
struct Progress {
    /// @brief Whether only the problems are written.
    quiet: bool,
    /// @brief How the inputs are run. `None` until it is known.
    executor: Option<ExecutorKind>,
}

impl Watcher for Progress {
    /// @brief Remembers the executor for the first line.
    ///
    /// @param executor The executor.
    fn chosen(&mut self, executor: ExecutorKind) {
        self.executor = Some(executor);
    }

    /// @brief Says where the target runs.
    ///
    /// @param sandbox What is in place, and what is not.
    fn confined(&mut self, sandbox: &SandboxReport) {
        if !self.quiet {
            output::print_error(&text::confined(sandbox));
        }
    }

    /// @brief Writes a warning at once, also if the progress is not wanted.
    ///
    /// @param problem The problem.
    fn warned(&mut self, problem: &str) {
        output::complain(&format!("warning: {problem}"));
    }
}

impl EventSink for Progress {
    /// @brief Writes a line for the start and for each report of progress.
    ///
    /// @param event The event.
    fn emit(&mut self, event: &Event) {
        match event {
            _ if self.quiet => {}
            Event::Started {
                config,
                entries,
                map_len,
            } => {
                let text = text::started(config.seed, *entries, *map_len, self.executor);
                output::print_error(&text);
            }
            Event::Resumed {
                config,
                times,
                executions,
                entries,
                taken_back,
                ..
            } => {
                let from = Resumption {
                    times: *times,
                    executions: *executions,
                    taken_back: *taken_back,
                };
                let text = text::resumed(config.seed, *entries, &from, self.executor);
                output::print_error(&text);
            }
            Event::Progress {
                executions,
                findings,
                coverage,
                queue,
                elapsed,
                ..
            } => {
                let text = text::progress(
                    *executions,
                    findings,
                    coverage.as_ref().map(|coverage| (coverage, queue)),
                    *elapsed,
                );
                output::print_error(&text);
            }
            // The log has the others.
            _ => {}
        }
    }
}

/// @brief What to do about a campaign that cannot go on. Its directory is not touched, so
/// what it found is not lost.
const START_AGAIN: &str = ". To start again, run it without --resume, with its seeds and \
                           another output directory";

/// @brief Says what to do about an error, if there is something.
///
/// @param error Why the campaign did not start.
///
/// @return What follows the error, or nothing if it is about something else.
fn hint(error: &Error) -> &'static str {
    let source = match error {
        Error::Execution(ExecError::Greeting { source, .. }) => source,
        Error::Forkserver {
            source: SessionError::Start(_) | SessionError::System { .. },
            ..
        } => return "",
        Error::Forkserver { .. } => {
            return ". Build it again with the splicefuzz cc of this version, or start a process \
                    for each input with --executor forkexec";
        }
        Error::NoDriver(_) => {
            return ". Build a harness with splicefuzz cc --driver, or use --executor forkserver";
        }
        Error::Resume(
            ResumeError::Program
            | ResumeError::Version { .. }
            | ResumeError::Changed
            | ResumeError::Parameters { .. }
            | ResumeError::Checkpoint(_),
        )
        | Error::Output(StoreError::NoCheckpoint | StoreError::NotACampaign { .. }) => {
            return START_AGAIN;
        }
        _ => return "",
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
/// @param given The options that the command line has. The others have their default,
/// which a campaign that goes on replaces with what it began with.
///
/// @return The exit code.
pub fn run(arguments: FuzzArguments, given: &[Setting]) -> Exit {
    let mut words = arguments.target.into_iter();
    // The argument parser requires at least one word. An empty name is refused
    // like any other that does not exist.
    let target = words.next().unwrap_or_default();
    let options = FuzzOptions {
        args: words.collect(),
        env: arguments.env,
        executor: arguments.executor.kind(),
        iterations: arguments.iterations,
        timeout: arguments.timeout,
        hang_timeout: arguments.hang_timeout,
        max_len: arguments.max_len,
        limits: arguments.limits.into(),
        sandbox: arguments.sandbox.into(),
        sandbox_restart: arguments.sandbox_restart.0,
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
        schedule: arguments.queue.schedule.into(),
        favored: !arguments.queue.no_favored,
        trim: arguments.queue.trim,
        cost: arguments.queue.cost.map(Into::into),
        dictionaries: arguments.mutation.dictionaries,
        mutations: Mutations {
            blocks: arguments.mutation.block_sizes.into(),
            splice: !arguments.mutation.no_splice,
            walk: arguments.mutation.walk.then_some(Mutations::WALK_INPUTS),
            comparisons: arguments.comparison.cmp,
            auto_dictionary: arguments.comparison.auto_dictionary,
            ..Mutations::new()
        },
        checkpoint_every: arguments.checkpoint_every.0,
        // The argument parser requires it for a new campaign.
        ..FuzzOptions::new(
            arguments.input.unwrap_or_default(),
            arguments.output,
            target,
        )
    };
    // From here on a first Ctrl-C ends the campaign and not the program, also
    // if it comes while the seeds are read.
    let result = StopOnSignal::install().and_then(|stop| {
        let progress = Progress {
            quiet: arguments.quiet,
            executor: None,
        };
        if arguments.resume {
            splicefuzz::resume(options, given, stop, progress)
        } else {
            splicefuzz::fuzz(options, stop, progress)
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
