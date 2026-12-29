/*
 * @file lines.rs
 * @brief Writes each event of a campaign as one line of JSON.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

//! @brief Writes each event of a campaign as one line of JSON.

use std::fmt::Display;
use std::io::{self, Write};
use std::num::NonZeroU32;

use serde::Serialize;
use splicefuzz_engine::{
    Calibration, CalibrationOutcome, CampaignConfig, Event, EventSink, FindingKind, Origin,
    Summary, TakenBack, Trimming,
};

use crate::json::{
    self, Amount, Coverage, Ending, Findings, Mutating, Queue, Scheduling, escaped, microseconds,
};

/// @brief Name and version of the format of a line.
pub const SCHEMA: &str = "splicefuzz.event/1";

/// @brief A whole line.
#[derive(Serialize)]
struct Line {
    /// @brief Name and version of the format.
    schema: &'static str,
    /// @brief The event, whose fields are part of this object.
    #[serde(flatten)]
    event: Body,
}

/// @brief What a line says. The field `event` has the name of the variant.
#[derive(Serialize)]
#[serde(tag = "event", rename_all = "snake_case")]
enum Body {
    /// @brief The campaign starts.
    Started {
        /// @brief The seed of the random decisions. It is text, because many
        /// readers of JSON round a number of 64 bits.
        seed: String,
        /// @brief Entries of the corpus.
        entries: u32,
        /// @brief When it ends by itself.
        budget: Option<Amount>,
        /// @brief How often it reports its progress.
        progress: Amount,
        /// @brief Findings of each kind that are saved.
        max_findings: usize,
        /// @brief Whether no decision looks at the clock.
        deterministic: bool,
        /// @brief What is done to an entry.
        mutations: Mutating,
        /// @brief The coverage. Left out if the executor reports none.
        #[serde(skip_serializing_if = "Option::is_none")]
        coverage: Option<Announced>,
    },
    /// @brief A campaign goes on.
    Resumed {
        /// @brief How many times it did, with this one.
        times: u32,
        /// @brief Executions before it.
        executions: u64,
        /// @brief Entries of the queue.
        entries: u32,
        /// @brief When it ends by itself.
        budget: Option<Amount>,
        /// @brief What was newer than the checkpoint, and was removed.
        taken_back: Removed,
    },
    /// @brief How the inputs are run.
    ExecutorChosen {
        /// @brief The name of the executor.
        executor: &'static str,
        /// @brief Most inputs of one process. Left out if each one has its own.
        #[serde(skip_serializing_if = "Option::is_none")]
        iterations: Option<NonZeroU32>,
    },
    /// @brief A file that was given as a seed is not used.
    SeedSkipped {
        /// @brief Its name.
        name: String,
        /// @brief Why.
        reason: String,
    },
    /// @brief A seed was run.
    SeedRun {
        /// @brief The entry.
        entry: u32,
        /// @brief How it ended.
        verdict: Ending,
        /// @brief Whether it needed more than the deadline.
        slow: bool,
    },
    /// @brief The deadline of the rest of the campaign comes from the seeds.
    DeadlineChosen {
        /// @brief The time of the slowest one, in microseconds.
        slowest_us: u64,
        /// @brief The deadline.
        timeout_us: u64,
    },
    /// @brief The first timeout.
    ReproducibilityLost {
        /// @brief The execution.
        execution: u64,
    },
    /// @brief A finding was saved.
    FindingSaved {
        /// @brief How it ended.
        verdict: Ending,
        /// @brief The execution.
        execution: u64,
        /// @brief The entry it was made from.
        parent: u32,
        /// @brief How many operations were done to it. With none, it is the
        /// entry itself.
        operations: usize,
    },
    /// @brief An input is an entry of the queue now.
    EntryAdded {
        /// @brief The entry.
        entry: u32,
        /// @brief The entry it was made from.
        parent: u32,
        /// @brief How many operations were done to it.
        operations: usize,
        /// @brief The execution.
        execution: u64,
        /// @brief How new what it reached was.
        novelty: &'static str,
        /// @brief Positions that were reached so far.
        positions: usize,
    },
    /// @brief An entry was run several times.
    EntryCalibrated {
        /// @brief The entry.
        entry: u32,
        /// @brief The execution of its last run.
        execution: u64,
        /// @brief How many times it was run.
        runs: u32,
        /// @brief Positions that it reached.
        reached: usize,
        /// @brief Those that changed between runs.
        unstable: usize,
        /// @brief What was concluded.
        outcome: &'static str,
        /// @brief How the last run ended, if it is a finding.
        #[serde(skip_serializing_if = "Option::is_none")]
        verdict: Option<Ending>,
        /// @brief Positions that were reached so far, by any entry.
        positions: usize,
    },
    /// @brief Shorter forms of an entry were tried.
    EntryTrimmed {
        /// @brief The entry.
        entry: u32,
        /// @brief The execution of the last attempt.
        execution: u64,
        /// @brief How many attempts there were.
        executions: u32,
        /// @brief Its length before.
        before: usize,
        /// @brief Its length now.
        after: usize,
    },
    /// @brief The queue is gone through once more. Only some of the cycles have a
    /// line.
    CycleStarted {
        /// @brief The number of the cycle.
        cycle: u64,
        /// @brief Executions before it.
        executions: u64,
        /// @brief Entries that can be mutated.
        entries: usize,
        /// @brief Those that are favored.
        favored: usize,
    },
    /// @brief How the campaign is going.
    Progress {
        /// @brief Executions so far.
        executions: u64,
        /// @brief The findings of each kind.
        findings: Vec<Findings>,
        /// @brief Inputs that needed more than the deadline, and ended.
        slow: u64,
        /// @brief Inputs with which the target went over a limit.
        limited: u64,
        /// @brief What was reached. Left out without coverage.
        #[serde(skip_serializing_if = "Option::is_none")]
        coverage: Option<Coverage>,
        /// @brief How the queue was gone through. Left out without coverage.
        #[serde(skip_serializing_if = "Option::is_none")]
        queue: Option<Queue>,
        /// @brief The time in microseconds.
        elapsed_us: u64,
    },
    /// @brief The campaign ended without an error.
    Finished {
        /// @brief Executions in all.
        executions: u64,
        /// @brief The findings of each kind.
        findings: Vec<Findings>,
        /// @brief Inputs that needed more than the deadline, and ended.
        slow: u64,
        /// @brief Inputs with which the target went over a limit.
        limited: u64,
        /// @brief Why it ended.
        stop: &'static str,
        /// @brief The execution from which on it may not repeat.
        first_timeout: Option<u64>,
        /// @brief What was reached. Left out without coverage.
        #[serde(skip_serializing_if = "Option::is_none")]
        coverage: Option<Coverage>,
        /// @brief How the queue was gone through. Left out without coverage.
        #[serde(skip_serializing_if = "Option::is_none")]
        queue: Option<Queue>,
        /// @brief The time in microseconds.
        elapsed_us: u64,
    },
}

/// @brief What is known about the coverage before anything is run.
#[derive(Serialize)]
struct Announced {
    /// @brief Positions of the map.
    map_len: usize,
    /// @brief The table of the buckets.
    buckets: &'static str,
    /// @brief How many times each entry is run when it enters.
    calibration_runs: u32,
    /// @brief How the queue is gone through, and whether entries are trimmed.
    #[serde(flatten)]
    scheduling: Scheduling,
}

/// @brief What was removed before a campaign went on.
#[derive(Serialize)]
struct Removed {
    /// @brief Entries of the queue.
    entries: u64,
    /// @brief Findings.
    findings: u64,
    /// @brief Bytes of the log.
    log_bytes: u64,
}

impl From<TakenBack> for Removed {
    /// @brief Takes the numbers.
    ///
    /// @param taken_back What was removed.
    ///
    /// @return Its serialized form.
    fn from(taken_back: TakenBack) -> Self {
        Self {
            entries: taken_back.entries,
            findings: taken_back.findings,
            log_bytes: taken_back.log_bytes,
        }
    }
}

impl From<&Calibration> for Body {
    /// @brief Describes a calibration.
    ///
    /// @param calibration The calibration.
    ///
    /// @return What its line says.
    fn from(calibration: &Calibration) -> Self {
        let (outcome, verdict) = match calibration.outcome {
            CalibrationOutcome::Stable => ("stable", None),
            CalibrationOutcome::Unstable => ("unstable", None),
            CalibrationOutcome::Finding(kind) => ("finding", Some(kind.into())),
            CalibrationOutcome::Slow => ("slow", None),
            CalibrationOutcome::Limited => ("limited", None),
            CalibrationOutcome::Unfinished => ("unfinished", None),
        };
        Self::EntryCalibrated {
            entry: calibration.entry.number(),
            execution: calibration.execution,
            runs: calibration.runs,
            reached: calibration.reached,
            unstable: calibration.unstable,
            outcome,
            verdict,
            positions: calibration.positions,
        }
    }
}

impl From<&Trimming> for Body {
    /// @brief Describes a trimming.
    ///
    /// @param trimming The trimming.
    ///
    /// @return What its line says.
    fn from(trimming: &Trimming) -> Self {
        Self::EntryTrimmed {
            entry: trimming.entry.number(),
            execution: trimming.execution,
            executions: trimming.executions,
            before: trimming.before,
            after: trimming.after,
        }
    }
}

impl From<&Summary> for Body {
    /// @brief Describes the end of a campaign.
    ///
    /// @param summary What it did.
    ///
    /// @return What its line says.
    fn from(summary: &Summary) -> Self {
        Self::Finished {
            executions: summary.executions,
            findings: json::findings(&summary.findings, summary.coverage.is_some()),
            slow: summary.slow,
            limited: summary.limited,
            coverage: summary.coverage.map(Into::into),
            queue: summary.coverage.map(|_| summary.queue.into()),
            stop: json::stop(summary.stop),
            first_timeout: json::first_timeout(summary.reproducibility),
            elapsed_us: microseconds(summary.elapsed),
        }
    }
}

/// @brief Describes the start of a campaign.
///
/// @param config Its configuration.
///
/// @param entries How many seeds it has.
///
/// @param map_len Positions of the map. 0 without coverage.
///
/// @return What its line says.
fn started(config: &CampaignConfig, entries: u32, map_len: usize) -> Body {
    Body::Started {
        seed: config.seed.to_string(),
        entries,
        budget: Amount::of_budget(config.budget),
        progress: config.progress.into(),
        max_findings: config.max_findings_per_kind.get(),
        deterministic: config.is_deterministic(),
        mutations: config.into(),
        coverage: (map_len > 0).then(|| Announced {
            map_len,
            buckets: json::buckets(config.buckets),
            calibration_runs: config.calibration_runs.get(),
            scheduling: config.into(),
        }),
    }
}

/// @brief Describes a finding.
///
/// @param kind Its kind.
///
/// @param execution The execution that made it.
///
/// @param origin Where its input comes from.
///
/// @return What its line says.
fn finding(kind: FindingKind, execution: u64, origin: Origin) -> Body {
    let (parent, operations) = match origin {
        Origin::Seed { entry } => (entry, 0),
        Origin::Derived { parent, operations } => (parent, operations),
    };
    Body::FindingSaved {
        verdict: kind.into(),
        execution,
        parent: parent.number(),
        operations,
    }
}

impl From<&Event> for Body {
    /// @brief Describes an event.
    ///
    /// @param event The event.
    ///
    /// @return What its line says.
    fn from(event: &Event) -> Self {
        match event {
            Event::Started {
                config,
                entries,
                map_len,
            } => started(config, *entries, *map_len),
            Event::Resumed {
                config,
                times,
                executions,
                entries,
                map_len: _,
                taken_back,
            } => Self::Resumed {
                times: *times,
                executions: *executions,
                entries: *entries,
                budget: Amount::of_budget(config.budget),
                taken_back: (*taken_back).into(),
            },
            Event::SeedRun {
                entry,
                verdict,
                slow,
            } => Self::SeedRun {
                entry: entry.number(),
                verdict: (*verdict).into(),
                slow: *slow,
            },
            Event::DeadlineChosen { slowest, timeout } => Self::DeadlineChosen {
                slowest_us: microseconds(*slowest),
                timeout_us: microseconds(*timeout),
            },
            Event::ReproducibilityLost { execution } => Self::ReproducibilityLost {
                execution: *execution,
            },
            Event::FindingRecorded {
                kind,
                execution,
                origin,
            } => finding(*kind, *execution, *origin),
            Event::EntryAdded {
                entry,
                parent,
                operations,
                execution,
                novelty,
                positions,
            } => Self::EntryAdded {
                entry: entry.number(),
                parent: parent.number(),
                operations: *operations,
                execution: *execution,
                novelty: json::novelty(*novelty),
                positions: *positions,
            },
            Event::Calibrated(calibration) => calibration.into(),
            Event::EntryTrimmed(trimming) => trimming.into(),
            Event::CycleStarted {
                cycle,
                executions,
                entries,
                favored,
            } => Self::CycleStarted {
                cycle: *cycle,
                executions: *executions,
                entries: *entries,
                favored: *favored,
            },
            Event::Progress {
                executions,
                findings,
                slow,
                limited,
                coverage,
                queue,
                elapsed,
            } => Self::Progress {
                executions: *executions,
                findings: json::findings(findings, coverage.is_some()),
                slow: *slow,
                limited: *limited,
                coverage: coverage.map(Into::into),
                queue: coverage.map(|_| (*queue).into()),
                elapsed_us: microseconds(*elapsed),
            },
            Event::Finished(summary) => summary.into(),
        }
    }
}

/// @brief Writes each event of a campaign as one line of JSON.
///
/// **A line is written in one call**, with its line feed, so a process that is
/// killed leaves at most one line that is cut: the last one. A reader has to
/// ignore a last line without a line feed.
///
/// **A failure does not end the campaign.** Watching it is no reason to lose it.
/// The first error is kept, and nothing is written after it, because what came
/// next would be joined to a line that may be cut. Whoever owns this value has
/// to ask for the error at the end, with [`JsonLines::error`] or
/// [`JsonLines::finish`].
///
/// @example
///
/// ```
/// use splicefuzz_engine::{Event, EventSink as _};
/// use splicefuzz_monitor::JsonLines;
///
/// let mut lines = JsonLines::new(Vec::new());
/// lines.emit(&Event::ReproducibilityLost { execution: 7 });
/// lines.seed_skipped(b"a\x1b[2J", &"it is not a regular file");
/// let text = String::from_utf8(lines.finish()?)?;
/// assert_eq!(text.lines().count(), 2);
/// assert!(text.ends_with(r#""name":"a\\x1b[2J","reason":"it is not a regular file"}
/// "#));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Debug)]
pub struct JsonLines<W> {
    /// @brief Where the lines go.
    writer: W,
    /// @brief The first error.
    error: Option<io::Error>,
    /// @brief Bytes of the lines that were written whole, with those of an earlier
    /// process.
    len: u64,
}

impl<W: Write> JsonLines<W> {
    /// @brief Prepares the lines. Nothing is written yet.
    ///
    /// @param writer Where they go. It should not keep anything back: with a
    /// buffer, a line would not be written when the event happens.
    ///
    /// @return The sink.
    pub const fn new(writer: W) -> Self {
        Self::after(writer, 0)
    }

    /// @brief Goes on with the lines of an earlier process.
    ///
    /// @param writer Where they go, after what is there.
    ///
    /// @param len How many bytes are there.
    ///
    /// @return The sink.
    pub const fn after(writer: W, len: u64) -> Self {
        Self {
            writer,
            error: None,
            len,
        }
    }

    /// @brief Gives the writer, for whoever has to wait until the lines are safe.
    ///
    /// @return It. Whatever is written to it is not counted.
    pub const fn writer(&mut self) -> &mut W {
        &mut self.writer
    }

    /// @brief Writes how the inputs are run.
    ///
    /// The engine does not know it, so it has no event for it.
    ///
    /// @param executor The name of the executor.
    ///
    /// @param iterations Most inputs of one process, if it runs many.
    pub fn executor_chosen(&mut self, executor: &'static str, iterations: Option<NonZeroU32>) {
        self.write(Body::ExecutorChosen {
            executor,
            iterations,
        });
    }

    /// @brief Writes that a file is not used as a seed.
    ///
    /// The engine never sees such a file, so it has no event for it.
    ///
    /// @param name Its name. It is escaped here.
    ///
    /// @param reason Why it is not used. It is escaped here.
    pub fn seed_skipped(&mut self, name: &[u8], reason: &dyn Display) {
        self.write(Body::SeedSkipped {
            name: escaped(name),
            reason: escaped(reason.to_string().as_bytes()),
        });
    }

    /// @brief Gives the first error.
    ///
    /// @return `None` if every line so far was written.
    #[must_use]
    pub const fn error(&self) -> Option<&io::Error> {
        self.error.as_ref()
    }

    /// @brief Ends the lines.
    ///
    /// @return The writer.
    ///
    /// @retval `Err(_)` The first error. The line that it was about and all the
    /// ones after it are missing.
    pub fn finish(self) -> io::Result<W> {
        self.error.map_or(Ok(self.writer), Err)
    }

    /// @brief Writes a line, unless one failed before.
    ///
    /// @param event What it says.
    fn write(&mut self, event: Body) {
        if self.error.is_some() {
            return;
        }
        let line = Line {
            schema: SCHEMA,
            event,
        };
        self.error = serde_json::to_vec(&line)
            .map_err(io::Error::from)
            .and_then(|mut line| {
                line.push(b'\n');
                self.writer.write_all(&line)?;
                self.len = self
                    .len
                    .saturating_add(u64::try_from(line.len()).unwrap_or(u64::MAX));
                Ok(())
            })
            .err();
    }
}

impl<W: Write> EventSink for JsonLines<W> {
    /// @brief Writes the line of an event.
    ///
    /// @param event The event.
    fn emit(&mut self, event: &Event) {
        self.write(event.into());
    }

    /// @brief Counts the bytes.
    ///
    /// @return Those of every line that was written whole.
    fn position(&mut self) -> Option<u64> {
        Some(self.len)
    }
}
