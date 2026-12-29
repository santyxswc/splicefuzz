/*
 * @file report.rs
 * @brief What is known about a campaign when it ends.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

//! @brief What is known about a campaign when it ends.

use std::error::Error as _;
use std::io;
use std::num::NonZeroU32;
use std::path::PathBuf;
use std::time::Duration;

use serde::{Serialize, Serializer};
use splicefuzz_engine::{CampaignConfig, Summary, TakenBack};
use splicefuzz_exec::{Layer, ResourceLimits, SessionError, TargetGuards};
use splicefuzz_monitor::json::{
    self, Coverage, Findings, Mutating, Queue, Scheduling, escaped, microseconds,
};
use splicefuzz_mutators::ComparisonWork;
use splicefuzz_store::{Skipped, StoreError, StoredFile};

use super::ExecutorKind;
use crate::limits::{self, InPlace};
use crate::repro::LEFT_BEHIND;
use crate::sandbox::{self, SandboxReport};
use crate::target::escaped_path;

/// @brief Name and version of the format.
const SCHEMA: &str = "splicefuzz.fuzz/1";

/// @brief Most files that are not used as seeds and have a warning of their own.
const NAMED: usize = 10;

/// @brief What is known about a campaign when it ends.
///
/// `Serialize` writes the object that `docs/cli.md` describes.
#[derive(Debug)]
pub struct FuzzReport {
    /// @brief The seed of the random decisions, given or taken from the system.
    pub seed: u64,
    /// @brief Whether the options said that nothing may depend on the clock.
    pub deterministic: bool,
    /// @brief What the engine was told: the schedule and the trimming are here.
    pub config: CampaignConfig,
    /// @brief How the inputs were run.
    pub executor: ExecutorKind,
    /// @brief Most inputs of one process. `None` if each one had its own.
    pub iterations: Option<NonZeroU32>,
    /// @brief The deadline of an execution at the end: the given one, or the one
    /// that the seeds gave.
    pub timeout: Duration,
    /// @brief Inputs that a new process ran once more, before a crash or a timeout
    /// was believed. They are not in the number of executions.
    pub confirmations: u64,
    /// @brief Inputs with which the target ended or broke the protocol, so that
    /// only the new process said what they do.
    pub suspicious: u64,
    /// @brief What the target did the last time. `None` if there was none.
    pub last_suspicion: Option<SessionError>,
    /// @brief What the engine did.
    pub summary: Summary,
    /// @brief What the target said about its guards. `None` in a blind campaign.
    pub guards: Option<TargetGuards>,
    /// @brief Absolute path of the program that was executed.
    ///
    /// @warning Its name can hold anything. Escape it before it is shown.
    pub target: PathBuf,
    /// @brief The output directory, as it was given.
    ///
    /// @warning Its name can hold anything. Escape it before it is shown.
    pub output: PathBuf,
    /// @brief The dictionaries, as they were given. How many words they have
    /// together is in `config`.
    ///
    /// @warning Their names can hold anything. Escape them before they are shown.
    pub dictionaries: Vec<PathBuf>,
    /// @brief Words that are not used because the dictionary gives them a level
    /// above 0.
    pub words_above_level: usize,
    /// @brief What the comparisons were used for. `None` if the target was not asked
    /// for them.
    pub comparisons: Option<ComparisonReport>,
    /// @brief How many seeds the queue has.
    pub seeds_used: usize,
    /// @brief The entries of the directory of seeds that are not used.
    pub skipped: Vec<Skipped>,
    /// @brief From where the campaign went on. `None` if it began in this process.
    pub resumed: Option<Resumption>,
    /// @brief Executions after which some process of the target could not be
    /// ended.
    pub incomplete_sweeps: u64,
    /// @brief Whether every process that the target left was ended by the end of
    /// the campaign. If not, some may still be running.
    pub cleanup_complete: bool,
    /// @brief How much the target could use.
    pub limits: ResourceLimits,
    /// @brief Where the target ran.
    pub sandbox: SandboxReport,
    /// @brief After how many inputs a target that stays alive was started again.
    pub sandbox_restart: Option<NonZeroU32>,
    /// @brief The limit on memory, if a sanitizer that the file of the target does not
    /// show could not start under it.
    pub no_room: Option<u64>,
    /// @brief Why the log is not complete. `None` if it is.
    pub log_error: Option<io::Error>,
}

/// @brief From where a campaign went on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Resumption {
    /// @brief How many times it did, with this one.
    pub times: u32,
    /// @brief Executions before it.
    pub executions: u64,
    /// @brief What was newer than the checkpoint. It was removed and done again.
    pub taken_back: TakenBack,
}

/// @brief What the comparisons of the target were used for.
#[derive(Debug, Default)]
pub struct ComparisonReport {
    /// @brief What the stage did.
    pub work: ComparisonWork,
    /// @brief How many words the target gave.
    pub words: usize,
    /// @brief Why they are not in the output directory. `None` if they are, or if
    /// there was none.
    pub error: Option<StoreError>,
}

impl FuzzReport {
    /// @brief Tells whether the target crashed or hung in some execution, also if a
    /// new process did not do it again.
    ///
    /// @return Whether it did. Such an input is then in the output directory.
    #[must_use]
    pub fn has_findings(&self) -> bool {
        !self.summary.findings.is_empty()
    }

    /// @brief Gives the path of the log.
    ///
    /// @return The path of `events.jsonl`, in the output directory.
    #[must_use]
    pub fn log(&self) -> PathBuf {
        self.output.join(StoredFile::Events.to_string())
    }

    /// @brief Tells how long a target that stays alive kept its sandbox.
    ///
    /// @return After how many inputs it got a new one. `None` if it kept it, had none, or
    /// got one for each input.
    #[must_use]
    pub fn replaced_after(&self) -> Option<NonZeroU32> {
        let own = self.sandbox.has(Layer::Pid) || self.sandbox.hiding.is_some();
        let stays = self.executor != ExecutorKind::ForkExec && own;
        self.sandbox_restart.filter(|_| stays)
    }

    /// @brief Lists what deserves the look of a person.
    ///
    /// @return One sentence for each problem, in printable ASCII. Of the files
    /// that are not used as seeds only the first ones have a sentence, and
    /// [`FuzzReport::skipped`] has them all.
    #[must_use]
    pub fn warnings(&self) -> Vec<String> {
        let mut found: Vec<String> = self
            .skipped
            .iter()
            .take(NAMED)
            .map(|Skipped { name, reason }| {
                let reason = escaped(reason.to_string().as_bytes());
                format!("the seed {name} is not used: {reason}")
            })
            .collect();
        let more = self.skipped.len().saturating_sub(NAMED);
        if more > 0 {
            found.push(format!(
                "{more} more seeds are not used, and the log names them"
            ));
        }
        if self.words_above_level > 0 {
            found.push(format!(
                "{} words of the dictionaries are not used, because their level is above 0",
                self.words_above_level
            ));
        }
        if let Some(ComparisonReport { work, error, .. }) = &self.comparisons {
            if work.refused > 0 {
                found.push(format!(
                    "the target gave {} times something that is no list of comparisons",
                    work.refused
                ));
            }
            if let Some(error) = error {
                found.push(format!(
                    "the words that the target gave were not saved: {}",
                    escaped(error.to_string().as_bytes())
                ));
            }
        }
        if let Some(guards) = self.guards {
            found.extend(about(guards).into_iter().map(str::to_owned));
        }
        found.extend(self.no_room.map(limits::no_room));
        found.extend(limits::about(&self.limits));
        if self.summary.limited > self.summary.executions / 2 {
            found.push(
                "most inputs end at the limit on the size of a file, and nothing is learned from \
                 them: `--file-size-limit` changes it, but look first at what the target writes"
                    .to_owned(),
            );
        }
        if let Some(error) = &self.last_suspicion {
            let mut text = error.to_string();
            let mut source = error.source();
            while let Some(cause) = source {
                text = format!("{text}: {cause}");
                source = cause.source();
            }
            found.push(format!(
                "the target stopped working {} times and was started again. A new process ran the \
                 inputs that it had. The last time: {}",
                self.suspicious,
                escaped(text.as_bytes())
            ));
        }
        if !self.cleanup_complete {
            found.push(LEFT_BEHIND.to_owned());
        } else if self.incomplete_sweeps > 0 {
            found.push(format!(
                "after {} executions some process that the target left could not be ended at \
                 once: it was still running during the next one",
                self.incomplete_sweeps
            ));
        }
        if let Some(error) = &self.log_error {
            let error = escaped(error.to_string().as_bytes());
            found.push(format!(
                "the log is not complete, because it could not be written: {error}"
            ));
        }
        found
    }
}

/// @brief Says which edges of a target cannot be told apart.
///
/// @param guards What the target said.
///
/// @return One sentence for each reason.
pub(crate) fn about(guards: TargetGuards) -> Vec<&'static str> {
    let mut found = Vec::new();
    if guards.late_module {
        found.push(
            "the target loaded an instrumented library after its start: the edges of that library \
             all count in position 0, and cannot be told apart",
        );
    }
    if guards.unplaced {
        found.push(
            "some guards did not fit in the map: the target had more in an execution than it \
             announced, or has too many instrumented libraries. They all count in position 0",
        );
    }
    found
}

/// @brief The whole object.
#[derive(Serialize)]
struct Document {
    /// @brief Name and version of the format.
    schema: &'static str,
    /// @brief The seed. It is text, because many readers of JSON round a number
    /// of 64 bits.
    seed: String,
    /// @brief Whether nothing could depend on the clock.
    deterministic: bool,
    /// @brief How the queue was gone through, and whether entries were trimmed.
    #[serde(flatten)]
    scheduling: Scheduling,
    /// @brief What was done to an entry.
    mutations: Mutating,
    /// @brief How the inputs were run.
    executor: &'static str,
    /// @brief Most inputs of one process.
    iterations: Option<NonZeroU32>,
    /// @brief The deadline at the end.
    timeout_us: u64,
    /// @brief Executions in all.
    executions: u64,
    /// @brief The time in microseconds.
    elapsed_us: u64,
    /// @brief Why it ended.
    stop: &'static str,
    /// @brief The execution from which on it may not repeat.
    first_timeout: Option<u64>,
    /// @brief The findings of each kind.
    findings: Vec<Findings>,
    /// @brief Inputs that needed more than the deadline, and ended.
    slow: u64,
    /// @brief Inputs with which the target went over a limit.
    limited: u64,
    /// @brief Inputs that a new process ran once more.
    confirmations: u64,
    /// @brief Those with which the target stopped working.
    suspicious: u64,
    /// @brief What was reached. Left out without coverage.
    #[serde(skip_serializing_if = "Option::is_none")]
    coverage: Option<Coverage>,
    /// @brief How the queue was gone through. Left out without coverage.
    #[serde(skip_serializing_if = "Option::is_none")]
    queue: Option<Queue>,
    /// @brief What the comparisons were used for. Left out if the target was not
    /// asked for them.
    #[serde(skip_serializing_if = "Option::is_none")]
    comparisons: Option<ComparisonCounts>,
    /// @brief What the target said about its guards. Left out in a blind
    /// campaign.
    #[serde(skip_serializing_if = "Option::is_none")]
    guards: Option<Guards>,
    /// @brief The program.
    target: String,
    /// @brief The output directory.
    output: String,
    /// @brief The seeds.
    seeds: SeedCounts,
    /// @brief From where the campaign went on. `null` if it began in this process.
    resumed: Option<Resumed>,
    /// @brief Executions after which something of the target was left.
    incomplete_sweeps: u64,
    /// @brief How much the target could use.
    limits: InPlace,
    /// @brief Where the target ran.
    sandbox: sandbox::InPlace,
    /// @brief After how many inputs the sandbox is replaced.
    sandbox_restart: Option<NonZeroU32>,
    /// @brief Whether nothing of the target was left at the end.
    cleanup_complete: bool,
    /// @brief The log.
    log: LogState,
    /// @brief Sentences for a person.
    warnings: Vec<String>,
}

/// @brief What the comparisons were used for.
#[derive(Serialize)]
struct ComparisonCounts {
    /// @brief Entries whose comparisons were read.
    entries: u64,
    /// @brief Entries whose log was not a log.
    refused: u64,
    /// @brief Inputs in which a value was replaced.
    inputs: u64,
    /// @brief Words that the target gave.
    words: usize,
}

impl From<&ComparisonReport> for ComparisonCounts {
    /// @brief Takes the numbers.
    ///
    /// @param report What is known.
    ///
    /// @return Its serialized form.
    fn from(report: &ComparisonReport) -> Self {
        let ComparisonWork {
            entries,
            refused,
            inputs,
        } = report.work;
        Self {
            entries,
            refused,
            inputs,
            words: report.words,
        }
    }
}

/// @brief What a target said about its guards.
#[derive(Serialize)]
pub(crate) struct Guards {
    /// @brief How many it has. Each one has a position.
    announced: u32,
    /// @brief Most of them that an execution loaded late.
    late: u32,
    /// @brief Whether every other one had a position.
    all_placed: bool,
}

impl From<TargetGuards> for Guards {
    /// @brief Takes the numbers.
    ///
    /// @param guards What the target said.
    ///
    /// @return Its serialized form.
    fn from(guards: TargetGuards) -> Self {
        Self {
            announced: guards.guards,
            late: guards.late_guards,
            all_placed: !guards.unplaced,
        }
    }
}

/// @brief What became of the directory of seeds.
#[derive(Serialize)]
struct SeedCounts {
    /// @brief Files that are in the queue.
    used: usize,
    /// @brief Entries that are not.
    skipped: usize,
}

/// @brief From where a campaign went on.
#[derive(Serialize)]
struct Resumed {
    /// @brief How many times it did.
    times: u32,
    /// @brief Executions before it.
    executions: u64,
    /// @brief Entries that were removed.
    entries_taken_back: u64,
    /// @brief Findings that were removed.
    findings_taken_back: u64,
}

impl From<Resumption> for Resumed {
    /// @brief Takes the numbers.
    ///
    /// @param resumption What is known.
    ///
    /// @return Its serialized form.
    fn from(resumption: Resumption) -> Self {
        Self {
            times: resumption.times,
            executions: resumption.executions,
            entries_taken_back: resumption.taken_back.entries,
            findings_taken_back: resumption.taken_back.findings,
        }
    }
}

/// @brief What became of the log.
#[derive(Serialize)]
struct LogState {
    /// @brief Its path.
    path: String,
    /// @brief Whether every line was written.
    complete: bool,
}

impl Serialize for FuzzReport {
    /// @brief Writes the object that `docs/cli.md` describes.
    ///
    /// @param serializer Destination.
    ///
    /// @return The result of writing.
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let summary = &self.summary;
        Document {
            schema: SCHEMA,
            seed: self.seed.to_string(),
            deterministic: self.deterministic,
            scheduling: (&self.config).into(),
            mutations: (&self.config).into(),
            executor: self.executor.name(),
            iterations: self.iterations,
            timeout_us: microseconds(self.timeout),
            executions: summary.executions,
            elapsed_us: microseconds(summary.elapsed),
            stop: json::stop(summary.stop),
            first_timeout: json::first_timeout(summary.reproducibility),
            findings: json::findings(&summary.findings, summary.coverage.is_some()),
            slow: summary.slow,
            limited: summary.limited,
            confirmations: self.confirmations,
            suspicious: self.suspicious,
            coverage: summary.coverage.map(Into::into),
            queue: summary.coverage.map(|_| summary.queue.into()),
            comparisons: self.comparisons.as_ref().map(Into::into),
            guards: self.guards.map(Into::into),
            target: escaped_path(&self.target),
            output: escaped_path(&self.output),
            seeds: SeedCounts {
                used: self.seeds_used,
                skipped: self.skipped.len(),
            },
            resumed: self.resumed.map(Into::into),
            incomplete_sweeps: self.incomplete_sweeps,
            limits: (&self.limits).into(),
            sandbox: (&self.sandbox).into(),
            sandbox_restart: self.replaced_after(),
            cleanup_complete: self.cleanup_complete,
            log: LogState {
                path: escaped_path(&self.log()),
                complete: self.log_error.is_none(),
            },
            warnings: self.warnings(),
        }
        .serialize(serializer)
    }
}

#[cfg(test)]
mod tests {
    use splicefuzz_engine::{Budget, QueueWork, Reproducibility, StopReason, Trimmed};
    use splicefuzz_store::{FileName, ReadError, SkipReason};
    use std::collections::BTreeMap;

    use super::*;
    use crate::sandbox::SandboxOptions;

    /// @brief A campaign in which nothing happened.
    fn report() -> FuzzReport {
        FuzzReport {
            seed: 7,
            deterministic: false,
            config: CampaignConfig::new(7, Budget::Executions(3)),
            executor: ExecutorKind::ForkExec,
            iterations: None,
            timeout: Duration::from_millis(100),
            confirmations: 0,
            suspicious: 0,
            last_suspicion: None,
            summary: Summary {
                executions: 3,
                findings: BTreeMap::new(),
                slow: 0,
                limited: 0,
                stop: StopReason::StopRequested,
                reproducibility: Reproducibility::Kept,
                coverage: None,
                queue: QueueWork::default(),
                elapsed: Duration::ZERO,
            },
            guards: None,
            target: "/target".into(),
            output: "out".into(),
            dictionaries: Vec::new(),
            words_above_level: 0,
            comparisons: None,
            seeds_used: 1,
            skipped: Vec::new(),
            resumed: None,
            incomplete_sweeps: 0,
            cleanup_complete: true,
            limits: ResourceLimits::default(),
            sandbox: SandboxOptions::default().resolve().unwrap().report,
            sandbox_restart: None,
            no_room: None,
            log_error: None,
        }
    }

    #[test]
    fn what_ended_at_a_limit_is_counted_and_most_of_it_is_a_warning() {
        let mut report = report();
        for (limited, warned) in [(0, false), (1, false), (2, true)] {
            report.summary.limited = limited;
            let json = serde_json::to_value(&report).unwrap();
            assert_eq!(json["limited"], limited);
            let warnings = json["warnings"].as_array().unwrap();
            assert_eq!(warnings.len(), usize::from(warned), "{warnings:?}");
        }
    }

    #[test]
    fn the_coverage_is_there_only_if_there_is_some() {
        let mut report = report();
        let json = serde_json::to_value(&report).unwrap();
        for name in ["coverage", "queue"] {
            assert!(!json.as_object().unwrap().contains_key(name));
        }
        report.summary.queue = QueueWork {
            cycle: 3,
            favored: 2,
            trimmed: Trimmed {
                executions: 40,
                entries: 1,
                bytes: 17,
            },
        };
        report.summary.coverage = Some(splicefuzz_engine::Coverage {
            entries: 4,
            map_len: 64,
            positions: 8,
            unstable: 2,
        });
        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(
            json["coverage"],
            serde_json::json!({
                "entries": 4,
                "map_len": 64,
                "positions": 8,
                "unstable": 2,
                "stability_permille": 750,
            })
        );
        assert_eq!(
            json["queue"],
            serde_json::json!({
                "cycle": 3,
                "favored": 2,
                "trim_executions": 40,
                "trimmed_entries": 1,
                "trimmed_bytes": 17,
            })
        );
        assert_eq!(json["schedule"], "explore");
        assert_eq!(json["cost"], "work");
        assert_eq!(json["trim_executions"], 512);
    }

    #[test]
    fn edges_that_share_a_position_are_a_warning() {
        let mut report = report();
        let json = serde_json::to_value(&report).unwrap();
        assert!(!json.as_object().unwrap().contains_key("guards"));
        for (late_module, unplaced, expected) in [
            (false, false, &[][..]),
            (true, false, &["the target loaded"]),
            (false, true, &["some guards did not fit"]),
            (
                true,
                true,
                &["the target loaded", "some guards did not fit"],
            ),
        ] {
            report.guards = Some(TargetGuards {
                guards: 35,
                late_guards: u32::from(late_module) * 4,
                late_module,
                unplaced,
                has_log: false,
            });
            let warnings = report.warnings();
            assert_eq!(warnings.len(), expected.len(), "{warnings:?}");
            for (warning, start) in warnings.iter().zip(expected) {
                assert!(warning.starts_with(start), "{warning}");
            }
            let json = serde_json::to_value(&report).unwrap();
            assert_eq!(
                json["guards"],
                serde_json::json!({
                    "announced": 35,
                    "late": u32::from(late_module) * 4,
                    "all_placed": !unplaced,
                })
            );
        }
    }

    #[test]
    fn words_that_are_not_used_are_a_warning() {
        let mut report = report();
        report.words_above_level = 3;
        report.config.mutations.tokens = 12;
        assert_eq!(
            report.warnings(),
            ["3 words of the dictionaries are not used, because their level is above 0"]
        );
        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(
            json["mutations"],
            serde_json::json!({
                "block_sizes": "small",
                "splice": true,
                "walk_inputs": null,
                "dictionary_tokens": 12,
                "comparisons": false,
                "auto_dictionary": false,
            })
        );
    }

    #[test]
    fn what_the_comparisons_were_for_is_said() {
        let mut report = report();
        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(json.get("comparisons"), None);
        report.comparisons = Some(ComparisonReport {
            work: ComparisonWork {
                entries: 5,
                refused: 0,
                inputs: 40,
            },
            words: 3,
            error: None,
        });
        assert_eq!(report.warnings(), [""; 0]);
        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(
            json["comparisons"],
            serde_json::json!({ "entries": 5, "refused": 0, "inputs": 40, "words": 3 })
        );
        if let Some(comparisons) = &mut report.comparisons {
            comparisons.work.refused = 2;
            comparisons.error = Some(StoreError::NotACampaign {
                path: "\u{1b}[2J".into(),
            });
        }
        let warnings = report.warnings();
        assert_eq!(
            warnings[0],
            "the target gave 2 times something that is no list of comparisons"
        );
        assert!(
            warnings[1].starts_with("the words that the target gave were not saved: "),
            "{warnings:?}"
        );
        assert!(!warnings[1].contains('\u{1b}'));
    }

    #[test]
    fn a_target_that_stopped_working_is_a_warning() {
        let mut report = report();
        report.suspicious = 4;
        report.last_suspicion = Some(SessionError::ControlFull);
        assert_eq!(
            report.warnings(),
            [
                "the target stopped working 4 times and was started again. A new process ran the \
                 inputs that it had. The last time: the target broke the protocol: it does not \
                 read its commands"
            ]
        );
        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(json["suspicious"], 4);
        assert_eq!(json["timeout_us"], 100_000);
        assert_eq!(json["iterations"], serde_json::Value::Null);
    }

    #[test]
    fn processes_that_were_left_are_a_warning() {
        let mut report = report();
        assert_eq!(report.warnings(), [""; 0]);
        report.incomplete_sweeps = 2;
        let [warning] = &report.warnings()[..] else {
            panic!("{report:?}");
        };
        assert!(warning.starts_with("after 2 executions some process"));
        report.cleanup_complete = false;
        let [warning] = &report.warnings()[..] else {
            panic!("{report:?}");
        };
        assert!(warning.ends_with("some may still be running"));
    }

    #[test]
    fn a_log_that_is_not_complete_is_a_warning() {
        let mut report = report();
        report.log_error = Some(io::ErrorKind::StorageFull.into());
        assert_eq!(
            report.warnings(),
            ["the log is not complete, because it could not be written: no storage space"]
        );
        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(json["log"]["path"], "out/events.jsonl");
        assert_eq!(json["log"]["complete"], false);
    }

    #[test]
    fn many_files_that_are_not_used_have_one_warning_for_the_rest() {
        let mut report = report();
        for number in 0..NAMED + 3 {
            report.skipped.push(Skipped {
                name: FileName::new(format!("{number}\r").as_bytes()).unwrap(),
                reason: SkipReason::Unusable(ReadError::Link),
            });
        }
        let warnings = report.warnings();
        assert_eq!(warnings.len(), NAMED + 1);
        assert_eq!(
            warnings[0],
            r"the seed 0\x0d is not used: it is a symbolic link, which is not followed"
        );
        assert_eq!(
            warnings[NAMED],
            "3 more seeds are not used, and the log names them"
        );
        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(json["seeds"]["skipped"], 13);
    }
}
