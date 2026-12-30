/*
 * @file triaging.rs
 * @brief Runs the findings of a campaign again and says which ones are the same bug.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.7.0
 * @copyright Apache-2.0
 */

//! @brief Runs the findings of a campaign again and says which ones are the same bug.

use std::io;
use std::os::unix::ffi::OsStrExt as _;
use std::path::{self, Path, PathBuf};
use std::slice;
use std::time::Duration;

use serde::Serialize;
use splicefuzz_engine::{Case, Known, Reproduction, Triage, Triaged};
use splicefuzz_exec::{CoverageMode, ExecError, ForkExec, Settings, SpawnError, TargetCommand};
use splicefuzz_monitor::{sarif, triage as json};
use splicefuzz_os::file::check_program;
use splicefuzz_os::reserved::Reserved;
use splicefuzz_store::{
    Findings, FindingsFolder, MAX_ENTRIES, OutputDirectory, ReportDirectory, ReportFile,
    SavedInput, Skipped, StoreError, StoreLimits, reserve,
};
use splicefuzz_triage::{
    Added, Package, SignaturePolicy, TriageLimits, TriageReport, markdown, package_page,
};

use crate::fuzz::MAX_LEN;
use crate::limits::{self, InPlace};
use crate::repro::{LEFT_BEHIND, ReproOptions, ReproReport, Symbolizer, is_near_limit};
use crate::sandbox::{self, Needs, SandboxReport, keep};
use crate::{Error, ReadError, ResourceLimits, target};

pub(crate) mod command;

/// @brief Why an input of `not-reproduced` is not run.
const NOT_AGAIN: &str = "the campaign already ran it in a new process, and it did not fail again";

/// @brief The findings to triage, and how.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TriageOptions {
    /// @brief The target and how it is run. [`ReproOptions::input`] is the output
    /// directory of the campaign, and the rest means the same as for
    /// [`repro`](crate::repro()), with the same defaults.
    ///
    /// The target need not be the one of the campaign. With a sanitizer and debug
    /// information, the same source code gives signatures that say much more.
    pub run: ReproOptions,
    /// @brief How long the target may run with an input that did not end in time. It is
    /// [`ReproOptions::timeout`] if this is `None`.
    pub hang_timeout: Option<Duration>,
    /// @brief How the signatures are made.
    pub policy: SignaturePolicy,
    /// @brief Most inputs, and most groups.
    pub limits: TriageLimits,
    /// @brief The directory for the report. It must not exist, or be empty.
    pub report: Option<PathBuf>,
    /// @brief The directory with the source code, as the compiler saw it. The places of
    /// SARIF are relative to it.
    pub source_root: Option<PathBuf>,
}

impl TriageOptions {
    /// @brief Adds the default options to those of a run.
    ///
    /// @param run The output directory and the target.
    ///
    /// @return The options. Nothing is written with them.
    #[must_use]
    pub fn new(run: ReproOptions) -> Self {
        Self {
            run,
            hang_timeout: None,
            policy: SignaturePolicy::default(),
            limits: TriageLimits::default(),
            report: None,
            source_root: None,
        }
    }
}

/// @brief What is odd about the runs, by how many of them it is true.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Oddities {
    /// @brief Runs whose report names another process than the target.
    pub other_process: usize,
    /// @brief Runs whose standard error has more than one report.
    pub many_reports: usize,
    /// @brief Runs that wrote almost as much as is kept, so the end may be missing.
    pub near_limit: usize,
    /// @brief Runs with a stack that has no names.
    pub without_names: usize,
    /// @brief Runs that left processes that could not be ended.
    pub left_behind: usize,
    /// @brief Runs in which a sanitizer that the file of the target does not show could
    /// not start under the limit on memory.
    pub without_room: usize,
}

/// @brief What came out of the findings of a campaign.
///
/// @example
///
/// ```no_run
/// use splicefuzz::{ReproOptions, TriageOptions, triage};
///
/// let run = ReproOptions::new("out", "./parser-asan");
/// let campaign = triage(&TriageOptions::new(run))?;
/// for group in campaign.report.groups() {
///     println!("{}: {} inputs", group.signature, group.findings.len());
/// }
/// # Ok::<(), splicefuzz::Error>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TriagedCampaign {
    /// @brief The groups and what is in none. In a group, the smallest input comes
    /// first.
    pub report: TriageReport,
    /// @brief The output directory of the campaign.
    ///
    /// @warning Its name can hold anything. Escape it before it is shown.
    pub directory: PathBuf,
    /// @brief Absolute path of the program that was executed.
    ///
    /// @warning Its name can hold anything. Escape it before it is shown.
    pub target: PathBuf,
    /// @brief Where the report was written.
    ///
    /// @warning Its name can hold anything. Escape it before it is shown.
    pub written: Option<PathBuf>,
    /// @brief The directory with the source code, as an absolute path.
    pub source_root: Option<PathBuf>,
    /// @brief Who was asked to turn addresses into names.
    pub symbolizer: Symbolizer,
    /// @brief What is odd about the runs.
    pub oddities: Oddities,
    /// @brief How much the target could use.
    pub limits: ResourceLimits,
    /// @brief Where the target ran.
    pub sandbox: SandboxReport,
}

/// @brief Where the target ran, in the object for programs.
#[derive(Serialize)]
struct Runs {
    /// @brief How much the target could use.
    limits: InPlace,
    /// @brief The sandbox.
    sandbox: sandbox::InPlace,
}

impl TriagedCampaign {
    /// @brief Gives the page for people.
    ///
    /// @return Markdown, in printable ASCII and line feeds.
    #[must_use]
    pub fn markdown(&self) -> String {
        markdown(&self.report)
    }

    /// @brief Writes the object for programs, `splicefuzz.triage/1`.
    ///
    /// @param to Destination.
    ///
    /// @return Nothing.
    ///
    /// @retval `Err(_)` The destination failed.
    pub fn write_json(&self, to: impl io::Write) -> io::Result<()> {
        let runs = Runs {
            limits: (&self.limits).into(),
            sandbox: (&self.sandbox).into(),
        };
        json::write_with(&self.report, runs, to)
    }

    /// @brief Writes the log for code scanning, in SARIF 2.1.0.
    ///
    /// @param to Destination.
    ///
    /// @return Nothing.
    ///
    /// @retval `Err(_)` The destination failed.
    pub fn write_sarif(&self, to: impl io::Write) -> io::Result<()> {
        let root = self.source_root.as_ref();
        sarif::write(
            &self.report,
            root.map(|root| root.as_os_str().as_bytes()),
            to,
        )
    }

    /// @brief Tells whether some input makes the target fail again.
    ///
    /// @return Whether there is a finding.
    #[must_use]
    pub fn has_findings(&self) -> bool {
        self.report.findings() > 0
    }

    /// @brief Counts the runs that did not fail and left a report of a sanitizer.
    ///
    /// @return How many. They do not show that there is no bug.
    #[must_use]
    pub fn contradictory(&self) -> usize {
        let runs = self.report.not_reproduced().iter();
        runs.filter(|run| run.contradictory).count()
    }

    /// @brief Lists what deserves the look of a person.
    ///
    /// @return One sentence for each problem, without any text of the target.
    #[must_use]
    pub fn warnings(&self) -> Vec<String> {
        let odd = self.oddities;
        let no_names = match self.symbolizer {
            Symbolizer::Disabled => "symbolization was turned off",
            Symbolizer::NotFound => "there is no llvm-symbolizer in PATH",
            Symbolizer::Program(_) => "the target may have no symbols",
        };
        let left_out = u64::try_from(self.report.not_run().len()).unwrap_or(u64::MAX);
        let count = |number: usize| u64::try_from(number).unwrap_or(u64::MAX);
        let sentences = [
            (
                count(self.contradictory()),
                "did not fail and left a report of a sanitizer: they do not show that there is no bug"
                    .to_owned(),
            ),
            (
                count(odd.other_process),
                "left a report of another process: a child wrote it, or it is forged".to_owned(),
            ),
            (
                count(odd.many_reports),
                "left more than one report, and only the last one counts".to_owned(),
            ),
            (
                count(odd.near_limit),
                "wrote almost as much as is kept: the end may be missing, and the report with it"
                    .to_owned(),
            ),
            (
                count(odd.without_names),
                format!(
                    "have a stack without names ({no_names}): their signatures are made of \
                     modules and offsets, and change with each build"
                ),
            ),
            (
                count(odd.without_room),
                "did not start: a sanitizer that the file of the target does not show has no room \
                 under the limit on memory. Use `--memory-limit none`"
                    .to_owned(),
            ),
        ];
        let mut found: Vec<String> = sentences
            .into_iter()
            .filter(|(count, _)| *count > 0)
            .map(|(count, what)| format!("runs: {count} {what}"))
            .collect();
        if left_out > 0 {
            found.push(format!(
                "inputs: {left_out} were not run, and the report says why"
            ));
        }
        if self.report.omitted() > 0 {
            found.push(format!(
                "inputs: {} more are over the limit, and were not looked at",
                self.report.omitted()
            ));
        }
        found.extend(limits::about(&self.limits));
        found.extend(self.sandbox.warnings());
        if odd.left_behind > 0 {
            found.push(LEFT_BEHIND.to_owned());
        }
        found
    }

    /// @brief Says what is known about a run, and counts what is odd about it.
    ///
    /// @param input The name of the input.
    ///
    /// @param input_len Its size in bytes.
    ///
    /// @param result The run.
    ///
    /// @param options How the target was run.
    ///
    /// @param executor The executor, after the run and before another one.
    ///
    /// @return The same that [`repro`](crate::repro()) says.
    fn observe(
        &mut self,
        input: &str,
        input_len: usize,
        result: Reproduction,
        options: &ReproOptions,
        executor: &ForkExec,
    ) -> ReproReport {
        let run = ReproReport {
            input: input.into(),
            input_len,
            target: self.target.clone(),
            pid: executor.last_pid(),
            capture_near_limit: is_near_limit(&result.diagnostics, options.capture_capacity),
            symbolizer: self.symbolizer.clone(),
            cleanup_complete: executor.last_sweep().is_some_and(|sweep| sweep.complete),
            limits: self.limits,
            sandbox: self.sandbox.clone(),
            result,
        };
        let odd = &mut self.oddities;
        for (count, is_so) in [
            (
                &mut odd.other_process,
                run.report_pid_matches() == Some(false),
            ),
            (&mut odd.many_reports, run.result.report.reports_seen() > 1),
            (&mut odd.near_limit, run.capture_near_limit),
            (&mut odd.without_names, run.symbolized() == Some(false)),
            (&mut odd.left_behind, !run.cleanup_complete),
            (
                &mut odd.without_room,
                run.limits
                    .hides_sanitizer(&run.result.diagnostics)
                    .is_some(),
            ),
        ] {
            *count = count.saturating_add(usize::from(is_so));
        }
        run
    }

    /// @brief Writes the three forms of the report.
    ///
    /// @param to The directory.
    ///
    /// @return Nothing.
    ///
    /// @retval `Err(Error::Report(_))` One was not written.
    fn write(&self, to: &ReportDirectory) -> Result<(), Error> {
        let mut json = Vec::new();
        self.write_json(&mut json).map_err(Error::Serialize)?;
        let mut sarif = Vec::new();
        self.write_sarif(&mut sarif).map_err(Error::Serialize)?;
        to.write(ReportFile::Markdown, self.markdown().as_bytes())?;
        to.write(ReportFile::Json, &json)?;
        to.write(ReportFile::Sarif, &sarif)?;
        Ok(())
    }
}

impl TriagedCampaign {
    /// @brief Gives the settings of the runs.
    ///
    /// @param run The options of a run.
    ///
    /// @return The settings, without a sandbox yet.
    fn settings(&self, run: &ReproOptions) -> Settings {
        Settings {
            timeout: run.timeout,
            capture_capacity: run.capture_capacity,
            env: run.env.clone(),
            core_dumps: run.core_dumps,
            sanitizers: self.symbolizer.policy(),
            coverage: CoverageMode::Off,
            limits: self.limits,
            sandbox: None,
        }
    }
}

/// @brief The three directories of findings.
struct Listed {
    /// @brief The inputs to run, in order, and what each one is known for.
    cases: Vec<(SavedInput, Known)>,
    /// @brief The names of the others, and the reasons.
    left_out: Vec<(Vec<u8>, String)>,
}

/// @brief Lists what the output directory of a campaign has.
///
/// @param output The directory.
///
/// @return The crashes first and then the hangs, and in each one the smallest input
/// first. So the first input of a group is the best example.
///
/// @retval `Err(_)` A directory cannot be listed, or has too many entries.
fn list(output: &OutputDirectory) -> Result<Listed, StoreError> {
    let mut cases = Vec::new();
    let mut left_out = Vec::new();
    for (folder, known) in [
        (FindingsFolder::Crashes, Some(Known::Crash)),
        (FindingsFolder::Hangs, Some(Known::Hang)),
        (FindingsFolder::NotReproduced, None),
    ] {
        let Findings { inputs, skipped } = output.findings(folder, MAX_ENTRIES)?;
        for Skipped { name, reason } in skipped {
            let name = [folder.name().as_bytes(), b"/", name.as_bytes()].concat();
            left_out.push((name, reason.to_string()));
        }
        for (input, _) in inputs {
            match known {
                Some(known) => cases.push((input, known)),
                None => left_out.push((input.to_string().into(), NOT_AGAIN.to_owned())),
            }
        }
    }
    Ok(Listed { cases, left_out })
}

/// @brief Runs each finding of a campaign again, in a new process, and puts the ones with
/// the same signature in a group.
///
/// Each input is run once. One that does not do again what it is known for, a crash or a
/// hang, is listed with how it ended. The signal may be another one, because a sanitizer
/// ends the target with its own. The inputs of `not-reproduced` are listed and not run.
///
/// Everything that can be refused is refused before the first run. The example of a group
/// is written when the group is found, and the report at the end.
///
/// @param options The findings, the target and what to write.
///
/// @return The groups, and what is in none.
///
/// @retval `Err(Error::MaxLen { .. })` The maximum length is over [`MAX_LEN`].
///
/// @retval `Err(Error::HangTimeout { .. })` The deadline of a hang is shorter than the
/// other one.
///
/// @retval `Err(Error::Placeholder(_))` An argument has `@@` and something else.
///
/// @retval `Err(Error::TargetNotFound(_))` The program is not in `PATH`.
///
/// @retval `Err(Error::NotSaved(_))` The directory is not the output of a campaign, or
/// cannot be listed.
///
/// @retval `Err(Error::Output(_))` The directory for the report has something in it, or
/// cannot be created.
///
/// @retval `Err(Error::Execution(_))` The target could not be run.
///
/// @retval `Err(Error::Report(_))` A part of the report was not written.
///
/// @warning Without the sandbox of the options, or where the system allows none, the
/// target can do whatever this process can. In it, it can still read every file that
/// this process can read and that is not hidden.
pub fn triage(options: &TriageOptions) -> Result<TriagedCampaign, Error> {
    let run = &options.run;
    let max_input_len = u32::try_from(run.max_len)
        .ok()
        .filter(|length| *length <= MAX_LEN)
        .ok_or(Error::MaxLen { maximum: MAX_LEN })?;
    let hang_timeout = options.hang_timeout.unwrap_or(run.timeout);
    if hang_timeout < run.timeout {
        return Err(Error::HangTimeout {
            timeout: run.timeout,
        });
    }
    let kept = options.report.iter().chain([&run.input]);
    run.sandbox.keep_from(kept)?;
    let command = find_command(run)?;
    let output = open_output(&run.input, max_input_len)?;
    let Listed { cases, left_out } = list(&output).map_err(Error::NotSaved)?;
    let root = options.source_root.as_ref();
    let symbolizer = Symbolizer::choose(run.symbolize);
    let mut confined = run.sandbox.resolve()?;
    // What the target writes there would be read as a finding of the campaign.
    confined.hide(&run.input)?;
    let mut confined = confined.about(&command.args, Some(&symbolizer));
    let reserved = options.report.as_deref().map(reserve).transpose();
    let reserved = reserved.map_err(Error::Output)?.flatten();
    if let Some(report) = &options.report {
        confined.hide(report)?;
    }
    let mut campaign = TriagedCampaign {
        report: TriageReport::new(b"", options.policy, options.limits),
        directory: run.input.clone(),
        target: command.program.clone(),
        written: options.report.clone(),
        source_root: root.map(|root| path::absolute(root).unwrap_or_else(|_| root.clone())),
        symbolizer,
        oddities: Oddities::default(),
        limits: run.limits.resolve(&command.program),
        sandbox: confined.report.clone(),
    };
    let mut settings = campaign.settings(run);
    confined.enclose(Needs {
        program: &command.program,
        plans: ForkExec::plans(&command, &settings)?,
        // The findings are read one after the other, between the runs.
        reads: slice::from_ref(&run.input),
        writes: options.report.as_deref(),
        reserved: reserved.as_ref(),
    })?;
    settings.sandbox = confined.sandbox;
    campaign.sandbox = confined.report;
    let mut executor = ForkExec::new(command, settings)?;
    let written = options.report.as_deref();
    let written = written.map(|path| create_report(path, reserved.as_ref()));
    let written = written.transpose()?;

    let name = campaign.target.as_os_str().as_bytes();
    let mut triage = Triage::new(name, options.policy, options.limits);
    let mut bytes = Vec::new();
    for (input, known) in cases {
        let name = input.to_string();
        match output.input(input, &mut bytes) {
            Ok(()) => {}
            Err(StoreError::Read { source, .. }) => {
                triage.leave_out(name.as_bytes(), &unreadable(&source));
                continue;
            }
            Err(error) => return Err(Error::NotSaved(error)),
        }
        let case = Case {
            name: name.as_bytes(),
            input: &bytes,
            known,
            deadline: match known {
                Known::Crash => run.timeout,
                Known::Hang => hang_timeout,
            },
        };
        let Some(Triaged { run: result, added }) = triage.run(&mut executor, &case)? else {
            continue;
        };
        let observed = campaign.observe(&name, bytes.len(), result, run, &executor);
        if let (Added::NewGroup, Some(to), Some(group)) =
            (added, &written, triage.report().newest())
        {
            let package = Package {
                version: concat!("splicefuzz ", env!("CARGO_PKG_VERSION")),
                command: &command::repro(run, &campaign.target, case.deadline),
                policy: options.policy,
                verdict: observed.result.verdict,
                input_len: bytes.len(),
                remarks: &observed.warnings(),
            };
            let page = package_page(group, &package);
            to.package(&group.id, &bytes, &observed.result.diagnostics, &page)?;
        }
    }
    for (name, reason) in &left_out {
        triage.leave_out(name, reason);
    }
    campaign.report = triage.into_report();
    if let Some(to) = &written {
        campaign.write(to)?;
    }
    Ok(campaign)
}

/// @brief Creates the directory for the report.
///
/// @param path The directory.
///
/// @param reserved It, if this command created it.
///
/// @return The directory, which stays.
///
/// @retval `Err(Error::Output(_))` It cannot be used.
fn create_report(path: &Path, reserved: Option<&Reserved>) -> Result<ReportDirectory, Error> {
    let directory = ReportDirectory::create(path).map_err(Error::Output)?;
    keep(reserved, path)?;
    Ok(directory)
}

/// @brief Opens the output directory of a campaign.
///
/// @param path The directory.
///
/// @param max_input_len Largest input that is read.
///
/// @return The directory.
///
/// @retval `Err(_)` It is not the output of a campaign.
fn open_output(path: &Path, max_input_len: u32) -> Result<OutputDirectory, Error> {
    let limits = StoreLimits {
        max_input_len,
        ..StoreLimits::default()
    };
    OutputDirectory::open(path, limits).map_err(Error::NotSaved)
}

/// @brief Finds the target.
///
/// @param run The options of a run.
///
/// @return The program and its arguments.
///
/// @retval `Err(_)` An argument is not valid, or the program is not there or cannot be
/// executed. It is found out now, so that no directory is created for it.
fn find_command(run: &ReproOptions) -> Result<TargetCommand, Error> {
    let command = TargetCommand {
        args: target::arguments(&run.args)?,
        program: target::resolve(&run.target)?,
    };
    check_program(&command.program).map_err(|source| ExecError::Start {
        program: command.program.clone(),
        source: SpawnError::Execute(source),
    })?;
    Ok(command)
}

/// @brief Says why a file was not read.
///
/// @param error The error.
///
/// @return The reason, with the one of the system if it has one.
fn unreadable(error: &ReadError) -> String {
    match std::error::Error::source(error) {
        Some(source) => format!("{error}: {source}"),
        None => error.to_string(),
    }
}
