/*
 * @file parameters.rs
 * @brief Writes down what decides a campaign.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

//! @brief Writes down what decides a campaign.
//!
//! The text has nothing that differs between two campaigns that repeat each
//! other: no time, no process number, and not the path of the output directory.

use std::ffi::OsStr;
use std::fmt::Write as _;
use std::os::unix::ffi::OsStrExt as _;

use splicefuzz_core::Escaped;
use splicefuzz_core::dictionary::Dictionary;
use splicefuzz_core::mutation::CarriedBytes;
use splicefuzz_engine::{Budget, CampaignConfig, Deadline};
use splicefuzz_exec::{CoverageMode, Layer, ResourceLimits};
use splicefuzz_monitor::json::{self, Mutating, Scheduling, microseconds};
use splicefuzz_mutators::HavocConfig;

use super::{ExecutorKind, FuzzOptions};
use crate::limits::{LimitOptions, memory_kind};
use crate::sandbox::{SandboxReport, layer_name};
use crate::target::escaped_path;

/// @brief Writes the text of `splicefuzz/parameters`.
///
/// @param options What the user asked for.
///
/// @param config What the engine is told.
///
/// @param havoc The bounds of the mutator.
///
/// @param words The words of the dictionaries.
///
/// @param executor The executor that was chosen.
///
/// @param limits How much the target may use.
///
/// @param sandbox Where it runs.
///
/// @return One line for each fact: a word, a space, and the value up to the end
/// of the line. What the user gave is escaped. The words come last, each one as a
/// line of a dictionary without its name.
pub fn describe(
    options: &FuzzOptions,
    config: &CampaignConfig,
    havoc: &HavocConfig,
    words: &Dictionary,
    executor: ExecutorKind,
    limits: &ResourceLimits,
    sandbox: &SandboxReport,
) -> String {
    let executions = match config.budget {
        Budget::Executions(u64::MAX) | Budget::Duration(_) => "none".to_owned(),
        Budget::Executions(executions) => executions.to_string(),
    };
    let max_edges = match options.coverage {
        CoverageMode::Off => "none".to_owned(),
        CoverageMode::Guards { maximum } => maximum.to_string(),
    };
    let scheduling = Scheduling::from(config);
    let mutating = Mutating::from(config);
    let switch = |on: bool| if on { "on" } else { "off" }.to_owned();
    let or_none = |number: Option<u32>| number.map_or_else(|| "none".to_owned(), |n| n.to_string());
    let mut text = String::from("splicefuzz-parameters 1\n");
    let mut line = |name: &str, value: String| {
        // Writing to a string does not fail.
        let _ = writeln!(text, "{name} {value}");
    };
    line("version", env!("CARGO_PKG_VERSION").to_owned());
    line("seed", config.seed.to_string());
    line("deterministic", switch(options.deterministic));
    line("max-len", havoc.max_len.to_string());
    line("max-block", havoc.max_block.to_string());
    line("max-stack", havoc.max_stack.to_string());
    line("max-findings", config.max_findings_per_kind.to_string());
    line("coverage", coverage(options.coverage).to_owned());
    line("max-edges", max_edges);
    line("buckets", json::buckets(config.buckets).to_owned());
    line("calibration-runs", config.calibration_runs.to_string());
    line("schedule", scheduling.schedule.to_owned());
    line("favored", switch(scheduling.favored));
    line("cost", scheduling.cost.unwrap_or("none").to_owned());
    line("trim-executions", or_none(scheduling.trim_executions));
    line("block-sizes", mutating.block_sizes.to_owned());
    line("splice", switch(mutating.splice));
    line("walk-inputs", or_none(mutating.walk_inputs));
    line("dictionary-tokens", words.tokens().len().to_string());
    line("comparisons", switch(mutating.comparisons));
    line("auto-dictionary", switch(mutating.auto_dictionary));
    line("budget-executions", executions);
    line("executor", executor.name().to_owned());
    let iterations = options.iterations_of(executor);
    line("iterations", or_none(iterations.map(Into::into)));
    // The deadline that the seeds give is another one each time. The log has it.
    line(
        "timeout-us",
        match config.deadline {
            Deadline::Fixed => microseconds(options.first_timeout()).to_string(),
            Deadline::Calibrated(_) => "calibrated".to_owned(),
        },
    );
    line(
        "hang-timeout-us",
        options.hang_timeout.map_or_else(
            || "default".to_owned(),
            |time| microseconds(time).to_string(),
        ),
    );
    // What is in place, which a sanitizer or a lower limit of this process can change.
    let in_place = LimitOptions::from(limits);
    let bytes = |most: Option<u64>| most.map_or_else(|| "none".to_owned(), |n| n.to_string());
    line("file-size-limit", bytes(in_place.file_size));
    line("memory-limit", bytes(in_place.memory));
    line("memory-limit-kind", memory_kind(limits.memory).to_owned());
    line("oom-is-bug", switch(in_place.oom_is_bug));
    for (name, value) in confinement(options, sandbox) {
        line(name, value);
    }
    target(options, &mut text);
    for word in words.tokens() {
        // Writing to a string does not fail.
        let _ = writeln!(text, "token {}", quoted(word));
    }
    text
}

/// @brief Names what is looked at.
///
/// @param mode The coverage.
///
/// @return `blind` or `edges`.
pub const fn coverage(mode: CoverageMode) -> &'static str {
    match mode {
        CoverageMode::Off => "blind",
        CoverageMode::Guards { .. } => "edges",
    }
}

/// @brief Writes down what is run.
///
/// @param options The options.
///
/// @param\[in,out\] text Receives a line for the program, for each argument and for each
/// variable.
pub fn target(options: &FuzzOptions, text: &mut String) {
    let escaped = |text: &OsStr| Escaped::new(text.as_bytes()).to_string();
    // Writing to a string does not fail.
    let _ = writeln!(text, "target {}", escaped(&options.target));
    for argument in &options.args {
        let _ = writeln!(text, "argument {}", escaped(argument));
    }
    for (name, value) in &options.env {
        let _ = writeln!(text, "env {}={}", escaped(name), escaped(value));
    }
}

/// @brief Writes down where the target runs.
///
/// @param options The options.
///
/// @param sandbox What is in place.
///
/// @return The words and the values of the lines. The output directory, which is hidden
/// too, is in none.
fn confinement(options: &FuzzOptions, sandbox: &SandboxReport) -> Vec<(&'static str, String)> {
    let layers = sandbox
        .layers
        .iter()
        .filter(|(layer, _)| sandbox.has(*layer));
    let layers: Vec<_> = layers.map(|(layer, _)| layer_name(*layer)).collect();
    if layers.is_empty() {
        return vec![("sandbox", "none".to_owned())];
    }
    let number = |most: Option<u64>| most.map_or_else(|| "none".to_owned(), |n| n.to_string());
    let (size, processes) = (
        Some(options.sandbox.temporary_size),
        options.sandbox.processes,
    );
    let restart = options.sandbox_restart.map(|inputs| inputs.get().into());
    let mut lines = vec![
        ("sandbox", layers.join(",")),
        (
            "sandbox-tmp-size",
            number(size.filter(|_| sandbox.has(Layer::Mount))),
        ),
        (
            "process-limit",
            number(processes.filter(|_| sandbox.has(Layer::Processes))),
        ),
        ("sandbox-restart", number(restart)),
    ];
    let paths = [
        ("sandbox-hide", &options.sandbox.hide),
        ("sandbox-show", &options.sandbox.show),
        ("sandbox-write", &options.sandbox.write),
    ];
    for (name, paths) in paths {
        let escaped = paths.iter().map(|path| (name, escaped_path(path)));
        lines.extend(escaped);
    }
    lines
}

/// @brief Writes the text of `splicefuzz/auto-dictionary`.
///
/// @param words What the target gave.
///
/// @return A dictionary that `-x` takes, in which nothing is more than a word.
pub fn dictionary(words: &[CarriedBytes]) -> String {
    let mut text =
        String::from("# What the target compared its input with. The target chose it.\n");
    for word in words {
        text.push_str(&quoted(word));
        text.push('\n');
    }
    text
}

/// @brief Writes a word as a line of a dictionary has it.
///
/// @param word The word.
///
/// @return It between quotes, in printable ASCII.
fn quoted(word: &CarriedBytes) -> String {
    // A quote is the only other thing that a dictionary has to escape.
    let word = Escaped::new(word.as_slice()).to_string();
    format!("\"{}\"", word.replace('"', "\\\""))
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use splicefuzz_core::coverage::Buckets;
    use splicefuzz_core::dictionary::{DictionaryLimits, parse};
    use splicefuzz_engine::{BlockSizes, Mutations, Schedule};
    use splicefuzz_exec::MemoryLimit;

    use super::*;

    /// @brief Describes a target without a sandbox.
    fn no_sandbox() -> SandboxReport {
        crate::SandboxOptions::default().resolve().unwrap().report
    }

    #[test]
    fn every_parameter_has_a_line_and_none_can_add_another() {
        let mut options = FuzzOptions::new("seeds", "out", "a\nseed 9");
        options.args = vec!["@@".into(), "\x1b[31m\\".into(), "".into()];
        options.env = vec![("A".into(), "b=\r\u{202e}".into())];
        options.max_len = 64;
        options.buckets = Buckets::V5;
        options.timeout = Some(Duration::from_millis(1500));
        options.hang_timeout = Some(Duration::from_secs(9));
        options.budget = Some(Budget::Executions(2000));
        let havoc = HavocConfig {
            max_len: 64,
            ..HavocConfig::default()
        };
        let describe = |options: &FuzzOptions, executor| {
            let nothing = Dictionary::new(Vec::new());
            let config = options.config(7).unwrap();
            let limits = ResourceLimits {
                file_size: Some(1 << 30),
                memory: MemoryLimit::Allocation(2048),
                ..ResourceLimits::default()
            };
            super::describe(
                options,
                &config,
                &havoc,
                &nothing,
                executor,
                &limits,
                &no_sandbox(),
            )
        };
        let text = describe(&options, ExecutorKind::Persistent);
        let version = env!("CARGO_PKG_VERSION");
        assert_eq!(
            text,
            format!(
                "splicefuzz-parameters 1\nversion {version}\nseed 7\ndeterministic off\nmax-len 64\nmax-block 4096\n\
                 max-stack 64\nmax-findings 8\n\
                 coverage edges\nmax-edges 1048576\nbuckets v5\ncalibration-runs 5\n\
                 schedule explore\nfavored on\ncost time\ntrim-executions none\n\
                 block-sizes small\nsplice on\nwalk-inputs none\ndictionary-tokens 0\n\
                 comparisons off\nauto-dictionary off\n\
                 budget-executions 2000\nexecutor persistent\niterations 1000\n\
                 timeout-us 1500000\nhang-timeout-us 9000000\n\
                 file-size-limit 1073741824\nmemory-limit 2147483648\n\
                 memory-limit-kind single_allocation\noom-is-bug off\nsandbox none\n\
                 target a\\x0aseed 9\nargument @@\nargument \\x1b[31m\\\\\nargument \n\
                 env A=b=\\x0d\\xe2\\x80\\xae\n"
            )
        );
        for budget in [None, Some(Budget::Duration(Duration::from_secs(1)))] {
            options.budget = budget;
            let text = describe(&options, ExecutorKind::Forkserver);
            assert!(text.contains("\nbudget-executions none\n"), "{text}");
            assert!(
                text.contains("\nexecutor forkserver\niterations none\n"),
                "{text}"
            );
        }
        options.timeout = None;
        options.hang_timeout = None;
        let text = describe(&options, ExecutorKind::ForkExec);
        assert!(
            text.contains("\ntimeout-us calibrated\nhang-timeout-us default\n"),
            "{text}"
        );
        options.budget = Some(Budget::Executions(1));
        options.deterministic = true;
        let text = describe(&options, ExecutorKind::ForkExec);
        assert!(text.contains("\ntimeout-us 1000000\n"), "{text}");
        options.coverage = CoverageMode::Off;
        let text = describe(&options, ExecutorKind::ForkExec);
        assert!(
            text.contains("\ncoverage blind\nmax-edges none\n"),
            "{text}"
        );
        // Without coverage there is nothing to choose by.
        let uniform = "\nschedule uniform\nfavored off\ncost none\ntrim-executions none\n\
                       block-sizes small\nsplice off\nwalk-inputs none\ndictionary-tokens 0\n\
                       comparisons off\nauto-dictionary off\n";
        assert!(text.contains(uniform), "{text}");
        options.coverage = CoverageMode::Guards { maximum: 1 };
        options.schedule = Schedule::Fast;
        options.favored = false;
        options.trim = true;
        options.mutations = Mutations {
            blocks: BlockSizes::Even,
            splice: false,
            walk: Some(Mutations::WALK_INPUTS),
            tokens: 9,
            comparisons: false,
            auto_dictionary: true,
        };
        let text = describe(&options, ExecutorKind::ForkExec);
        let fast = "\nschedule fast\nfavored off\ncost work\ntrim-executions 512\n\
                    block-sizes even\nsplice off\nwalk-inputs 65536\ndictionary-tokens 0\n\
                    comparisons off\nauto-dictionary on\n";
        assert!(text.contains(fast), "{text}");
    }

    #[test]
    fn the_words_can_be_read_back_as_a_dictionary() {
        let options = FuzzOptions::new("seeds", "out", "a");
        let all: Vec<u8> = (0..=255).collect();
        let words = [&b"a\nseed 9"[..], b"\"", b"\\", b"\\\"\\x41", b" ", &all];
        let words = Dictionary::new(words.into_iter().filter_map(CarriedBytes::new).collect());
        let text = super::describe(
            &options,
            &options.config(7).unwrap(),
            &HavocConfig::default(),
            &words,
            ExecutorKind::ForkExec,
            &ResourceLimits::default(),
            &no_sandbox(),
        );
        assert!(
            text.contains("\nfile-size-limit none\nmemory-limit none\nmemory-limit-kind none\n")
        );
        assert!(text.contains("\ndictionary-tokens 6\n"), "{text}");
        let lines = text.lines().filter_map(|line| line.strip_prefix("token "));
        let lines: Vec<_> = lines.collect();
        assert_eq!(lines.len(), 6);
        let limits = DictionaryLimits {
            max_token_len: 256,
            ..DictionaryLimits::default()
        };
        let again = parse(lines.join("\n").as_bytes(), 0, &limits).unwrap();
        assert_eq!(again, words);

        // So can the ones of the target, in a file of their own.
        let text = super::dictionary(words.tokens());
        assert_eq!(text.lines().count(), 7);
        assert_eq!(parse(text.as_bytes(), 0, &limits).unwrap(), words);
    }
}
