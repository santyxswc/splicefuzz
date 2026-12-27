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
use splicefuzz_engine::{Budget, CampaignConfig};
use splicefuzz_exec::CoverageMode;
use splicefuzz_monitor::json::{self, microseconds};
use splicefuzz_mutators::HavocConfig;

use super::FuzzOptions;

/// @brief Writes the text of `splicefuzz/parameters`.
///
/// @param options What the user asked for.
///
/// @param config What the engine is told.
///
/// @param havoc The bounds of the mutator.
///
/// @return One line for each fact: a word, a space, and the value up to the end
/// of the line. What the user gave is escaped.
pub fn describe(options: &FuzzOptions, config: &CampaignConfig, havoc: &HavocConfig) -> String {
    let escaped = |text: &OsStr| Escaped::new(text.as_bytes()).to_string();
    let executions = match config.budget {
        Budget::Executions(u64::MAX) | Budget::Duration(_) => "none".to_owned(),
        Budget::Executions(executions) => executions.to_string(),
    };
    let (coverage, max_edges) = match options.coverage {
        CoverageMode::Off => ("blind", "none".to_owned()),
        CoverageMode::Guards { maximum } => ("edges", maximum.to_string()),
    };
    let mut text = String::from("splicefuzz-parameters 1\n");
    let mut line = |name: &str, value: String| {
        // Writing to a string does not fail.
        let _ = writeln!(text, "{name} {value}");
    };
    line("version", env!("CARGO_PKG_VERSION").to_owned());
    line("seed", config.seed.to_string());
    line("max-len", havoc.max_len.to_string());
    line("max-block", havoc.max_block.to_string());
    line("max-stack", havoc.max_stack.to_string());
    line("max-findings", config.max_findings_per_kind.to_string());
    line("coverage", coverage.to_owned());
    line("max-edges", max_edges);
    line("buckets", json::buckets(config.buckets).to_owned());
    line("calibration-runs", config.calibration_runs.to_string());
    line("budget-executions", executions);
    line("timeout-us", microseconds(options.timeout).to_string());
    line("target", escaped(&options.target));
    for argument in &options.args {
        line("argument", escaped(argument));
    }
    for (name, value) in &options.env {
        line("env", format!("{}={}", escaped(name), escaped(value)));
    }
    text
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use splicefuzz_core::coverage::Buckets;

    use super::*;

    #[test]
    fn every_parameter_has_a_line_and_none_can_add_another() {
        let mut options = FuzzOptions::new("seeds", "out", "a\nseed 9");
        options.args = vec!["@@".into(), "\x1b[31m\\".into(), "".into()];
        options.env = vec![("A".into(), "b=\r\u{202e}".into())];
        options.max_len = 64;
        options.buckets = Buckets::V5;
        options.timeout = Duration::from_millis(1500);
        options.budget = Some(Budget::Executions(2000));
        let havoc = HavocConfig {
            max_len: 64,
            ..HavocConfig::default()
        };
        let text = describe(&options, &options.config(7).unwrap(), &havoc);
        let version = env!("CARGO_PKG_VERSION");
        assert_eq!(
            text,
            format!(
                "splicefuzz-parameters 1\nversion {version}\nseed 7\nmax-len 64\nmax-block 4096\n\
                 max-stack 64\nmax-findings 8\n\
                 coverage edges\nmax-edges 1048576\nbuckets v5\ncalibration-runs 5\n\
                 budget-executions 2000\ntimeout-us 1500000\ntarget a\\x0aseed 9\nargument @@\nargument \\x1b[31m\\\\\nargument \n\
                 env A=b=\\x0d\\xe2\\x80\\xae\n"
            )
        );
        for budget in [None, Some(Budget::Duration(Duration::from_secs(1)))] {
            options.budget = budget;
            let text = describe(&options, &options.config(7).unwrap(), &havoc);
            assert!(text.contains("\nbudget-executions none\n"), "{text}");
        }
        options.coverage = CoverageMode::Off;
        let text = describe(&options, &options.config(7).unwrap(), &havoc);
        assert!(
            text.contains("\ncoverage blind\nmax-edges none\n"),
            "{text}"
        );
    }
}
