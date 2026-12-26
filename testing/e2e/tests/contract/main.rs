/*
 * @file main.rs
 * @brief The battery on the executor that starts a process for each input.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

//! @brief The battery on the executor that starts a process for each input.
//!
//! The deliberately wrong executor with processes is in `leaky_executor`. It is
//! another program because the sweep of this executor would kill its processes.

use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use splicefuzz_contract::{Limits, Processes, Program, Subject, check};
use splicefuzz_e2e::program;
use splicefuzz_exec::{Arg, ExecError, ForkExec, Settings, TargetCommand};

/// @brief How many subjects there were in this process.
static COUNT: AtomicU32 = AtomicU32::new(0);

/// @brief Creates executors of the target of the contract.
struct Forked {
    /// @brief The start of its clock.
    start: Instant,
    /// @brief The argument that its processes have.
    mark: String,
    /// @brief The arguments after the mark.
    args: Vec<Arg>,
}

impl Forked {
    /// @brief Creates a subject with a mark of its own.
    ///
    /// @param args The arguments of the target after the mark.
    ///
    /// @return The subject.
    fn new(args: Vec<Arg>) -> Self {
        let number = COUNT.fetch_add(1, Ordering::Relaxed);
        Self {
            start: Instant::now(),
            mark: format!("contract-{}-{number}", std::process::id()),
            args,
        }
    }
}

impl Subject for Forked {
    type Executor = ForkExec;

    /// @brief Creates an executor. The target does not start yet.
    ///
    /// @param wanted What it runs.
    ///
    /// @param deadline How long an execution may take.
    ///
    /// @return The executor.
    ///
    /// @retval `Err(_)` This process cannot supervise others.
    fn executor(&self, wanted: Program, deadline: Duration) -> Result<ForkExec, ExecError> {
        let name = match wanted {
            Program::Contract => "contract",
            Program::Missing => "missing",
        };
        let mut args = vec![Arg::Literal(self.mark.clone().into())];
        args.extend_from_slice(&self.args);
        let command = TargetCommand {
            program: program(name),
            args,
        };
        let settings = Settings {
            timeout: deadline,
            capture_capacity: self.limits().diagnostics as u64,
            ..Settings::default()
        };
        ForkExec::new(command, settings)
    }

    /// @brief Gives the limits.
    ///
    /// @return The longest input of a campaign by default, because this executor
    /// has no limit, and the size of the capture.
    fn limits(&self) -> Limits {
        Limits {
            input: 1 << 20,
            diagnostics: 1 << 16,
        }
    }

    /// @brief Tells how its processes are marked.
    ///
    /// @return The mark.
    fn processes(&self) -> Processes {
        Processes::Marked(self.mark.clone())
    }

    /// @brief Reads the clock.
    ///
    /// @return The time since the subject was created.
    fn now(&self) -> Duration {
        self.start.elapsed()
    }
}

/// @brief Runs the battery, which has to run every case that is not about
/// coverage.
///
/// @param args The arguments of the target after the mark.
fn keeps_the_contract(args: Vec<Arg>) {
    let report = check(&Forked::new(args));
    println!("{report}");
    report.assert_kept();
    assert_eq!(report.ran(), 38);
    assert_eq!(report.skipped(), ["forgets the counts", "repeats an input"]);
}

#[test]
fn a_process_for_each_input_keeps_the_contract_with_standard_input() {
    keeps_the_contract(Vec::new());
}

#[test]
fn a_process_for_each_input_keeps_the_contract_with_a_path() {
    keeps_the_contract(vec![Arg::InputPath]);
}
