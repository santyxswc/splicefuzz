/*
 * @file main.rs
 * @brief An executor that leaves processes behind, which the battery has to notice.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

//! @brief An executor that leaves processes behind, which the battery has to notice.
//!
//! It is [`ForkExec`] except for targets that leave a child and do not crash.
//! Those it runs with the standard library, as a first version of an executor
//! would: at the deadline it kills the target, and it does not know about
//! descendants. The ones that crash go through [`ForkExec`] too, because it
//! keeps the host from storing a core dump.
//!
//! This test is alone in its program because the sweep of another [`ForkExec`]
//! would kill the processes that are left.

use std::fs::{self, File};
use std::io;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use splicefuzz_contract::{Breach, Limits, Point, Processes, Program, Subject, check, marked};
use splicefuzz_core::Verdict;
use splicefuzz_core::coverage::{Raw, Trace};
use splicefuzz_e2e::program;
use splicefuzz_engine::{Execution, Executor};
use splicefuzz_exec::{Arg, ExecError, ForkExec, Settings, Step, TargetCommand};

/// @brief The executor.
struct Leaky {
    /// @brief The one that is right.
    right: ForkExec,
    /// @brief The argument that its processes have.
    mark: String,
    /// @brief How long an execution may take.
    deadline: Duration,
    /// @brief What the last execution wrote, if it was a wrong one.
    diagnostics: Option<Vec<u8>>,
}

impl Leaky {
    /// @brief Runs the target and ends only the process that it started.
    ///
    /// @param input The input.
    ///
    /// @return The execution, and what the target wrote.
    ///
    /// @retval `Err(_)` It could not be run, or it was ended by a signal.
    fn leak(&self, input: &[u8]) -> io::Result<(Execution, Vec<u8>)> {
        let file = |name| std::env::temp_dir().join(format!("{}-{name}", self.mark));
        let (stdin, stderr) = (file("input"), file("stderr"));
        fs::write(&stdin, input)?;

        let start = Instant::now();
        let mut target = Command::new(program("contract"))
            .arg(&self.mark)
            .stdin(File::open(&stdin)?)
            .stdout(Stdio::null())
            .stderr(File::create(&stderr)?)
            .spawn()?;
        let verdict = loop {
            if let Some(status) = target.try_wait()? {
                let code = status.code().and_then(|code| u8::try_from(code).ok());
                let exit_code = code.ok_or(io::ErrorKind::InvalidData)?;
                break Verdict::Completed { exit_code };
            }
            if start.elapsed() >= self.deadline {
                target.kill()?;
                target.wait()?;
                break Verdict::TimedOut;
            }
            std::thread::sleep(Duration::from_millis(1));
        };
        let elapsed = start.elapsed();

        let diagnostics = fs::read(&stderr)?;
        fs::remove_file(stdin)?;
        fs::remove_file(stderr)?;
        Ok((Execution::firm(verdict, elapsed), diagnostics))
    }
}

impl Executor for Leaky {
    type Error = ExecError;

    /// @brief Tells that there is no coverage.
    ///
    /// @return Zero.
    fn map_len(&self) -> usize {
        self.right.map_len()
    }

    /// @brief Runs the target, and leaves its child if it has one and does not
    /// crash.
    ///
    /// @param input The input.
    ///
    /// @param\[out\] trace Left without positions.
    ///
    /// @return The execution.
    ///
    /// @retval `Err(_)` It could not be run.
    fn run(&mut self, input: &[u8], trace: &mut Trace<Raw>) -> Result<Execution, ExecError> {
        trace.reset(0);
        self.diagnostics = None;
        if !matches!(input, [b'D', _, b'e' | b'h']) {
            return self.right.run(input, trace);
        }
        let (execution, diagnostics) = self.leak(input).map_err(|source| ExecError::System {
            step: Step::Wait,
            source,
        })?;
        self.diagnostics = Some(diagnostics);
        Ok(execution)
    }

    /// @brief Gives what the target wrote.
    ///
    /// @return The bytes.
    fn diagnostics(&self) -> &[u8] {
        self.diagnostics
            .as_deref()
            .unwrap_or_else(|| self.right.diagnostics())
    }
}

impl Drop for Leaky {
    /// @brief Ends what it left, after the battery has seen it, so that the next
    /// case starts without it and the test leaves nothing on the machine.
    fn drop(&mut self) {
        loop {
            let left = marked(&self.mark);
            if left.is_empty() {
                return;
            }
            let _ = Command::new("/bin/bash")
                .args(["-c", "kill -9 \"$@\" 2>/dev/null", "kill"])
                .args(left.iter().map(u32::to_string))
                .status();
            std::thread::sleep(Duration::from_millis(1));
        }
    }
}

/// @brief Creates leaky executors.
struct Leaks {
    /// @brief The start of its clock.
    start: Instant,
    /// @brief The argument that its processes have.
    mark: String,
}

impl Subject for Leaks {
    type Executor = Leaky;

    /// @brief Creates an executor.
    ///
    /// @param wanted What it runs.
    ///
    /// @param deadline How long an execution may take.
    ///
    /// @return The executor.
    ///
    /// @retval `Err(_)` This process cannot supervise others.
    fn executor(&self, wanted: Program, deadline: Duration) -> Result<Leaky, ExecError> {
        let name = match wanted {
            Program::Contract => "contract",
            Program::Missing => "missing",
        };
        let command = TargetCommand {
            program: program(name),
            args: vec![Arg::Literal(self.mark.clone().into())],
        };
        let settings = Settings {
            timeout: deadline,
            capture_capacity: self.limits().diagnostics as u64,
            ..Settings::default()
        };
        Ok(Leaky {
            right: ForkExec::new(command, settings)?,
            mark: self.mark.clone(),
            deadline,
            diagnostics: None,
        })
    }

    /// @brief Gives the limits.
    ///
    /// @return They are those of the other subjects.
    fn limits(&self) -> Limits {
        Limits {
            input: 1 << 20,
            diagnostics: 1 << 16,
            file_size: None,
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

#[test]
fn processes_that_are_left_behind() {
    let subject = Leaks {
        start: Instant::now(),
        mark: format!("leaky-{}", std::process::id()),
    };
    let report = check(&subject);
    println!("{report}");
    let broken = report.broken();
    let names: Vec<(Point, &str)> = broken
        .iter()
        .map(|(point, name, _)| (*point, *name))
        .collect();
    assert_eq!(
        names,
        [
            "leaves a child and exits",
            "leaves a child and hangs",
            "leaves a child in its own session and exits",
            "leaves a child in its own session and hangs",
        ]
        .map(|name| (Point::Cleanup, name)),
        "\n{report}"
    );
    for (_, _, breach) in broken {
        assert!(matches!(breach, Breach::Alive(pids) if pids.len() == 1));
    }
    assert_eq!(report.ran(), 39);
    assert_eq!(marked(&subject.mark), [0; 0]);
}
