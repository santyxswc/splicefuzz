/*
 * @file runner.rs
 * @brief Runs a target once, from a process that a test can prepare or kill.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

//! @brief Runs a target once, from a process that a test can prepare or kill.
//!
//! Usage: `runner [landlock] TIMEOUT_MS PROGRAM [ARGUMENT...]`. With the word, the
//! target has only that layer of the sandbox. The standard error is what the target
//! wrote, and then a line with the verdict or the error.
//!
//! It is also the launcher of the tests that have a sandbox and are not about the
//! command line.

use std::env;
use std::error::Error;
use std::io::{self, Write as _};
use std::process::ExitCode;
use std::time::Duration;

use splicefuzz_core::coverage::Trace;
use splicefuzz_engine::Executor as _;
use splicefuzz_exec::{Arg, ForkExec, Layer, Layers, Sandbox, Settings, TargetCommand};

fn main() -> ExitCode {
    splicefuzz_exec::enter_launcher(env::args_os());
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            let mut message = format!("error: {error}");
            let mut cause = error.source();
            while let Some(error) = cause {
                message = format!("{message}: {error}");
                cause = error.source();
            }
            eprintln!("{message}");
            ExitCode::from(2)
        }
    }
}

/// @brief Runs the target of the command line.
///
/// @return Nothing. The result is printed.
///
/// @retval `Err(_)` The arguments are wrong or the target could not be run.
fn run() -> Result<(), Box<dyn Error>> {
    let mut arguments = env::args_os().skip(1).peekable();
    let sandbox = arguments.next_if(|word| word == "landlock").map(|_| {
        let layers = Layers::default().with(Layer::Landlock);
        Sandbox::new("/proc/self/exe".into(), layers, 1 << 20, None)
    });
    let timeout = arguments
        .next()
        .and_then(|text| text.into_string().ok())
        .ok_or("usage: runner [landlock] TIMEOUT_MS PROGRAM [ARGUMENT...]")?;
    let command = TargetCommand {
        program: arguments.next().ok_or("no program")?.into(),
        args: arguments.map(Arg::Literal).collect(),
    };
    let settings = Settings {
        timeout: Duration::from_millis(timeout.parse()?),
        sandbox,
        ..Settings::default()
    };
    let mut executor = ForkExec::new(command, settings)?;
    let execution = executor.run(b"", &mut Trace::new())?;
    let mut stderr = io::stderr().lock();
    stderr.write_all(executor.diagnostics())?;
    writeln!(stderr, "{:?}", execution.verdict)?;
    Ok(())
}
