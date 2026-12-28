/*
 * @file support.rs
 * @brief Starts shell scripts as targets.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

//! @brief Starts shell scripts as targets.

use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use splicefuzz_os::memfd::CappedCapture;
use splicefuzz_os::spawn::{CoreDumps, Launch, Limits, Supervisor};

/// @brief Longer than any script needs, also on a loaded machine.
pub const LONG: Duration = Duration::from_secs(60);

/// @brief Lets one test at a time have orphans.
///
/// A sweep kills the orphans of every target of the process. Tests that count
/// them cannot share the process, which they do under `cargo test`.
///
/// @return The guard. The next test waits until it is dropped.
pub fn alone() -> MutexGuard<'static, ()> {
    static ALONE: Mutex<()> = Mutex::new(());
    ALONE.lock().unwrap_or_else(PoisonError::into_inner)
}

/// @brief Describes a shell script whose standard error goes to a capture.
///
/// @param text The script.
///
/// @param capture Receives the standard error.
///
/// @return What to start. A test can change it.
pub fn script(text: &str, capture: &CappedCapture) -> Launch {
    Launch {
        program: "/bin/sh".into(),
        args: vec!["-c".into(), text.into()],
        env: vec![("PATH".into(), "/usr/bin:/bin".into())],
        stdin: None,
        stdout: None,
        stderr: capture.writer().unwrap(),
        inherit: Vec::new(),
        core_dumps: CoreDumps::Suppress,
        limits: Limits::default(),
    }
}

/// @brief Gives a supervisor.
///
/// @return The supervisor.
pub fn supervisor() -> Supervisor {
    Supervisor::install().unwrap()
}

/// @brief Reads a capture as text.
///
/// @param capture The capture.
///
/// @return What was written to it.
pub fn text(capture: &CappedCapture) -> String {
    String::from_utf8(capture.contents().unwrap()).unwrap()
}
