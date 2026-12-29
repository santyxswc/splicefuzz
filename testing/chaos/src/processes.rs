/*
 * @file processes.rs
 * @brief Finds the processes of a campaign, and kills one.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.8.0
 * @copyright Apache-2.0
 */

//! @brief Finds the processes of a campaign, and kills one.

use std::fs;
use std::process::{Command, Stdio};

/// @brief A process, and not another one that gets its number later.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Process {
    /// @brief Its number.
    pub pid: u32,
    /// @brief When it started, as `/proc` says it.
    start: String,
}

impl Process {
    /// @brief Looks at a process.
    ///
    /// @param pid Its number.
    ///
    /// @return It, or `None` if there is none or it has ended.
    fn new(pid: u32) -> Option<Self> {
        let text = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        // The name can have spaces and parentheses. The last one ends it.
        let (_, rest) = text.rsplit_once(')')?;
        let fields: Vec<&str> = rest.split_whitespace().collect();
        let is_over = matches!(fields.first(), Some(&("Z" | "X")));
        let start = (*fields.get(19)?).to_owned();
        (!is_over).then_some(Self { pid, start })
    }

    /// @brief Tells whether it still runs.
    ///
    /// @return Whether it does. One that has ended and was not waited for does not.
    #[must_use]
    pub fn is_alive(&self) -> bool {
        Self::new(self.pid).as_ref() == Some(self)
    }
}

/// @brief Lists the children of a process.
///
/// @param parent The process. It has one thread that starts others.
///
/// @return Their numbers.
fn children(parent: u32) -> Vec<u32> {
    let text = fs::read_to_string(format!("/proc/{parent}/task/{parent}/children"));
    let text = text.unwrap_or_default();
    let numbers = text.split_whitespace();
    numbers.filter_map(|pid| pid.parse().ok()).collect()
}

/// @brief Lists a process and all that came from it.
///
/// @param top The process.
///
/// @return Those that run.
#[must_use]
pub fn family(top: u32) -> Vec<Process> {
    let mut found = Vec::new();
    let mut left = vec![top];
    while let Some(pid) = left.pop() {
        left.extend(children(pid));
        found.extend(Process::new(pid));
    }
    found
}

/// @brief Tells whether a process has an argument.
///
/// @param pid The process.
///
/// @param argument The argument. The name of the program is not looked at.
///
/// @return Whether it does.
pub(crate) fn has_argument(pid: u32, argument: &str) -> bool {
    let arguments = fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
    let mut arguments = arguments.split(|byte| *byte == 0);
    arguments.nth(1) == Some(argument.as_bytes())
}

/// @brief Finds the process that starts the target for a fuzzer.
///
/// @param fuzzer The fuzzer.
///
/// @return Its auxiliary process, or `None` if it has none yet.
#[must_use]
pub fn starter(fuzzer: u32) -> Option<u32> {
    let mut children = children(fuzzer).into_iter();
    children.find(|pid| has_argument(*pid, "__splicefuzz-auxiliary"))
}

/// @brief Sends SIGKILL to a process. It can have ended before.
///
/// @param pid The process.
pub fn kill(pid: u32) {
    // The shell has `kill` built in, so no package is needed for it.
    let status = Command::new("sh")
        .args(["-c", "kill -s KILL \"$1\"", "sh", &pid.to_string()])
        .stderr(Stdio::null())
        .status();
    let _ = status.expect("there is a shell");
}
