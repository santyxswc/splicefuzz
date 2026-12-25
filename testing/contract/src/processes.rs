/*
 * @file processes.rs
 * @brief Finds the processes of a target.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

//! @brief Finds the processes of a target.

use std::fs;

/// @brief Finds the processes that have a mark.
///
/// A mark is found in descendants that nobody announced, and does not depend on
/// a PID, which can belong to another process by the time it is looked for.
///
/// @param mark The text. It is a whole argument of the process.
///
/// @return Their PIDs. A process that has ended and was not reaped has no
/// arguments, and is not one of them.
///
/// # Panics
///
/// `/proc` cannot be listed. An empty list would say that nothing is left.
#[must_use]
pub fn marked(mark: &str) -> Vec<u32> {
    fs::read_dir("/proc")
        .expect("the processes of a target are looked for in /proc")
        .filter_map(|entry| entry.ok()?.file_name().to_str()?.parse().ok())
        .filter(|pid: &u32| {
            // It can end between the list and this.
            fs::read(format!("/proc/{pid}/cmdline")).is_ok_and(|arguments| {
                arguments
                    .split(|byte| *byte == 0)
                    .any(|argument| argument == mark.as_bytes())
            })
        })
        .collect()
}
