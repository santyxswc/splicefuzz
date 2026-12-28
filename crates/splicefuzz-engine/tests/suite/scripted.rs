/*
 * @file scripted.rs
 * @brief A target without a process, which does what its input says.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.7.0
 * @copyright Apache-2.0
 */

//! @brief A target without a process, which does what its input says.

use std::fmt;
use std::time::Duration;

use splicefuzz_core::coverage::{Raw, Trace};
use splicefuzz_core::{Resource, Signal, Verdict};
use splicefuzz_engine::{Execution, Executor};

/// @brief How many positions the target has.
pub const POSITIONS: usize = 256;

/// @brief A target that visits the position of each byte of its input. The first of these
/// bytes decides how it ends:
///
/// * `!`: a report about the function with the name of the next byte, and SIGABRT.
/// * `$`: SIGSEGV. `?`: it hangs. `#`: it cannot be run.
/// * `~`: a report, and it completes.
/// * `^`: it goes over the limit on the size of a file.
/// * `%`: SIGSEGV in every run but the second one.
/// * `&`: it visits the last position only in odd runs.
#[derive(Default)]
pub struct Scripted {
    /// @brief How often it was run.
    pub runs: u64,
    /// @brief The deadline of each run.
    pub deadlines: Vec<Duration>,
    /// @brief The one of the next runs.
    pub deadline: Duration,
    /// @brief The inputs, in order.
    pub inputs: Vec<Vec<u8>>,
    /// @brief What it wrote in the last run.
    pub diagnostics: Vec<u8>,
}

/// @brief Writes a report.
///
/// @param function The function.
///
/// @return The report.
fn report(function: u8) -> String {
    let function = char::from(function);
    format!(
        "==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x9000 at pc 0x1 bp 0x1 \
         sp 0x1\nWRITE of size 4 at 0x9000 thread T0\n    #0 0x1 in {function} /src/a.c:4:8\n"
    )
}

impl Executor for Scripted {
    type Error = fmt::Error;

    fn map_len(&self) -> usize {
        POSITIONS
    }

    fn run(&mut self, input: &[u8], trace: &mut Trace<Raw>) -> Result<Execution, fmt::Error> {
        self.runs += 1;
        self.deadlines.push(self.deadline);
        self.inputs.push(input.to_vec());
        self.diagnostics.clear();
        trace.reset(POSITIONS);
        for byte in input {
            let count = &mut trace.counts_mut()[usize::from(*byte)];
            *count = count.saturating_add(1);
        }
        let crashed = |signal| Verdict::Crashed {
            signal: Signal::new(signal).unwrap(),
        };
        let mut verdict = Verdict::Completed { exit_code: 0 };
        let at = input.iter().position(|byte| b"!$?#~%&^".contains(byte));
        if let Some(at) = at {
            match input[at] {
                b'!' => {
                    let function = input.get(at + 1).copied().unwrap_or(b'_');
                    self.diagnostics.extend(report(function).bytes());
                    verdict = crashed(6);
                }
                b'$' => verdict = crashed(11),
                b'?' => verdict = Verdict::TimedOut,
                b'^' => {
                    let resource = Resource::FileSize;
                    verdict = Verdict::LimitReached { resource };
                }
                b'~' => self.diagnostics.extend(report(b'q').bytes()),
                b'%' if self.runs != 2 => verdict = crashed(11),
                b'&' if self.runs % 2 == 1 => trace.counts_mut()[POSITIONS - 1] = 1,
                b'#' => return Err(fmt::Error),
                _ => {}
            }
        }
        Ok(Execution::firm(verdict, Duration::ZERO))
    }

    fn diagnostics(&self) -> &[u8] {
        &self.diagnostics
    }

    fn set_timeout(&mut self, timeout: Duration) {
        self.deadline = timeout;
    }
}
