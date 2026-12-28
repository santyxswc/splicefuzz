/*
 * @file coverage.rs
 * @brief The fuzzer's side of the coverage region.
 * @author Santiago Caicedo
 * @date 2026-12-26
 * @since 0.3.0
 * @copyright Apache-2.0
 */

//! @brief The fuzzer's side of the coverage region.
//!
//! `docs/protocol.md` describes the region. The target can write anything in it
//! at any moment, so what is read here is a copy, and nothing in it can be more
//! than a lie about the coverage of the target itself (ADR 0009).

use std::io;
use std::time::Duration;

use splicefuzz_core::coverage::{Raw, Trace};
use splicefuzz_core::{Resource, Signal, Verdict};
use splicefuzz_os::shared::SharedRegion;
use splicefuzz_proto::layout::{MAP_FIELDS_LEN, MAP_HEADER_LEN, map_len};
use splicefuzz_proto::{MapHeader, ProtoError, decode_greeting};
use thiserror::Error;

/// @brief Whether an executor asks the target what an input reaches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CoverageMode {
    /// @brief No. The target does not have to be instrumented.
    #[default]
    Off,
    /// @brief Yes. The target has to be built with `splicefuzz cc`.
    Guards {
        /// @brief Most guards that it may have. The executor reserves one byte
        /// for each guard that the target announces, and reads all of them
        /// after each execution.
        maximum: u32,
    },
}

/// @brief Why the answer of a target to a greeting is not usable.
///
/// None of these is a verdict: no input was run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum GreetingError {
    /// @brief It ended by itself and no runtime announced itself.
    #[error(
        "it was not built with `splicefuzz cc`, or it ended before it could say so (its exit code \
         was {exit_code})"
    )]
    NotInstrumented {
        /// @brief How it ended. A target without instrumentation has run its
        /// `main` on an empty input.
        exit_code: u8,
    },
    /// @brief It was still running at the deadline.
    #[error(
        "it did not answer in {} ms: it may not be built with `splicefuzz cc`, or the constructors \
         of its libraries may be slow",
        .0.as_millis()
    )]
    TimedOut(Duration),
    /// @brief A signal ended it.
    #[error(
        "signal {} ended it before it could answer: it may not be built with `splicefuzz cc`, or a \
         constructor of its libraries fails",
        .0.number()
    )]
    Killed(Signal),
    /// @brief A sanitizer in it could not reserve its memory under the limit of this
    /// many bytes. The program has none of the names that would have told it.
    #[error(
        "it has a sanitizer, which cannot start with a limit of {} MiB on memory, and the file does \
         not show it: use `--memory-limit none`",
        .0.div_ceil(1 << 20)
    )]
    NoAddressSpace(u64),
    /// @brief The kernel ended it because it used too much.
    #[error("it went over {} before it could answer", described(*.0))]
    LimitReached(Resource),
    /// @brief It answered, and the answer is refused: it has no guards, or too
    /// many, or another version of the layout, or it makes no sense.
    #[error(transparent)]
    Answer(ProtoError),
}

/// @brief Names a limit.
///
/// @param resource What it is about.
///
/// @return A few words.
const fn described(resource: Resource) -> &'static str {
    match resource {
        Resource::FileSize => "the limit on the size of a file",
    }
}

/// @brief What is known about the guards of a target.
///
/// The target said it, so it can be false. It decides nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TargetGuards {
    /// @brief How many it announced. Each one has a position in the map.
    pub guards: u32,
    /// @brief Most guards that an execution had in modules that were loaded after
    /// the start. They share position 0.
    pub late_guards: u32,
    /// @brief Whether some execution loaded an instrumented module late.
    pub late_module: bool,
    /// @brief Whether some execution had guards that did not fit in the map,
    /// because there were more than in the greeting or in too many modules. They
    /// share position 0.
    pub unplaced: bool,
    /// @brief Whether it says that it was built with the comparison log.
    pub has_log: bool,
}

impl TargetGuards {
    /// @brief Describes a target that has only said how many guards it has.
    ///
    /// @param guards The number.
    ///
    /// @return What is known.
    pub(crate) const fn announced(guards: u32) -> Self {
        Self {
            guards,
            late_guards: 0,
            late_module: false,
            unplaced: false,
            has_log: false,
        }
    }

    /// @brief Joins what was seen of the same target in two places.
    ///
    /// @param other What was seen in the other one.
    ///
    /// @return All of it.
    pub(crate) fn joined(self, other: Self) -> Self {
        Self {
            guards: self.guards,
            late_guards: self.late_guards.max(other.late_guards),
            late_module: self.late_module || other.late_module,
            unplaced: self.unplaced || other.unplaced,
            has_log: self.has_log || other.has_log,
        }
    }
}

/// @brief The region of the executions of a target, and what it said about its
/// guards.
#[derive(Debug)]
pub(crate) struct CoverageMap {
    /// @brief The region. It has a position for each guard.
    region: SharedRegion,
    /// @brief How many positions it has.
    positions: usize,
    /// @brief Whether a process that has the region may still be alive.
    shared: bool,
    /// @brief What the target said.
    guards: TargetGuards,
}

impl CoverageMap {
    /// @brief Creates the region of a target.
    ///
    /// @param guards What it announced.
    ///
    /// @return The region, full of zeros.
    ///
    /// @retval `Err(_)` There is no memory for it.
    pub(crate) fn new(guards: TargetGuards) -> io::Result<Self> {
        let len = map_len(guards.guards).ok_or(io::ErrorKind::OutOfMemory)?;
        let region = SharedRegion::new(len)?;
        Ok(Self {
            positions: len.saturating_sub(MAP_HEADER_LEN),
            region,
            shared: false,
            guards,
        })
    }

    /// @brief Gives the number of positions.
    ///
    /// @return One more than there are guards.
    pub(crate) fn positions(&self) -> usize {
        self.positions
    }

    /// @brief Tells what the target said about its guards.
    ///
    /// @return All that is known until now.
    pub(crate) fn guards(&self) -> TargetGuards {
        self.guards
    }

    /// @brief Leaves the region as an execution has to find it.
    ///
    /// The counts are zeros since [`CoverageMap::collect`] took them. If a process
    /// of an earlier execution may be alive, it keeps the old region and the next
    /// execution gets a new one, so that it cannot count there.
    ///
    /// @return The region.
    ///
    /// @retval `Err(_)` There is no memory for a new one.
    pub(crate) fn prepare(&mut self) -> io::Result<&SharedRegion> {
        if self.shared {
            self.region = SharedRegion::new(self.region.len())?;
            self.shared = false;
        }
        self.region
            .clear(0, MAP_HEADER_LEN)
            .map_err(io::Error::other)?;
        Ok(&self.region)
    }

    /// @brief Takes what an execution left in the region.
    ///
    /// The counts are taken whatever the header says. A header that makes no
    /// sense is ignored: the target can only lie about its own coverage.
    ///
    /// @param\[out\] trace Receives the counts. It has the length of the map.
    ///
    /// @param quiet Whether every process that had the region has ended.
    ///
    /// @return Nothing.
    ///
    /// @retval `Err(_)` The trace is longer than the map.
    pub(crate) fn collect(&mut self, trace: &mut Trace<Raw>, quiet: bool) -> io::Result<()> {
        self.shared = !quiet;
        let mut fields = [0; MAP_FIELDS_LEN];
        self.region
            .copy(0, &mut fields)
            .and_then(|()| self.region.take(MAP_HEADER_LEN, trace.counts_mut()))
            .map_err(io::Error::other)?;
        if let Ok(header) = MapHeader::decode(&fields) {
            let known = &mut self.guards;
            known.late_guards = known.late_guards.max(header.late_guards);
            known.late_module |= header.flags.has_late_module();
            known.unplaced |= header.flags.lacks_room() || header.flags.exceeds_modules();
        }
        Ok(())
    }

    /// @brief Leaves the counts at zero, for a target that goes on with the same
    /// region.
    ///
    /// @return Nothing.
    ///
    /// @retval `Err(_)` Never: the range is the one of the map.
    pub(crate) fn discard(&mut self) -> io::Result<()> {
        self.region
            .clear(MAP_HEADER_LEN, self.positions)
            .map_err(io::Error::other)
    }
}

/// @brief Judges a greeting.
///
/// @param verdict How the target ended.
///
/// @param region The region that it got.
///
/// @param maximum Most guards that are accepted.
///
/// @param timeout The deadline that it had.
///
/// @return How many guards the target has, and whether it has the comparison log.
///
/// @retval `Err(_)` The answer is not usable, whatever the region says if the
/// target did not end by itself.
pub(crate) fn judge(
    verdict: Verdict,
    region: &SharedRegion,
    maximum: u32,
    timeout: Duration,
) -> Result<TargetGuards, GreetingError> {
    let exit_code = match verdict {
        Verdict::Completed { exit_code } => exit_code,
        Verdict::Crashed { signal } => return Err(GreetingError::Killed(signal)),
        Verdict::TimedOut => return Err(GreetingError::TimedOut(timeout)),
        Verdict::LimitReached { resource } => return Err(GreetingError::LimitReached(resource)),
    };
    let copy = copy_of(region);
    decode_greeting(&copy, maximum)
        .and_then(|guards| {
            let flags = MapHeader::decode(&copy)?.flags;
            Ok(TargetGuards {
                has_log: flags.has_log(),
                ..TargetGuards::announced(guards)
            })
        })
        .map_err(|error| match error {
            ProtoError::NoMagic => GreetingError::NotInstrumented { exit_code },
            error => GreetingError::Answer(error),
        })
}

/// @brief Copies a whole region.
///
/// @param region The region.
///
/// @return A private copy of what was in it.
pub(crate) fn copy_of(region: &SharedRegion) -> Vec<u8> {
    let mut bytes = vec![0; region.len()];
    // The range is the whole region, so it is never outside. If it were, the
    // zeros would be refused by every decoder.
    let _ = region.copy(0, &mut bytes);
    bytes
}

#[cfg(test)]
mod tests {
    use std::fs::File;
    use std::os::unix::fs::FileExt as _;

    use super::*;

    /// @brief Writes in a region like a process that has its descriptor.
    fn write(file: &File, at: usize, bytes: &[u8]) {
        file.write_all_at(bytes, at as u64).unwrap();
    }

    /// @brief Takes the counts of an execution.
    fn collect(map: &mut CoverageMap, quiet: bool) -> Vec<u8> {
        let mut trace = Trace::new();
        trace.reset(map.positions());
        map.collect(&mut trace, quiet).unwrap();
        trace.counts().to_vec()
    }

    #[test]
    fn what_two_executors_saw_is_joined() {
        let quiet = TargetGuards::announced(9);
        let late = TargetGuards {
            late_guards: 4,
            late_module: true,
            ..quiet
        };
        let full = TargetGuards {
            unplaced: true,
            ..quiet
        };
        assert_eq!(quiet.joined(quiet), quiet);
        assert_eq!(quiet.joined(late), late);
        assert_eq!(late.joined(quiet), late);
        let both = TargetGuards {
            unplaced: true,
            ..late
        };
        assert_eq!(late.joined(full), both);
        assert_eq!(full.joined(late), both);
    }

    #[test]
    fn a_process_that_was_not_ended_keeps_the_old_region() {
        let mut map = CoverageMap::new(TargetGuards::announced(3)).unwrap();
        let first = File::from(map.prepare().unwrap().descriptor().unwrap());
        write(&first, MAP_HEADER_LEN + 2, &[7]);
        assert_eq!(collect(&mut map, true), [0, 0, 7, 0]);
        // It is the same memory, and the counts are gone.
        map.prepare().unwrap();
        write(&first, MAP_HEADER_LEN, &[1]);
        assert_eq!(collect(&mut map, false), [1, 0, 0, 0]);
        // Now somebody may still have it, and what they write goes nowhere.
        map.prepare().unwrap();
        write(&first, MAP_HEADER_LEN, &[1]);
        assert_eq!(collect(&mut map, true), [0; 4]);
    }

    #[test]
    fn the_header_of_an_execution_is_gone_in_the_next_one() {
        let mut map = CoverageMap::new(TargetGuards::announced(3)).unwrap();
        let region = File::from(map.prepare().unwrap().descriptor().unwrap());
        write(&region, 0, &[0xff; MAP_HEADER_LEN]);
        collect(&mut map, true);
        let copy = copy_of(map.prepare().unwrap());
        assert_eq!(copy, vec![0; MAP_HEADER_LEN + 4]);
    }
}
