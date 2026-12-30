/*
 * @file template.rs
 * @brief A start that is decided, and lacks only its descriptors.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.8.0
 * @copyright Apache-2.0
 */

//! @brief A start that is decided, and lacks only its descriptors.
//!
//! The order is a sealed memory file, which nobody can change, and the same one is used
//! for each start. So whoever has a template can start this target, with these arguments,
//! this environment, this sandbox and these limits, and nothing else.

use std::ffi::OsString;
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd as _, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};

use super::launcher::{TMPDIR, read_order};
use super::scratch::Scratch;
use super::{Confinement, ENTRY, FIRST_INHERITED, Hiding, Order, Sandbox, environment};
use crate::memfd::SealedInput;
use crate::spawn::{CoreDumps, Launch, Limits, Plan, Running, SpawnError, Supervisor, Word};

/// @brief What an argument of the launcher says if there is nothing to say.
pub(crate) const NONE: &str = "-";

/// @brief The target gets a standard input.
const STDIN: u8 = 1 << 0;
/// @brief It gets a standard output.
const STDOUT: u8 = 1 << 1;
/// @brief It gets a temporary directory of the host.
const SCRATCH: u8 = 1 << 2;
/// @brief It may leave a core dump.
const CORE_DUMPS: u8 = 1 << 3;

/// @brief Which descriptors a start takes, and what whoever starts the launcher does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Shape {
    /// @brief A sum of the constants above.
    flags: u8,
    /// @brief How many descriptors the target inherits.
    inherit: u8,
}

impl Shape {
    /// @brief Tells whether it has a flag.
    ///
    /// @param flag One of the constants.
    ///
    /// @return Whether it has it.
    const fn has(self, flag: u8) -> bool {
        self.flags & flag != 0
    }

    /// @brief Counts the descriptors of a start.
    ///
    /// @return How many there are, with the standard error and the connection.
    pub(crate) fn descriptors(self) -> usize {
        let standard = usize::from(self.has(STDIN)) + usize::from(self.has(STDOUT));
        2 + standard + usize::from(self.inherit)
    }

    /// @brief Writes it as a number.
    ///
    /// @return The number.
    pub(crate) const fn number(self) -> u16 {
        u16::from_le_bytes([self.inherit, self.flags])
    }

    /// @brief Reads it from a number.
    ///
    /// @param number The number.
    ///
    /// @return It, or `None` if no shape has this number.
    pub(crate) const fn from_number(number: u16) -> Option<Self> {
        let [inherit, flags] = number.to_le_bytes();
        if flags > (STDIN | STDOUT | SCRATCH | CORE_DUMPS) {
            return None;
        }
        Some(Self { flags, inherit })
    }
}

/// @brief A start that is decided.
#[derive(Debug)]
pub(crate) struct Template {
    /// @brief The sealed order, open to read.
    order: OwnedFd,
    /// @brief What it takes.
    shape: Shape,
}

impl Template {
    /// @brief Decides a start.
    ///
    /// @param sandbox Where the target runs.
    ///
    /// @param plan What to start.
    ///
    /// @return The start.
    ///
    /// @retval `Err(_)` The program is not there, a string has a zero byte, or a word
    /// names a descriptor that is not in the plan.
    pub(crate) fn new(sandbox: &Sandbox, plan: &Plan) -> Result<Self, SpawnError> {
        let resolved = plan.program.canonicalize().map_err(SpawnError::Execute)?;
        let invalid = || SpawnError::Process(io::ErrorKind::InvalidInput.into());
        let inherit = u8::try_from(plan.inherit).map_err(|_| invalid())?;
        let number = |place: usize| {
            let place = i32::try_from(place).ok().filter(|_| place < plan.inherit)?;
            FIRST_INHERITED.checked_add(place)
        };
        let written = |word: &Word| word.written(number).ok_or_else(invalid);
        let args: Vec<OsString> = plan.args.iter().map(written).collect::<Result<_, _>>()?;
        let mut env = Vec::new();
        for (name, value) in &plan.env {
            env.push((name.clone(), written(value)?));
        }
        let scratch = sandbox.hiding() == Some(Hiding::Landlock);
        // With one of the host, only the launcher knows its name.
        if let Some(directory) = sandbox.temporary().first()
            && !scratch
            && env.iter().all(|(name, _)| name != TMPDIR)
        {
            env.push((TMPDIR.into(), directory.into()));
        }
        let texts = args.iter().chain(env.iter().flat_map(|(a, b)| [a, b]));
        if texts.into_iter().any(|text| text.as_bytes().contains(&0)) {
            return Err(SpawnError::ZeroByte);
        }
        let order = Order {
            sandbox: sandbox.clone(),
            scratch: None,
            directory: std::env::current_dir().ok(),
            program: plan.program.clone(),
            resolved,
            args,
            env,
            inherit: plan.inherit,
            core_dumps: plan.core_dumps,
            limits: plan.limits,
        };
        let order = SealedInput::new(&order.encode())
            .and_then(|order| order.reader())
            .map_err(SpawnError::Process)?;
        let flags = [
            (plan.stdin, STDIN),
            (plan.stdout, STDOUT),
            (scratch, SCRATCH),
            (plan.core_dumps == CoreDumps::Allow, CORE_DUMPS),
        ];
        let flags = flags.into_iter().filter(|(set, _)| *set);
        let flags = flags.fold(0, |all, (_, flag)| all | flag);
        Ok(Self {
            order,
            shape: Shape { flags, inherit },
        })
    }

    /// @brief Puts one together again in another process.
    ///
    /// @param order The order.
    ///
    /// @param shape What it takes.
    ///
    /// @return The start.
    pub(crate) fn from_parts(order: OwnedFd, shape: Shape) -> Self {
        Self { order, shape }
    }

    /// @brief Gives its parts, for another process.
    ///
    /// @return The order, and what it takes.
    pub(crate) fn into_parts(self) -> (OwnedFd, Shape) {
        (self.order, self.shape)
    }

    /// @brief Says where its target runs.
    ///
    /// @return The sandbox, or `None` if the order is none.
    pub(crate) fn sandbox(&self) -> Option<Sandbox> {
        let order = File::from(self.order.try_clone().ok()?);
        read_order(&order).ok().map(|order| order.sandbox)
    }

    /// @brief Says what it takes.
    ///
    /// @return The shape.
    pub(crate) fn shape(&self) -> Shape {
        self.shape
    }

    /// @brief Starts the launcher.
    ///
    /// @param launcher The program of the launcher.
    ///
    /// @param temporary Where the temporary directory of the target is created, if it
    /// gets one of the host.
    ///
    /// @param descriptors The standard error, the end of the launcher of a
    /// [`Link`](super::Link), the standard input and the standard output if it gets them,
    /// and the ones that it inherits.
    ///
    /// @param rules Rules of Landlock with what is the same in every start, if somebody
    /// has them. Without them the launcher makes its own.
    ///
    /// @return The launcher. Whether the target starts is what it says over the
    /// connection.
    ///
    /// @retval `Err(_)` There is no launcher.
    ///
    /// @pre There are as many descriptors as [`Shape::descriptors`] says.
    pub(crate) fn start(
        &self,
        launcher: &Path,
        temporary: &Path,
        descriptors: Vec<OwnedFd>,
        rules: Option<OwnedFd>,
    ) -> Result<Running, SpawnError> {
        let invalid = || SpawnError::Process(io::ErrorKind::InvalidInput.into());
        if descriptors.len() != self.shape.descriptors() {
            return Err(invalid());
        }
        let mut descriptors = descriptors.into_iter();
        let stderr = descriptors.next().ok_or_else(invalid)?;
        let link = descriptors.next().ok_or_else(invalid)?;
        let stdin = descriptors
            .by_ref()
            .take(self.shape.has(STDIN).into())
            .next();
        let stdout = descriptors
            .by_ref()
            .take(self.shape.has(STDOUT).into())
            .next();
        let order = self.order.try_clone().map_err(SpawnError::Process)?;
        let scratch = if self.shape.has(SCRATCH) {
            let created = Scratch::create(temporary);
            Some(created.map_err(|source| SpawnError::Confine {
                step: Confinement::Scratch,
                path: Some(temporary.to_owned()),
                source,
            })?)
        } else {
            None
        };
        let directory = scratch.as_ref().map(|scratch| scratch.path().to_owned());
        let has_rules = rules.is_some();
        let own = [order, link].into_iter().chain(rules);
        let inherit: Vec<OwnedFd> = own.chain(descriptors).collect();
        let mut args: Vec<Word> = vec![ENTRY.into()];
        let mut numbers = inherit.iter().map(|own| own.as_raw_fd().to_string().into());
        args.extend(numbers.by_ref().take(2));
        args.push(directory.unwrap_or_else(|| PathBuf::from(NONE)).into());
        if !has_rules {
            args.push(NONE.into());
        }
        args.extend(numbers);
        let started = Supervisor::start(Launch {
            program: launcher.to_owned(),
            args,
            env: environment(),
            stdin,
            stdout,
            stderr,
            inherit,
            core_dumps: if self.shape.has(CORE_DUMPS) {
                CoreDumps::Allow
            } else {
                CoreDumps::Suppress
            },
            // They are in the order. The launcher itself needs its memory.
            limits: Limits::default(),
        });
        match started {
            Ok(running) => Ok(running.with_scratch(scratch)),
            Err(error) => {
                // Nobody has written in it, and nobody may sweep after this.
                if let Some(scratch) = scratch {
                    scratch.remove();
                }
                Err(match error {
                    SpawnError::Execute(source) => SpawnError::Launcher(source),
                    other => other,
                })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_shape_survives_the_trip_through_one_number() {
        let mut seen = 0;
        for number in 0..=u16::MAX {
            let Some(shape) = Shape::from_number(number) else {
                continue;
            };
            assert_eq!(shape.number(), number);
            seen += 1;
        }
        // Four flags and one byte.
        assert_eq!(seen, 16 * 256);
        let shape = Shape {
            flags: STDIN | SCRATCH,
            inherit: 5,
        };
        assert_eq!(Shape::from_number(shape.number()), Some(shape));
        assert_eq!(shape.descriptors(), 8);
    }
}
