/*
 * @file engine.rs
 * @brief Takes from the fuzzer itself what a command does not need.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.8.0
 * @copyright Apache-2.0
 */

//! @brief Takes from the fuzzer itself what a command does not need.
//!
//! The engine reads what a hostile target writes. An error in it would give whoever finds
//! the error all that the user can do. So a command first opens and reads what it needs,
//! then creates an [`Auxiliary`] process that can start the target and nothing else, and
//! then confines itself. Only after that a target runs for the first time.

use std::io;
use std::path::{Path, PathBuf};

use serde::Serialize;
use splicefuzz_exec::{Auxiliary, ExecError, Landlock, Layer, Plan};
use splicefuzz_os::reserved::Reserved;
use splicefuzz_os::sandbox::{self, Confinement};
use splicefuzz_store::{DirectoryError, Operation, StoreError};

use super::{Confined, LandlockInPlace, LayerState, SandboxMode, denied};
use crate::Error;
use crate::target::escaped_path;

/// @brief What a command needs after it has confined itself.
#[derive(Debug)]
pub(crate) struct Needs<'a> {
    /// @brief The program, for the errors.
    pub(crate) program: &'a Path,
    /// @brief Every start of it.
    pub(crate) plans: Vec<Plan>,
    /// @brief The directories that it reads.
    pub(crate) reads: &'a [PathBuf],
    /// @brief The directory that it writes and reads.
    pub(crate) writes: Option<&'a Path>,
    /// @brief What it created for its result. It is a directory in `writes`, or a file that
    /// it has open.
    pub(crate) reserved: Option<&'a Reserved>,
}

impl<'a> Needs<'a> {
    /// @brief Describes a command that reads and writes no file any more.
    ///
    /// @param program The program.
    ///
    /// @param plans Every start of it.
    ///
    /// @return The description.
    pub(crate) const fn nothing(program: &'a Path, plans: Vec<Plan>) -> Self {
        Self {
            program,
            plans,
            reads: &[],
            writes: None,
            reserved: None,
        }
    }
}

/// @brief What the process that reads what a target writes could still do itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineReport {
    /// @brief Whether it was confined, or why not. [`LayerState::Off`] if nobody asked for
    /// it.
    pub state: LayerState,
    /// @brief The Landlock that denied it the rest. `None` if it was not confined.
    pub landlock: Option<Landlock>,
    /// @brief Where it could read files.
    ///
    /// @warning A name can hold anything. Escape it before it is shown.
    pub readable: Vec<PathBuf>,
    /// @brief Where it could write files. A file in it was opened before, and is the only
    /// one that it could write.
    ///
    /// @warning As for `readable`.
    pub writable: Vec<PathBuf>,
}

impl EngineReport {
    /// @brief Describes a process that is not confined.
    ///
    /// @param state Why.
    ///
    /// @return The description.
    pub(super) const fn not_confined(state: LayerState) -> Self {
        Self {
            state,
            landlock: None,
            readable: Vec::new(),
            writable: Vec::new(),
        }
    }

    /// @brief Says what it could do.
    ///
    /// @return A part of the line about the sandbox, in printable ASCII. `None` if nobody
    /// asked for it.
    pub(super) fn summary(&self) -> Option<String> {
        let landlock = match (&self.state, self.landlock) {
            (LayerState::Off, _) => return None,
            (LayerState::Missing(reason), _) => {
                return Some(format!("the engine is not confined: {reason}"));
            }
            (LayerState::InPlace, landlock) => landlock?,
        };
        let only = |paths: &[PathBuf]| match paths {
            [] => "nothing".to_owned(),
            paths => {
                let paths: Vec<_> = paths.iter().map(|path| escaped_path(path)).collect();
                format!("only {}", paths.join(", "))
            }
        };
        Some(format!(
            "the engine writes {}, reads {}, executes nothing, and is denied by Landlock (ABI {}): \
             {}",
            only(&self.writable),
            only(&self.readable),
            landlock.version(),
            denied(landlock)
        ))
    }
}

/// @brief Says that an output directory is used, so that it stays.
///
/// @param reserved What the command created. `None` if the directory was there.
///
/// @param path The directory.
///
/// @return Nothing.
///
/// @retval `Err(Error::Output(_))` The system refuses.
pub(crate) fn keep(reserved: Option<&Reserved>, path: &Path) -> Result<(), Error> {
    let Some(reserved) = reserved else {
        return Ok(());
    };
    reserved.keep().map_err(|source| {
        Error::Output(StoreError::Directory {
            path: path.to_owned(),
            source: DirectoryError::System {
                operation: Operation::CreateDirectory,
                source,
            },
        })
    })
}

impl Confined {
    /// @brief Tells whether [`Confined::enclose`] will confine this process.
    ///
    /// @return Whether it was asked for and the kernel can do it.
    pub(crate) fn encloses(&self) -> bool {
        self.report.engine.state == LayerState::InPlace
    }

    /// @brief Creates the process that starts the target from now on, and confines this
    /// one for ever.
    ///
    /// @param needs What this one still does.
    ///
    /// @return Nothing. The report says what became of it. If this process is not to be
    /// confined, nothing has changed.
    ///
    /// @retval `Err(Error::Execution(_))` The other process cannot be created, or the
    /// target cannot be started.
    ///
    /// @retval `Err(Error::Engine { .. })` This process has several threads.
    ///
    /// @retval `Err(Error::NoSandbox(_))` Everything is required, and this process cannot
    /// be confined.
    ///
    /// @pre No target was started, and what the sandbox hides does not change any more.
    pub(crate) fn enclose(&mut self, needs: Needs<'_>) -> Result<(), Error> {
        let Some(sandbox) = self.sandbox.take_if(|_| {
            // It says so before it is so, and is corrected below if it fails.
            self.report.engine.state == LayerState::InPlace
        }) else {
            return Ok(());
        };
        let auxiliary = Auxiliary::start(&sandbox, needs.plans, needs.reserved);
        let auxiliary = auxiliary.map_err(|source| ExecError::Start {
            program: needs.program.to_owned(),
            source,
        })?;
        // It starts the target from here on, also if this process cannot be confined: it
        // would remove at its end what was created for the result.
        self.sandbox = Some(sandbox.started_by(auxiliary));
        let reads: Vec<&Path> = needs.reads.iter().map(PathBuf::as_path).collect();
        match sandbox::confine_engine(&reads, needs.writes.as_slice()) {
            Ok(landlock) => {
                // What a path leads to can still be asked. Only opening it is denied.
                let resolved = |path: &Path| path.canonicalize().unwrap_or_else(|_| path.into());
                let written = needs.writes.map(resolved);
                let opened = needs.reserved.map(|reserved| reserved.path().to_owned());
                let read = reads.iter().map(|path| resolved(path));
                self.report.engine = EngineReport {
                    state: LayerState::InPlace,
                    landlock: Some(landlock),
                    readable: read.chain(written.clone()).collect(),
                    writable: written.or(opened).into_iter().collect(),
                };
                Ok(())
            }
            Err(trouble) if trouble.step == Confinement::Alone => Err(Error::Engine {
                step: trouble.step,
                source: trouble.error(),
            }),
            Err(trouble) => self.not_enclosed(trouble.step, &trouble.error()),
        }
    }

    /// @brief Says that this process could not be confined.
    ///
    /// @param step The step that failed.
    ///
    /// @param error The reason.
    ///
    /// @return Nothing.
    ///
    /// @retval `Err(Error::NoSandbox(_))` Everything is required.
    pub(super) fn not_enclosed(
        &mut self,
        step: Confinement,
        error: &io::Error,
    ) -> Result<(), Error> {
        let reason = format!("cannot {step}: {error}");
        self.report.engine = EngineReport::not_confined(LayerState::Missing(reason));
        if self.report.options.mode == SandboxMode::Require {
            return Err(Error::NoSandbox(self.report.summary()));
        }
        Ok(())
    }

    /// @brief Says that a command never confines this process.
    ///
    /// @param reason Why.
    ///
    /// @return The same sandbox.
    pub(crate) fn open(mut self, reason: &str) -> Self {
        if self.report.engine.state != LayerState::Off {
            let state = LayerState::Missing(reason.to_owned());
            self.report.engine = EngineReport::not_confined(state);
        }
        self
    }

    /// @brief Decides whether this process is to be confined.
    pub(super) fn plan_engine(&mut self) {
        let options = &self.report.options;
        let landlock = self
            .report
            .layers
            .iter()
            .find(|(layer, _)| *layer == Layer::Landlock);
        let state = match landlock {
            Some((_, state)) if options.confine_engine => state.clone(),
            _ => LayerState::Off,
        };
        self.report.engine = EngineReport::not_confined(state);
    }
}

/// @brief What the engine could do, in the JSON of a report.
#[derive(Debug, Serialize)]
pub(super) struct EngineInPlace {
    /// @brief `in_place`, `missing` or `off`.
    state: &'static str,
    /// @brief Why it is missing.
    reason: Option<String>,
    /// @brief What Landlock denied it.
    landlock: Option<LandlockInPlace>,
    /// @brief Where it could read files.
    readable: Vec<String>,
    /// @brief Where it could write files.
    writable: Vec<String>,
}

impl From<&EngineReport> for EngineInPlace {
    /// @brief Describes the engine.
    ///
    /// @param report The report.
    ///
    /// @return Its serialized form.
    fn from(report: &EngineReport) -> Self {
        let escaped = |paths: &[PathBuf]| paths.iter().map(|path| escaped_path(path)).collect();
        Self {
            state: report.state.name(),
            reason: report.state.reason(),
            landlock: report.landlock.map(LandlockInPlace::from),
            readable: escaped(&report.readable),
            writable: escaped(&report.writable),
        }
    }
}
