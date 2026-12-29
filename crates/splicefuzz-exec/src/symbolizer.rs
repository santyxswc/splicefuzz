/*
 * @file symbolizer.rs
 * @brief Asks `llvm-symbolizer` for the names of addresses.
 * @author Santiago Caicedo
 * @date 2026-12-26
 * @since 0.3.0
 * @copyright Apache-2.0
 */

//! @brief Asks `llvm-symbolizer` for the names of addresses.

use std::ffi::{OsStr, OsString};
use std::fmt::Write as _;
use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use splicefuzz_engine::Symbolizer;
use splicefuzz_os::file::{ReadError, open_regular};
use splicefuzz_os::memfd::{CappedCapture, SealedInput};
use splicefuzz_os::sandbox::Sandbox;
use splicefuzz_os::spawn::{CoreDumps, Exit, Launch, SpawnError, Supervisor, Word};
use splicefuzz_triage::{Limits, Symbol, SymbolsError, parse_symbols};
use thiserror::Error;

/// @brief Most bytes of an answer. An edge takes about 100, and more if it is
/// inside inlined functions.
const ANSWER: u64 = 64 << 20;

/// @brief Most bytes that are kept of what the symbolizer complains about.
/// Nobody reads them, and it has to be able to write them.
const COMPLAINTS: u64 = 1 << 16;

/// @brief The option that names the module, before its path.
const OBJECT: &str = "--obj=";

/// @brief Why a module has no names.
///
/// None of these says anything about the target.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum SymbolizerError {
    /// @brief The path of the module is not one that is worth asking for.
    #[error("it is not the absolute path of a regular file")]
    Module,
    /// @brief The symbolizer could not be started.
    #[error("the symbolizer cannot be started")]
    Start(#[source] SpawnError),
    /// @brief The system failed around the symbolizer.
    #[error("the system failed")]
    System(#[from] io::Error),
    /// @brief The time for all the modules is over.
    #[error("the symbolizer took too long")]
    TimedOut,
    /// @brief The symbolizer ended with an error or with a signal.
    #[error("the symbolizer failed")]
    Failed,
    /// @brief The answer is not one to the question. It can have been cut.
    #[error("the answer of the symbolizer cannot be read")]
    Answer(#[from] SymbolsError),
}

/// @brief Asks `llvm-symbolizer` for names, in a process of its own for each
/// module.
///
/// The process gets an empty environment: in particular no `DEBUGINFOD_URLS`,
/// with which it would ask a server about the program under test. It has a
/// deadline, and its answer a maximum.
///
/// @warning It reads the debug information of the target with your permissions. Give
/// it a sandbox with [`LlvmSymbolizer::within`].
///
/// @warning The same as for [`ForkExec`](crate::ForkExec): this process adopts
/// the orphans of its descendants, and each question kills every child that
/// neither of the two started.
#[derive(Debug)]
pub struct LlvmSymbolizer {
    /// @brief The program.
    program: PathBuf,
    /// @brief Starts the processes.
    supervisor: Supervisor,
    /// @brief How long all the questions from now on may take together.
    remaining: Duration,
}

impl LlvmSymbolizer {
    /// @brief Prepares the questions. Nothing is started yet.
    ///
    /// @param program Path of the symbolizer. `PATH` is not searched.
    ///
    /// @param budget How long all the questions may take together.
    ///
    /// @return The symbolizer.
    ///
    /// @retval `Err(_)` This process cannot adopt orphans.
    pub fn new(program: PathBuf, budget: Duration) -> io::Result<Self> {
        Ok(Self {
            program,
            supervisor: Supervisor::install()?,
            remaining: budget,
        })
    }

    /// @brief Starts the symbolizer in a sandbox from now on.
    ///
    /// @param sandbox The sandbox. `None` is where this process runs.
    ///
    /// @return The symbolizer.
    #[must_use]
    pub fn within(mut self, sandbox: Option<Sandbox>) -> Self {
        self.supervisor = self.supervisor.within(sandbox);
        self
    }

    /// @brief Gives the symbolizer a way to a module.
    ///
    /// The target chose the path, so it decides nothing about the sandbox. If the
    /// file is hidden there, the symbolizer gets it open.
    ///
    /// @param module The module.
    ///
    /// @return The option for the symbolizer, and the descriptor that it needs for it.
    ///
    /// @retval `Err(_)` It cannot be opened.
    fn way_to(&self, module: &Path) -> Result<(Word, Option<OwnedFd>), SymbolizerError> {
        let direct = || {
            let mut object = OsString::from(OBJECT);
            object.push(module);
            Ok((object.into(), None))
        };
        let Some(sandbox) = self.supervisor.sandbox() else {
            return direct();
        };
        let resolved = module.canonicalize()?;
        if !sandbox.hides(&resolved) {
            return direct();
        }
        let file = open_regular(&resolved).map_err(|error| match error {
            ReadError::System(source) => SymbolizerError::System(source),
            _ => SymbolizerError::Module,
        })?;
        let file = OwnedFd::from(file);
        Ok((Word::PathOf(OBJECT, 0), Some(file)))
    }

    /// @brief Runs the symbolizer once.
    ///
    /// @param module The program or library.
    ///
    /// @param questions The addresses, one in each line.
    ///
    /// @return What it wrote.
    ///
    /// @retval `Err(_)` It did not end by itself with the code 0.
    fn ask(&mut self, module: &Path, questions: &[u8]) -> Result<Vec<u8>, SymbolizerError> {
        let questions = SealedInput::new(questions)?;
        let answer = CappedCapture::new(ANSWER)?;
        let complaints = CappedCapture::new(COMPLAINTS)?;
        // One argument, so no path can be taken for an option.
        let (object, file) = self.way_to(module)?;
        let launch = Launch {
            program: self.program.clone(),
            args: vec![object, "--print-address".into()],
            env: Vec::new(),
            stdin: Some(questions.reader()?),
            stdout: Some(answer.writer()?),
            stderr: complaints.writer()?,
            inherit: file.into_iter().collect(),
            core_dumps: CoreDumps::Suppress,
            limits: splicefuzz_os::spawn::Limits::default(),
        };
        let start = Instant::now();
        let running = self
            .supervisor
            .spawn(launch)
            .map_err(SymbolizerError::Start)?;
        let ended = running.wait(self.remaining);
        self.remaining = self.remaining.saturating_sub(start.elapsed());
        // Before any error, and before the answer is read.
        let sweep = self.supervisor.reap_orphans();
        match ended? {
            Exit::Code(0) => {}
            Exit::TimedOut => {
                self.remaining = Duration::ZERO;
                return Err(SymbolizerError::TimedOut);
            }
            Exit::Code(_) | Exit::Signal(_) => return Err(SymbolizerError::Failed),
        }
        sweep?;
        Ok(answer.contents()?)
    }
}

impl Symbolizer for LlvmSymbolizer {
    type Error = SymbolizerError;

    /// @brief Starts the symbolizer on a module.
    ///
    /// @param module Its path. It has to be absolute and lead to a regular file:
    /// the target can have chosen a pipe that nobody writes to.
    ///
    /// @param offsets The addresses in its file.
    ///
    /// @return One symbol for each address.
    fn symbolize(
        &mut self,
        module: &[u8],
        offsets: &[u64],
    ) -> Result<Vec<Symbol>, SymbolizerError> {
        let path = Path::new(OsStr::from_bytes(module));
        if !path.is_absolute() || !path.metadata().is_ok_and(|status| status.is_file()) {
            return Err(SymbolizerError::Module);
        }
        if self.remaining.is_zero() {
            return Err(SymbolizerError::TimedOut);
        }
        let mut questions = String::new();
        for offset in offsets {
            // Writing to a string does not fail.
            let _ = writeln!(questions, "{offset:#x}");
        }
        let answer = self.ask(path, questions.as_bytes())?;
        Ok(parse_symbols(&answer, offsets, &Limits::default())?)
    }
}
