/*
 * @file trial.rs
 * @brief Finds out which layers of the confinement this machine allows.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.8.0
 * @copyright Apache-2.0
 */

//! @brief Finds out which layers of the confinement this machine allows.
//!
//! Some systems let a process create a namespace and then give it no right in it. So
//! each layer is really used, with the code that a target gets, in a process that
//! exists only for that. Nothing of it reaches the host.

use std::io;
use std::path::{Path, PathBuf};
use std::process;
use std::time::Duration;

use rustix::io::Errno;

use super::launcher::{alone, fork, is_first, isolate, limit_processes, new_proc, wait_for};
use super::link::{Ending, Link, Message};
use super::{Confinement, ENTRY, Layer, Layers, Trouble, failed, landlock, mounts};
use crate::memfd::CappedCapture;
use crate::spawn::{CoreDumps, Launch, Limits, Supervisor};

/// @brief How long the kernel may take for all of it. It needs some milliseconds.
const LONGEST: Duration = Duration::from_secs(60);

/// @brief What became of the trial of each layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Trial([Option<Trouble>; Layer::ALL.len()]);

impl Trial {
    /// @brief Gives the layers that work.
    ///
    /// @return They can all be used together.
    #[must_use]
    pub fn layers(&self) -> Layers {
        Layer::ALL
            .into_iter()
            .filter(|layer| self.trouble(*layer).is_none())
            .fold(Layers::default(), Layers::with)
    }

    /// @brief Tells why a layer does not work.
    ///
    /// @param layer The layer.
    ///
    /// @return The step that failed, or `None` if it works.
    #[must_use]
    pub fn trouble(&self, layer: Layer) -> Option<Trouble> {
        self.0.get(layer as usize).copied().flatten()
    }
}

/// @brief Tries each layer.
///
/// @param launcher A program that calls [`enter`](super::enter). `/proc/self/exe` is
/// this one.
///
/// @return What became of it.
///
/// @retval `Err(_)` The launcher could not be started, or it is not one.
pub fn probe(launcher: &Path) -> io::Result<Trial> {
    Supervisor::install()?;
    let (link, theirs) = Link::pair()?;
    let quiet = CappedCapture::new(1)?;
    let number = std::os::fd::AsRawFd::as_raw_fd(&theirs).to_string();
    let running = Supervisor::start(Launch {
        program: launcher.to_owned(),
        args: vec![ENTRY.into(), number.into()],
        env: super::environment(),
        stdin: None,
        stdout: None,
        stderr: quiet.writer()?,
        inherit: vec![theirs],
        core_dumps: CoreDumps::Suppress,
        limits: Limits::default(),
    })
    .map_err(io::Error::other)?;
    let mut found = Trial([None; Layer::ALL.len()]);
    for (expected, place) in Layer::ALL.into_iter().zip(&mut found.0) {
        match link.receive(LONGEST)? {
            Some(Message::Tried(layer, trouble)) if layer == expected => *place = trouble,
            _ => return Err(io::ErrorKind::InvalidData.into()),
        }
    }
    running.wait(LONGEST)?;
    Ok(found)
}

/// @brief Tries each layer, in the launcher.
///
/// @param link The connection to the fuzzer.
///
/// @return The exit code.
pub(super) fn run(link: &Link) -> i32 {
    let directory = super::TEMPORARY
        .iter()
        .find_map(|path| Path::new(path).canonicalize().ok())
        .unwrap_or_else(|| PathBuf::from("/dev"));
    for layer in Layer::ALL {
        let trouble = alone().and_then(|()| attempt(layer, &directory)).err();
        if link.send(Message::Tried(layer, trouble)).is_err() {
            return 1;
        }
    }
    0
}

/// @brief Tries a layer in a new process.
///
/// @param layer The layer.
///
/// @param directory A directory to hide.
///
/// @return Nothing.
///
/// @retval `Err(_)` It does not work.
fn attempt(layer: Layer, directory: &Path) -> Result<(), Trouble> {
    apart(|| {
        let layers = Layer::ALL
            .into_iter()
            .filter(|other| layer.needs().has(*other))
            .fold(Layers::default(), Layers::with);
        isolate(layers.with(layer))?;
        match layer {
            Layer::User | Layer::Network | Layer::Ipc => Ok(()),
            Layer::Landlock => landlock::try_to_deny(),
            Layer::Pid => apart(first),
            Layer::Mount => {
                mounts::separate()?;
                mounts::try_to_hide(directory).map_err(failed(Confinement::Hide))
            }
            Layer::Proc => {
                mounts::separate()?;
                apart(|| {
                    first()?;
                    new_proc()
                })
            }
            // This process and one more. If the kernel counted the ones outside, the
            // fuzzer and the launcher would leave no room.
            Layer::Processes => {
                limit_processes(2)?;
                apart(|| Ok(()))
            }
        }
    })
}

/// @brief Checks that a new process is the first one of its namespace.
///
/// @return Nothing.
///
/// @retval `Err(_)` It is not.
fn first() -> Result<(), Trouble> {
    if is_first() {
        Ok(())
    } else {
        Err(failed(Confinement::Namespaces)(Errno::CHILD))
    }
}

/// @brief Does something in a new process, which ends afterwards.
///
/// @param what What to do.
///
/// @return Nothing.
///
/// @retval `Err(_)` What failed there, or that there is no process.
fn apart(what: impl FnOnce() -> Result<(), Trouble>) -> Result<(), Trouble> {
    let (link, theirs) = Link::pair().map_err(failed(Confinement::Fork))?;
    let Some(child) = fork()? else {
        drop(link);
        let sent = what().map_err(|trouble| {
            let _ = Link::from_descriptor(theirs).send(Message::Failed(trouble));
        });
        process::exit(i32::from(sent.is_err()));
    };
    drop(theirs);
    let ended = wait_for(child).map_err(failed(Confinement::Fork))?;
    match link.receive(LONGEST) {
        Ok(Some(Message::Failed(trouble))) => Err(trouble),
        _ if ended == Ending::Code(0) => Ok(()),
        _ => Err(failed(Confinement::Fork)(Errno::CHILD)),
    }
}
