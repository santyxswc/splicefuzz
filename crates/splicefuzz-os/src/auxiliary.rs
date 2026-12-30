/*
 * @file auxiliary.rs
 * @brief The process that starts the targets of a fuzzer that confined itself.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.8.0
 * @copyright Apache-2.0
 */

//! @brief The process that starts the targets of a fuzzer that confined itself.
//!
//! The fuzzer reads everything that a hostile target writes. So it gives up its rights
//! with [`confine_engine`](crate::sandbox::confine_engine), and can start nothing
//! afterwards. Before that, it creates this process, which keeps the rights and reads
//! nothing that comes from a target. This process is the parent of each launcher, and
//! what a target leaves passes to it.
//!
//! It holds against a fuzzer that somebody else controls:
//!
//! * What can be started is fixed when it is created: a list of [`Plan`]s, each with its
//!   sandbox, as sealed orders. A request names one by its number and brings the
//!   descriptors, and nothing else can be said.
//! * What can be killed is a start that it numbered itself, and has not waited for.
//! * Few starts are alive at the same time.
//! * A packet that is not a request ends it, and everything with it.
//!
//! It ends when the fuzzer closes the connection or ends, in any way. Then it kills what
//! is running, removes the temporary directories of the targets, and removes the output
//! that was [`Reserved`] and not used.

use std::error::Error;
use std::fs::File;
use std::os::fd::{AsFd as _, AsRawFd as _, BorrowedFd, OwnedFd};
use std::os::unix::fs::FileExt as _;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};
use std::{fmt, io};

use rustix::event::{PollFd, PollFlags};
use rustix::process::{Pid, PidfdFlags};

use crate::reserved::Reserved;
use crate::sandbox::template::{NONE, Template};
use crate::sandbox::{Confinement, Sandbox, environment};
use crate::spawn::{
    CoreDumps, Exit, Failure, LONGEST_START, Launch, Limits, Plan, Running, SpawnError, Supervisor,
    Sweep, Word, await_end, poll_until,
};

mod message;
mod server;

use message::{Answer, MOST_DESCRIPTORS, Refusal, Request};
pub(crate) use server::run;

/// @brief First argument of the auxiliary process. It is private: only this crate starts
/// a program with it.
pub(crate) const ENTRY: &str = "__splicefuzz-auxiliary";

/// @brief Most starts that are alive at the same time. A campaign needs two: a session,
/// and a new process that confirms what it found.
const MOST_ALIVE: usize = 4;

/// @brief Most plans. A command needs up to four.
const MOST_PLANS: usize = 16;

/// @brief The auxiliary process has ended, or said something that it never says. Nothing
/// can be started any more, and how a target ended is not known.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuxiliaryLost;

impl fmt::Display for AuxiliaryLost {
    /// @brief Writes what happened.
    ///
    /// @param f Destination.
    ///
    /// @return The result of writing.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the auxiliary process ended before the fuzzer did")
    }
}

impl Error for AuxiliaryLost {}

/// @brief Gives the error for everything that needs the process when it is not there.
///
/// @return The error.
fn lost() -> io::Error {
    io::Error::other(AuxiliaryLost)
}

/// @brief The auxiliary process, as the fuzzer sees it. A copy is the same process. It
/// ends with the last copy.
#[derive(Debug, Clone)]
pub struct Auxiliary(Arc<Client>);

impl PartialEq for Auxiliary {
    /// @brief Tells whether two are the same process.
    ///
    /// @param other The other one.
    ///
    /// @return Whether they are.
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for Auxiliary {}

/// @brief The connection and the process.
#[derive(Debug)]
struct Client {
    /// @brief What it can start. The number of a plan is its place.
    plans: Vec<Plan>,
    /// @brief The connection. One thread at a time asks and waits for the answer.
    connection: Mutex<Connection>,
    /// @brief The list that the kernel has of the children of the process. `None` if it
    /// cannot be read here.
    children: Option<File>,
    /// @brief The process. It is the last field, so that it is reaped last.
    process: Running,
}

/// @brief The end of the fuzzer.
#[derive(Debug)]
struct Connection {
    /// @brief The socket. `None` after a failure: then nothing is asked any more.
    socket: Option<OwnedFd>,
    /// @brief How starts ended that nobody has asked about yet.
    ended: Vec<(u32, io::Result<Exit>)>,
}

impl Auxiliary {
    /// @brief Creates the process.
    ///
    /// @param sandbox Where the targets run, with everything that is hidden, shown or
    /// written. Its launcher is the program of this process too.
    ///
    /// @param plans What it can start. Everything else is refused later.
    ///
    /// @param reserved An output that it removes at its end if it was not used.
    ///
    /// @return The process, which is ready.
    ///
    /// @retval `Err(SpawnError::Auxiliary(_))` It cannot be started, or is not one.
    ///
    /// @retval `Err(_)` A plan cannot be carried out here, as with
    /// [`Supervisor::spawn`].
    ///
    /// @pre This process is not confined. The other one would be too.
    pub fn start(
        sandbox: &Sandbox,
        plans: Vec<Plan>,
        reserved: Option<&Reserved>,
    ) -> Result<Self, SpawnError> {
        let failed = SpawnError::Auxiliary;
        if plans.len() > MOST_PLANS {
            return Err(failed(io::ErrorKind::InvalidInput.into()));
        }
        let (socket, theirs) = message::pair().map_err(failed)?;
        let own = rustix::process::getpid();
        let own = rustix::process::pidfd_open(own, PidfdFlags::empty());
        let own = own.map_err(|error| failed(error.into()))?;
        let number = |descriptor: &OwnedFd| descriptor.as_raw_fd().to_string();
        let mut args: Vec<Word> = vec![
            ENTRY.into(),
            number(&theirs).into(),
            number(&own).into(),
            std::env::temp_dir().into(),
            reserved
                .map_or_else(|| NONE.into(), |reserved| reserved.path().to_owned())
                .into(),
            MOST_ALIVE.to_string().into(),
        ];
        let mut inherit = vec![theirs, own];
        for plan in &plans {
            let (order, shape) = Template::new(sandbox, plan)?.into_parts();
            if shape.descriptors() > MOST_DESCRIPTORS {
                return Err(failed(io::ErrorKind::InvalidInput.into()));
            }
            args.push(number(&order).into());
            args.push(shape.number().to_string().into());
            inherit.push(order);
        }
        let quiet = File::options().write(true).open("/dev/null");
        let process = Supervisor::start_apart(Launch {
            program: sandbox.launcher().to_owned(),
            args,
            env: environment(),
            stdin: None,
            stdout: None,
            stderr: quiet.map_err(failed)?.into(),
            inherit,
            // It would take from the targets what their plans allow them.
            core_dumps: CoreDumps::Allow,
            limits: Limits::default(),
        })
        .map_err(|error| match error {
            SpawnError::Execute(source) => failed(source),
            other => other,
        })?;
        let auxiliary = Self(Arc::new(Client {
            plans,
            // The fuzzer cannot open it later, when it is confined.
            children: children_of(process.id()),
            connection: Mutex::new(Connection {
                socket: Some(socket),
                ended: Vec::new(),
            }),
            process,
        }));
        let first = auxiliary.connection().receive(Some(LONGEST_START));
        match first {
            Ok((Answer::Ready, _)) => Ok(auxiliary),
            Ok(_) => Err(failed(lost())),
            Err(error) => Err(failed(error)),
        }
    }

    /// @brief Takes the lock of the connection.
    ///
    /// @return The connection.
    fn connection(&self) -> MutexGuard<'_, Connection> {
        // An exchange that did not come to its end leaves the connection closed.
        self.0
            .connection
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// @brief Asks for a start.
    ///
    /// @param plan What to start.
    ///
    /// @param descriptors What it gets, as [`Launch::split`] orders them.
    ///
    /// @return The launcher. Whether the target starts is what the launcher says.
    ///
    /// @retval `Err(_)` The plan is not known, or there is no launcher.
    pub(crate) fn launch(
        &self,
        plan: &Plan,
        descriptors: Vec<OwnedFd>,
    ) -> Result<Running, SpawnError> {
        let place = self.0.plans.iter().position(|known| known == plan);
        let template = place.and_then(|place| u32::try_from(place).ok());
        let template = template.ok_or(SpawnError::Unplanned)?;
        let borrowed: Vec<BorrowedFd<'_>> = descriptors.iter().map(OwnedFd::as_fd).collect();
        let mut connection = self.connection();
        connection
            .send(Request::Start(template), &borrowed)
            .map_err(SpawnError::Auxiliary)?;
        // The end of the launcher has to be closed everywhere but there.
        drop(borrowed);
        drop(descriptors);
        let (answer, mut received) = connection
            .answer(Some(LONGEST_START))
            .map_err(SpawnError::Auxiliary)?;
        match answer {
            Answer::Started { number, pid } => {
                let pid = i32::try_from(pid).ok().and_then(Pid::from_raw);
                let found = pid.zip(received.pop()).filter(|_| received.is_empty());
                let (pid, pidfd) =
                    found.ok_or_else(|| SpawnError::Auxiliary(connection.close()))?;
                drop(connection);
                Ok(Running::elsewhere(self.clone(), number, pid, pidfd))
            }
            Answer::Refused(why, code) => Err(refused(why, code)),
            _ => Err(SpawnError::Auxiliary(connection.close())),
        }
    }

    /// @brief Waits until a start has ended and is reaped.
    ///
    /// @param number Its number.
    ///
    /// @param kill Whether to end it. If not, it has ended by itself.
    ///
    /// @return How it ended. If it was killed, it can be either [`Exit::TimedOut`] or
    /// what it did a moment before.
    ///
    /// @retval `Err(_)` It is not known. With [`AuxiliaryLost`] inside, the process that
    /// knew it ended.
    pub(crate) fn finish(&self, number: u32, kill: bool) -> io::Result<Exit> {
        let mut connection = self.connection();
        if let Some(known) = connection.take(number) {
            return known;
        }
        if kill {
            connection.send(Request::Kill(number), &[])?;
        }
        let deadline = Instant::now().checked_add(LONGEST_START);
        loop {
            let left = deadline.map(|deadline| deadline.saturating_duration_since(Instant::now()));
            let (answer, _) = connection.receive(left)?;
            if !connection.keep(answer) {
                return Err(connection.close());
            }
            if let Some(known) = connection.take(number) {
                return known;
            }
        }
    }

    /// @brief Tells whether a start is the only child that the process has.
    ///
    /// The process adopts what leaves a target. So if there is no other child, a sweep
    /// would find nothing, and nobody has to be asked. It is the same list that the sweep
    /// reads.
    ///
    /// @param running The start.
    ///
    /// @return Whether it is. `false` also if it has ended or the list cannot be read:
    /// then only [`Auxiliary::sweep`] knows.
    pub(crate) fn has_only(&self, running: &Running) -> bool {
        let Some(children) = &self.0.children else {
            return false;
        };
        // More than one number, so that a second child is seen. The kernel fills it as
        // far as the list goes.
        let mut list = [0; 64];
        let Ok(len) = children.read_at(&mut list, 0) else {
            return false;
        };
        let own = format!("{} ", running.id());
        // While it has not ended, its number is of nobody else.
        list.get(..len) == Some(own.as_bytes())
            && await_end(running.pidfd(), Duration::ZERO).is_ok_and(|ended| !ended)
    }

    /// @brief Ends what targets left.
    ///
    /// @return What was found.
    ///
    /// @retval `Err(_)` It cannot be searched for, or the process ended.
    pub(crate) fn sweep(&self) -> io::Result<Sweep> {
        let mut connection = self.connection();
        connection.send(Request::Sweep, &[])?;
        // Removing what a target wrote takes as long as it takes.
        let (answer, _) = connection.answer(None)?;
        let number = |number: u32| usize::try_from(number).unwrap_or(usize::MAX);
        match answer {
            Answer::Swept {
                killed,
                rounds,
                complete,
            } => Ok(Sweep {
                killed: number(killed),
                rounds: number(rounds),
                complete,
            }),
            Answer::NotSwept(errno) => Err(io::Error::from_raw_os_error(errno)),
            _ => Err(connection.close()),
        }
    }
}

impl Drop for Client {
    /// @brief Closes the connection, and waits until the process has cleaned up.
    fn drop(&mut self) {
        let connection = self.connection.get_mut();
        connection.unwrap_or_else(PoisonError::into_inner).socket = None;
        let _ = await_end(self.process.pidfd(), LONGEST_START);
    }
}

impl Connection {
    /// @brief Gives up the connection. The other process sees it, and ends.
    ///
    /// @return The error for it.
    fn close(&mut self) -> io::Error {
        self.socket = None;
        lost()
    }

    /// @brief Sends a request.
    ///
    /// @param request The request.
    ///
    /// @param descriptors What goes with it.
    ///
    /// @return Nothing.
    ///
    /// @retval `Err(_)` The process is not there.
    fn send(&mut self, request: Request, descriptors: &[BorrowedFd<'_>]) -> io::Result<()> {
        let socket = self.socket.as_ref().ok_or_else(lost)?;
        message::send(socket, request, descriptors).map_err(|_| self.close())
    }

    /// @brief Waits for the next answer, whatever it is.
    ///
    /// @param timeout How long. `None` is for ever.
    ///
    /// @return The answer and what came with it.
    ///
    /// @retval `Err(_)` The process is not there, or does not answer. An answer that
    /// comes later would pass for the one to the next request, so none is asked.
    fn receive(&mut self, timeout: Option<Duration>) -> io::Result<(Answer, Vec<OwnedFd>)> {
        let socket = self.socket.as_ref().ok_or_else(lost)?;
        let deadline = timeout.and_then(|timeout| Instant::now().checked_add(timeout));
        let came = poll_until(&mut [PollFd::new(socket, PollFlags::IN)], deadline)?;
        if came && let Ok(Some(received)) = message::receive(socket) {
            return Ok(received);
        }
        Err(self.close())
    }

    /// @brief Waits for the answer to a request, and keeps the ends that come before it.
    ///
    /// @param timeout How long. `None` is for ever.
    ///
    /// @return The answer and what came with it.
    ///
    /// @retval `Err(_)` As [`Connection::receive`].
    fn answer(&mut self, timeout: Option<Duration>) -> io::Result<(Answer, Vec<OwnedFd>)> {
        loop {
            let (answer, descriptors) = self.receive(timeout)?;
            if !self.keep(answer) {
                return Ok((answer, descriptors));
            }
        }
    }

    /// @brief Keeps how a start ended.
    ///
    /// @param answer An answer.
    ///
    /// @return Whether it is about the end of a start.
    fn keep(&mut self, answer: Answer) -> bool {
        let end = match answer {
            Answer::Ended(number, exit) => (number, Ok(exit)),
            Answer::Lost(number, errno) => (number, Err(io::Error::from_raw_os_error(errno))),
            _ => return false,
        };
        self.ended.push(end);
        true
    }

    /// @brief Takes how a start ended, if it is known.
    ///
    /// @param number Its number.
    ///
    /// @return How it ended.
    fn take(&mut self, number: u32) -> Option<io::Result<Exit>> {
        let place = self.ended.iter().position(|(known, _)| *known == number)?;
        Some(self.ended.swap_remove(place).1)
    }
}

/// @brief Opens the list of the children of a process with one thread.
///
/// @param pid The process.
///
/// @return The list, which is made again each time that it is read. `None` if the kernel
/// has none, or if `/proc` has the numbers of another PID namespace, where this one would
/// be somebody else.
fn children_of(pid: u32) -> Option<File> {
    let own = std::fs::read_link("/proc/self").ok()?;
    if own.to_str() != Some(std::process::id().to_string().as_str()) {
        return None;
    }
    File::open(format!("/proc/{pid}/task/{pid}/children")).ok()
}

/// @brief Explains why nothing was started.
///
/// @param why What the process said.
///
/// @param code The number that came with it.
///
/// @return The error, as if this process had tried it.
fn refused(why: Refusal, code: i32) -> SpawnError {
    let source = io::Error::from_raw_os_error(code);
    match why {
        Refusal::Busy => SpawnError::Busy,
        Refusal::Scratch => SpawnError::Confine {
            step: Confinement::Scratch,
            path: Some(std::env::temp_dir()),
            source,
        },
        Refusal::Process => SpawnError::Process(source),
        Refusal::Launcher => match Failure::decode(&source) {
            Some(Failure::Execute(source)) => SpawnError::Launcher(source),
            Some(failure) => failure.into(),
            None => SpawnError::Launcher(source),
        },
    }
}

/// @brief Describes an error of a start for the fuzzer.
///
/// @param error The error.
///
/// @return What [`refused`] makes the same error of.
fn refusal(error: SpawnError) -> Answer {
    let number = |source: &io::Error| source.raw_os_error().unwrap_or(libc::EIO);
    let (why, code) = match error {
        SpawnError::Confine { source, .. } => (Refusal::Scratch, number(&source)),
        SpawnError::Protect { protection, source } => {
            let failure = Failure::Protect(protection, source).encode();
            (Refusal::Launcher, number(&failure))
        }
        SpawnError::Launcher(source) => {
            let failure = Failure::Execute(source).encode();
            (Refusal::Launcher, number(&failure))
        }
        SpawnError::Process(source) => (Refusal::Process, number(&source)),
        _ => (Refusal::Process, libc::EIO),
    };
    Answer::Refused(why, code)
}

#[cfg(test)]
mod tests;
