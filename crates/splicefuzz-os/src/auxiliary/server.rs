/*
 * @file server.rs
 * @brief What the auxiliary process does.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.8.0
 * @copyright Apache-2.0
 */

//! @brief What the auxiliary process does.
//!
//! It has one thread, and waits for three things: a request, the end of one of its
//! launchers, and the end of the fuzzer. The only bytes that it reads are the ones of the
//! requests.

use std::ffi::OsStr;
use std::io;
use std::os::fd::{AsFd as _, OwnedFd};
use std::path::{Path, PathBuf};
use std::time::Duration;

use rustix::event::{PollFd, PollFlags};
use rustix::fs::{FileType, OFlags};

use super::message::{self, Answer, Refusal, Request};
use super::refusal;
use crate::reserved::Reserved;
use crate::sandbox::landlock::Kept;
use crate::sandbox::template::{NONE, Shape, Template};
use crate::sandbox::{Hiding, Sandbox, descriptors};
use crate::spawn::{Running, Supervisor, poll_until};

/// @brief How often it looks for what targets left before it ends.
const LAST_SWEEPS: usize = 3;

/// @brief The place of the connection to the launcher among the descriptors of a start,
/// where [`Launch::split`](crate::spawn::Launch::split) puts it.
const LINK: usize = 1;

/// @brief Is the auxiliary process.
///
/// @param args The arguments after the first one: the connection, a descriptor of the
/// process of the fuzzer, the directory for temporary files, the output to remove or
/// [`NONE`], how many starts can be alive, and for each template its order and its shape.
///
/// @return The exit code. `None` if these are not the arguments of the fuzzer.
pub(crate) fn run(args: &[&OsStr]) -> Option<i32> {
    let [socket, engine, temporary, reserved, most, templates @ ..] = args else {
        return None;
    };
    let (pairs, rest) = templates.as_chunks::<2>();
    let orders = pairs.iter().map(|[order, _]| order);
    let numbers = [socket, engine].into_iter().chain(orders);
    let mut descriptors = descriptors(numbers)?.into_iter();
    let (socket, engine) = descriptors.next().zip(descriptors.next())?;
    let mut templates = Vec::new();
    for (order, [_, shape]) in descriptors.zip(pairs) {
        let shape = Shape::from_number(shape.to_str()?.parse().ok()?)?;
        templates.push(Template::from_parts(order, shape));
    }
    let most = most.to_str()?.parse().ok()?;
    if !rest.is_empty() {
        return None;
    }
    let reserved = (*reserved != NONE).then(|| Reserved::find(Path::new(reserved)));
    let supervisor = Supervisor::install();
    let (Ok(reserved), Ok(supervisor)) = (reserved.transpose(), supervisor) else {
        // The fuzzer sees that nobody says that it is ready.
        return Some(1);
    };
    Server {
        socket,
        engine,
        // The program of this process, also if somebody replaced the file.
        launcher: "/proc/self/exe".into(),
        temporary: temporary.into(),
        most,
        supervisor,
        alive: Vec::new(),
        next: 0,
        places: Places::of(&templates),
        templates,
    }
    .serve();
    // Not before every process of the targets is gone.
    drop(reserved);
    Some(0)
}

/// @brief The process.
#[derive(Debug)]
pub(super) struct Server {
    /// @brief The connection to the fuzzer.
    pub(super) socket: OwnedFd,
    /// @brief A descriptor of the process of the fuzzer, readable when it ends.
    pub(super) engine: OwnedFd,
    /// @brief The program of the launcher.
    pub(super) launcher: PathBuf,
    /// @brief Where the temporary directories of the targets are created.
    pub(super) temporary: PathBuf,
    /// @brief How many starts can be alive.
    pub(super) most: usize,
    /// @brief What can be started. Nothing changes it.
    pub(super) templates: Vec<Template>,
    /// @brief What looks for the orphans.
    pub(super) supervisor: Supervisor,
    /// @brief The launchers that are not reaped, with their numbers.
    pub(super) alive: Vec<(u32, Running)>,
    /// @brief The number of the next start.
    pub(super) next: u32,
    /// @brief What the targets can use, where Landlock hides files.
    pub(super) places: Places,
}

/// @brief How often the places are looked for. A directory that changes at each start
/// makes it useless to keep them.
const MOST_SEARCHES: u32 = 16;

/// @brief What every target can use, kept from one start to the next.
///
/// The fuzzer has no part in it: it comes from the orders, which were there before.
#[derive(Debug)]
pub(super) struct Places {
    /// @brief Where the targets run. `None` if nothing can be kept.
    sandbox: Option<Sandbox>,
    /// @brief What was found the last time.
    kept: Option<Kept>,
    /// @brief How often it was looked for.
    searches: u32,
}

impl Places {
    /// @brief Finds out whether something can be kept.
    ///
    /// @param templates What can be started. All of it has to run in the same sandbox.
    ///
    /// @return It. Nothing was looked for yet.
    pub(super) fn of(templates: &[Template]) -> Self {
        let mut sandboxes = templates.iter().map(Template::sandbox);
        let first = sandboxes.next().flatten();
        let is_same = sandboxes.all(|other| other == first);
        Self {
            sandbox: first.filter(|sandbox| is_same && sandbox.hiding() == Some(Hiding::Landlock)),
            kept: None,
            searches: 0,
        }
    }

    /// @brief Makes the rules of Landlock for a start.
    ///
    /// @return A new set, which nobody else has. `None` if the launcher has to do it. That
    /// is also so after an error, because the launcher can say what it is.
    pub(super) fn rules(&mut self) -> Option<OwnedFd> {
        let sandbox = self.sandbox.as_ref()?;
        let landlock = sandbox.landlock()?;
        if !self.kept.as_ref().is_some_and(Kept::is_current) {
            self.kept = None;
            if self.searches == MOST_SEARCHES {
                self.sandbox = None;
                return None;
            }
            self.searches += 1;
            self.kept = Kept::find(sandbox);
        }
        self.kept.as_ref()?.rules(landlock).ok()
    }
}

impl Server {
    /// @brief Does what the fuzzer asks, until it ends.
    ///
    /// @post Nothing that it started is running.
    pub(super) fn serve(mut self) {
        let mut open = self.answer(Answer::Ready, None);
        while open.is_some() {
            open = self.step();
        }
        // It kills each of them, and waits for it.
        self.alive.clear();
        for _ in 0..LAST_SWEEPS {
            if self
                .supervisor
                .reap_orphans()
                .is_ok_and(|sweep| sweep.complete)
            {
                break;
            }
        }
    }

    /// @brief Waits for something to happen, and does what follows from it.
    ///
    /// @return `None` if the fuzzer has ended, closed the connection or sent garbage.
    fn step(&mut self) -> Option<()> {
        let mut watched = vec![
            PollFd::new(&self.engine, PollFlags::IN),
            PollFd::new(&self.socket, PollFlags::IN),
        ];
        let processes = self.alive.iter().map(|(_, running)| running.pidfd());
        watched.extend(processes.map(|pidfd| PollFd::new(pidfd, PollFlags::IN)));
        poll_until(&mut watched, None).ok()?;
        let mut happened = watched.iter().map(|one| !one.revents().is_empty());
        let engine_ended = happened.next()?;
        let asked = happened.next()?;
        let ended: Vec<u32> = happened
            .zip(&self.alive)
            .filter_map(|(ended, (number, _))| ended.then_some(*number))
            .collect();
        if engine_ended {
            return None;
        }
        for number in ended {
            self.finish(number)?;
        }
        if asked {
            let (request, descriptors) = message::receive(&self.socket).ok()??;
            self.obey(request, descriptors)?;
        }
        Some(())
    }

    /// @brief Does what a request says.
    ///
    /// @param request The request.
    ///
    /// @param descriptors What came with it.
    ///
    /// @return `None` if the fuzzer that this one trusts does not send it, or has ended.
    fn obey(&mut self, request: Request, descriptors: Vec<OwnedFd>) -> Option<()> {
        match request {
            Request::Start(template) => self.start(template, descriptors),
            _ if !descriptors.is_empty() => None,
            Request::Kill(number) => self.finish(number),
            Request::Sweep => {
                let count = |count: usize| u32::try_from(count).unwrap_or(u32::MAX);
                let answer = match self.supervisor.reap_orphans() {
                    Ok(sweep) => Answer::Swept {
                        killed: count(sweep.killed),
                        rounds: count(sweep.rounds),
                        complete: sweep.complete,
                    },
                    Err(error) => Answer::NotSwept(errno(&error)),
                };
                self.answer(answer, None)
            }
        }
    }

    /// @brief Starts what a template says.
    ///
    /// @param template The number of the template.
    ///
    /// @param descriptors What the target gets.
    ///
    /// @return `None` if there is no such template, or these are not the descriptors that
    /// it takes.
    fn start(&mut self, template: u32, descriptors: Vec<OwnedFd>) -> Option<()> {
        let template = self.templates.get(usize::try_from(template).ok()?)?;
        let mut places = descriptors.iter().enumerate();
        if descriptors.len() != template.shape().descriptors()
            || !places.all(|(place, descriptor)| fits(place, descriptor))
        {
            return None;
        }
        if self.alive.len() >= self.most {
            return self.answer(Answer::Refused(Refusal::Busy, 0), None);
        }
        let rules = self.places.rules();
        let started = template.start(&self.launcher, &self.temporary, descriptors, rules);
        let running = match started {
            Ok(running) => running,
            Err(error) => return self.answer(refusal(error), None),
        };
        // After four thousand million starts the numbers begin again.
        while self.alive.iter().any(|(number, _)| *number == self.next) {
            self.next = self.next.wrapping_add(1);
        }
        let number = self.next;
        self.next = number.wrapping_add(1);
        let answer = Answer::Started {
            number,
            pid: running.id(),
        };
        let sent = self.answer(answer, Some(running.pidfd()));
        self.alive.push((number, running));
        sent
    }

    /// @brief Reaps a start, and kills it if it has not ended.
    ///
    /// @param number Its number. One that is unknown, or was reaped, is no error: the
    /// fuzzer can ask before it reads that it ended.
    ///
    /// @return `None` if the fuzzer has ended.
    fn finish(&mut self, number: u32) -> Option<()> {
        let place = self.alive.iter().position(|(known, _)| *known == number);
        let Some(place) = place else {
            return Some(());
        };
        let (_, running) = self.alive.swap_remove(place);
        let answer = match running.wait(Duration::ZERO) {
            Ok(exit) => Answer::Ended(number, exit),
            Err(error) => Answer::Lost(number, errno(&error)),
        };
        self.answer(answer, None)
    }

    /// @brief Sends an answer.
    ///
    /// @param answer The answer.
    ///
    /// @param descriptor What goes with it.
    ///
    /// @return `None` if nobody reads it.
    fn answer(&self, answer: Answer, descriptor: Option<&OwnedFd>) -> Option<()> {
        let descriptor = descriptor.map(|descriptor| descriptor.as_fd());
        message::send(&self.socket, answer, descriptor.as_slice()).ok()
    }
}

/// @brief Tells whether a descriptor can be given to a start at a place.
///
/// A target gets pipes and memory files, and nothing else:
///
/// * Landlock lets a confined process open any path only to refer to it, with `O_PATH`.
///   If a target got such a descriptor, it could read what its sandbox hides, below a
///   directory or in a file.
/// * A socket can carry any descriptor later, such a one too. So the only socket of a
///   start is the connection to the launcher, which reads bytes from it and no
///   descriptor, and closes it before the target runs.
///
/// @param place The place of the descriptor in the request.
///
/// @param descriptor The descriptor.
///
/// @return Whether it is of the kind that this place takes.
fn fits(place: usize, descriptor: &OwnedFd) -> bool {
    let flags = rustix::fs::fcntl_getfl(descriptor);
    let stat = rustix::fs::fstat(descriptor);
    let (Ok(flags), Ok(stat)) = (flags, stat) else {
        return false;
    };
    let is_kind = match FileType::from_raw_mode(stat.st_mode) {
        FileType::Socket => place == LINK,
        FileType::Fifo => place != LINK,
        // A memory file has no name anywhere.
        FileType::RegularFile => place != LINK && stat.st_nlink == 0,
        _ => false,
    };
    is_kind && !flags.contains(OFlags::PATH)
}

/// @brief Gives the number of an error, with the same kind.
///
/// @param error The error.
///
/// @return The number.
pub(super) fn errno(error: &io::Error) -> i32 {
    match (error.raw_os_error(), error.kind()) {
        (Some(errno), _) => errno,
        (None, io::ErrorKind::TimedOut) => libc::ETIMEDOUT,
        (None, io::ErrorKind::Unsupported) => libc::EOPNOTSUPP,
        _ => libc::EIO,
    }
}
