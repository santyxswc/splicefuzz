/*
 * @file spawn.rs
 * @brief Starts a target, waits for it, and ends everything it left behind.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

//! @brief Starts a target, waits for it, and ends everything it left behind.
//!
//! A target has three ways to outlive its own end: descendants in its process
//! group, descendants that left the group, and the end of the fuzzer. The
//! first are killed with the group in [`Running::wait`], the second are
//! adopted by this process and killed in [`Supervisor::reap_orphans`], and for
//! the third the kernel kills the target when the thread that started it ends.
//!
//! What is not covered yet, because it needs a PID namespace (ADR 0009):
//! descendants of the target when the fuzzer itself is killed, and a target
//! that creates processes faster than they are killed.

use std::error::Error;
use std::ffi::OsString;
use std::os::fd::{AsFd as _, OwnedFd};
use std::os::unix::process::CommandExt as _;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};
use std::{fmt, io};

use rustix::event::{PollFd, PollFlags, Timespec};
use rustix::io::Errno;
use rustix::process::{Pid, PidfdFlags, WaitId, WaitIdOptions, WaitIdStatus};
use splicefuzz_core::Signal;

mod child;
mod orphans;

pub use child::Protection;
use child::{Child, Failure};
pub use orphans::Sweep;

/// @brief Longest wait for a process that was sent a SIGKILL. It ends at once
/// unless the kernel has it in a wait that nothing interrupts, such as a file
/// system that does not answer.
const GRACE: Duration = Duration::from_secs(10);

/// @brief Longest single call to `poll`. A longer wait is several calls, so
/// that no duration is too large for the kernel.
const LONGEST_POLL: Duration = Duration::from_secs(3600);

/// @brief The children that this process started and has not reaped yet.
///
/// There is one list for the process, because the kernel has one list of
/// children for the process: two supervisors with a list each would kill the
/// targets of the other.
static REGISTRY: Mutex<Vec<Pid>> = Mutex::new(Vec::new());

/// @brief Takes the lock of the registry.
///
/// Whoever holds it is the only one that starts or reaps children.
///
/// @return The registered children.
pub(crate) fn registry() -> MutexGuard<'static, Vec<Pid>> {
    // The list is changed by single calls that leave it complete, so it is
    // valid even if a thread panicked while it held the lock.
    REGISTRY.lock().unwrap_or_else(PoisonError::into_inner)
}

/// @brief Whether the target may leave a core dump when it crashes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CoreDumps {
    /// @brief No core dump, and no program of the system is started for it.
    ///
    /// The limit is 1 and not 0: if the host sends core dumps to a program, the
    /// kernel starts it even with a limit of 0, and 1 is the value that it
    /// treats as an order not to.
    ///
    /// @note If the hard limit of this process is already 0, it cannot be
    /// raised to 1 and stays at 0. Core dumps to a file are then suppressed,
    /// and those to a program are not.
    #[default]
    Suppress,
    /// @brief The limits of this process apply.
    Allow,
}

/// @brief How much a target may use.
///
/// Each limit is the soft and the hard one, so the target cannot raise it, and
/// its descendants inherit it. What is not limited here keeps the limit of this
/// process.
///
/// @note Without privileges a limit cannot be above the hard limit of this
/// process. The start then fails with [`SpawnError::Protect`].
/// [`probe::hard_limits`](crate::probe::hard_limits) gives that one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Limits {
    /// @brief Most bytes of one file that it writes. At the limit it gets SIGXFSZ,
    /// which ends it, or the error `EFBIG` if it ignores the signal.
    ///
    /// Memory files count too, also the one of [`Launch::stderr`]. Shared memory
    /// that is written through a mapping does not.
    pub file_size: Option<u64>,
    /// @brief Most bytes of address space. An allocation over it fails. It counts
    /// what is reserved, also if it is never used.
    ///
    /// @warning AddressSanitizer and its relatives reserve terabytes when they
    /// start, and end the program if they cannot.
    pub address_space: Option<u64>,
}

/// @brief What to start, and with what.
#[derive(Debug)]
pub struct Launch {
    /// @brief The program. A name without a slash is a file of the working
    /// directory: `PATH` is not searched.
    pub program: PathBuf,
    /// @brief Its arguments, without the name of the program.
    pub args: Vec<OsString>,
    /// @brief Its whole environment. Nothing is inherited.
    pub env: Vec<(OsString, OsString)>,
    /// @brief Its standard input. `None` is `/dev/null`.
    pub stdin: Option<OwnedFd>,
    /// @brief Its standard output. `None` is `/dev/null`.
    pub stdout: Option<OwnedFd>,
    /// @brief Its standard error.
    pub stderr: OwnedFd,
    /// @brief Descriptors that are open in the target with the same number.
    /// Every other descriptor of this process is closed there.
    pub inherit: Vec<OwnedFd>,
    /// @brief Whether it may leave a core dump.
    pub core_dumps: CoreDumps,
    /// @brief How much it may use.
    pub limits: Limits,
}

/// @brief Why a target could not be started.
///
/// None of these says anything about the input.
#[derive(Debug)]
#[non_exhaustive]
pub enum SpawnError {
    /// @brief The program, an argument or a variable has a zero byte, which the
    /// kernel would take for its end.
    ZeroByte,
    /// @brief The system could not create or supervise the process.
    Process(io::Error),
    /// @brief The process was created and could not be protected, so the
    /// program was not executed.
    Protect {
        /// @brief What could not be applied.
        protection: Protection,
        /// @brief The reason.
        source: io::Error,
    },
    /// @brief The kernel refused to execute the program: it does not exist, it
    /// is not executable, or it is not a program for this machine.
    Execute(io::Error),
}

impl fmt::Display for SpawnError {
    /// @brief Writes the error without its cause, which is the source.
    ///
    /// @param f Destination.
    ///
    /// @return The result of writing.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroByte => f.write_str("the command or its environment has a zero byte"),
            Self::Process(_) => f.write_str("the process could not be created"),
            Self::Protect { protection, .. } => {
                write!(f, "the new process could not be protected: {protection}")
            }
            Self::Execute(_) => f.write_str("the program could not be executed"),
        }
    }
}

impl Error for SpawnError {
    /// @brief Gives the error of the system.
    ///
    /// @return `None` for a zero byte, which is found before asking the system.
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::ZeroByte => None,
            Self::Process(source) | Self::Protect { source, .. } | Self::Execute(source) => {
                Some(source)
            }
        }
    }
}

/// @brief How a target ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Exit {
    /// @brief It exited with this code.
    Code(u8),
    /// @brief This signal ended it.
    Signal(Signal),
    /// @brief It was running at the deadline, and was killed.
    TimedOut,
}

/// @brief The right to start targets, with this process as the one that adopts
/// what they leave behind.
///
/// @warning From [`Supervisor::install`] on, every child of this process has to
/// be started with [`Supervisor::spawn`]. [`Supervisor::reap_orphans`] takes any
/// other child for the orphan of a target and kills it.
#[derive(Debug, Clone, Copy)]
pub struct Supervisor {
    /// @brief Keeps the type from being built without [`Supervisor::install`].
    _installed: (),
}

impl Supervisor {
    /// @brief Makes this process the one that adopts the orphans of its
    /// descendants.
    ///
    /// It can be called several times and from several threads. All the
    /// supervisors of a process share the same list of children.
    ///
    /// @return The supervisor.
    ///
    /// @retval `Err(_)` The kernel does not support it.
    pub fn install() -> io::Result<Self> {
        rustix::process::set_child_subreaper(Some(rustix::process::getpid()))?;
        Ok(Self { _installed: () })
    }

    /// @brief Starts a target in a process group of its own.
    ///
    /// Before the program is executed, the new process asks to be killed when
    /// this one ends, gives up the right to gain privileges, limits its core
    /// dumps and what else it may use, and keeps only the descriptors that it was
    /// given.
    ///
    /// @param launch What to start.
    ///
    /// @return The target, already running the program.
    ///
    /// @retval `Err(SpawnError::ZeroByte)` A string has a zero byte.
    ///
    /// @retval `Err(SpawnError::Process(_))` The process cannot be created.
    ///
    /// @retval `Err(SpawnError::Protect { .. })` A protection is not available.
    ///
    /// @retval `Err(SpawnError::Execute(_))` The program cannot be executed.
    ///
    /// @warning The kernel ties the end of the target to the thread that calls
    /// this, not to the process. If that thread ends, the target is killed, and
    /// it looks like a crash with SIGKILL. Start targets from a thread that
    /// outlives them.
    ///
    /// @example
    ///
    /// ```
    /// use std::time::Duration;
    ///
    /// use splicefuzz_os::memfd::CappedCapture;
    /// use splicefuzz_os::spawn::{CoreDumps, Exit, Launch, Limits, Supervisor};
    ///
    /// let capture = CappedCapture::new(4096)?;
    /// let supervisor = Supervisor::install()?;
    /// let running = supervisor.spawn(Launch {
    ///     program: "/bin/sh".into(),
    ///     args: vec!["-c".into(), "echo hello >&2; exit 3".into()],
    ///     env: Vec::new(),
    ///     stdin: None,
    ///     stdout: None,
    ///     stderr: capture.writer()?,
    ///     inherit: Vec::new(),
    ///     core_dumps: CoreDumps::Suppress,
    ///     limits: Limits { file_size: Some(1 << 20), address_space: None },
    /// })?;
    /// assert_eq!(running.wait(Duration::from_secs(60))?, Exit::Code(3));
    /// assert_eq!(capture.contents()?, b"hello\n");
    /// assert!(supervisor.reap_orphans()?.complete);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn spawn(&self, launch: Launch) -> Result<Running, SpawnError> {
        let child =
            Child::new(&launch, rustix::process::getpid()).map_err(|_| SpawnError::ZeroByte)?;
        // The closure executes the program itself, so this command is only the
        // means to create the process and to connect its descriptors. Left to
        // the library, a file that is not a program would be given to `/bin/sh`
        // (execvp does that), and its exit code would pass for a verdict.
        let mut command = Command::new(&launch.program);
        command
            .env_clear()
            .process_group(0)
            .stdin(launch.stdin.map_or_else(Stdio::null, Stdio::from))
            .stdout(launch.stdout.map_or_else(Stdio::null, Stdio::from))
            .stderr(launch.stderr);
        let inherit = launch.inherit;
        // SAFETY: Between fork and exec only async-signal-safe functions may
        // run, because another thread may have held any lock at the fork.
        // `Child::enter` only makes system calls and allocates nothing.
        unsafe { command.pre_exec(move || Err(child.enter(&inherit))) };

        // The lock covers the creation and the registration: a sweep in between
        // would take the new process for an orphan.
        let mut children = registry();
        let mut process = command
            .spawn()
            .map_err(|error| match Failure::decode(&error) {
                Some(Failure::Protect(protection, source)) => {
                    SpawnError::Protect { protection, source }
                }
                Some(Failure::Execute(source)) => SpawnError::Execute(source),
                None => SpawnError::Process(error),
            })?;
        let pid = Pid::from_child(&process);
        match rustix::process::pidfd_open(pid, PidfdFlags::empty()) {
            Ok(pidfd) => {
                children.push(pid);
                Ok(Running {
                    pid,
                    pidfd,
                    reaped: false,
                })
            }
            Err(error) => {
                // Without a pidfd there is no wait with a deadline. A process
                // that was just created and is ours can be killed and reaped.
                let _ = process.kill();
                let _ = process.wait();
                Err(SpawnError::Process(error.into()))
            }
        }
    }

    /// @brief Kills the descendants of past targets that left their process
    /// group.
    ///
    /// When a process ends, its children pass to this process. The ones that it
    /// did not start are killed and reaped, and their own children follow in
    /// the next round, until a round finds none.
    ///
    /// @return What was found.
    ///
    /// @retval `Err(_)` With the kind [`io::ErrorKind::Unsupported`], the kernel
    /// does not list the children of a process. With any other kind, the list
    /// cannot be read or an orphan cannot be watched.
    ///
    /// @note The orphan of a target that is still running, started by another
    /// thread, is killed too: nothing tells which target an orphan comes from.
    ///
    /// @note The kernel lists the children of each thread. If a thread of this
    /// process ends during the listing, an orphan that it had adopted can be
    /// missed, and the next sweep finds it.
    pub fn reap_orphans(&self) -> io::Result<Sweep> {
        orphans::sweep(&registry(), orphans::TASKS, orphans::MAX_ROUNDS)
    }
}

/// @brief A target that was started and not reaped yet.
///
/// Dropping it kills the target and its process group.
///
/// @invariant Until `reaped` is set, the process is a child of this one that
/// nobody has reaped, so its PID, which is also the number of its group, cannot
/// have been given to another process.
#[derive(Debug)]
pub struct Running {
    /// @brief The process, which leads a group with the same number.
    pid: Pid,
    /// @brief Descriptor of the process, readable when it ends.
    pidfd: OwnedFd,
    /// @brief Whether it has left the registry.
    reaped: bool,
}

impl Running {
    /// @brief Gives the PID of the target.
    ///
    /// @return The PID, which is also the number of its process group.
    #[must_use]
    pub fn id(&self) -> u32 {
        self.pid.as_raw_nonzero().get().unsigned_abs()
    }

    /// @brief Gives the descriptor that is readable when the target has ended.
    ///
    /// @return The descriptor.
    pub(crate) fn pidfd(&self) -> &OwnedFd {
        &self.pidfd
    }

    /// @brief Waits for the target to end, and ends its process group.
    ///
    /// @param timeout How long it may run, counted from this call.
    ///
    /// @return How it ended. At the deadline it is [`Exit::TimedOut`], even if
    /// the target ends by itself before the signal reaches it.
    ///
    /// @retval `Err(_)` The kernel does not let it be watched, or it did not end
    /// after a SIGKILL. The kind is then [`io::ErrorKind::TimedOut`].
    ///
    /// @post No process of the group is running.
    pub fn wait(mut self, timeout: Duration) -> io::Result<Exit> {
        let ended = await_end(&self.pidfd, timeout)?;
        self.kill();
        let status = self.reap(GRACE)?;
        if ended {
            exit(&status)
        } else {
            Ok(Exit::TimedOut)
        }
    }

    /// @brief Sends SIGKILL to the process group and to the target.
    fn kill(&self) {
        // The group can only be missing if every process has left it, and
        // permission can only be missing for a process with more privileges,
        // which a target cannot create. There is nothing to do about either.
        let _ = rustix::process::kill_process_group(self.pid, rustix::process::Signal::KILL);
        // The leader can move to the group of one of its children.
        let _ = rustix::process::pidfd_send_signal(&self.pidfd, rustix::process::Signal::KILL);
    }

    /// @brief Reaps the target and removes it from the registry.
    ///
    /// @param grace How long to wait for its end.
    ///
    /// @return Its status.
    ///
    /// @retval `Err(_)` It did not end in time, or the status is not available.
    ///
    /// @post The target is no longer registered. If it did not end, the next
    /// sweep takes it for an orphan.
    fn reap(&mut self, grace: Duration) -> io::Result<WaitIdStatus> {
        let waited = await_end(&self.pidfd, grace);
        // Both steps are under the lock. Otherwise a sweep in between would
        // find a child that is not registered and reap it first.
        let mut children = registry();
        children.retain(|child| *child != self.pid);
        self.reaped = true;
        waited?;
        rustix::process::waitid(
            WaitId::PidFd(self.pidfd.as_fd()),
            WaitIdOptions::EXITED | WaitIdOptions::NOHANG,
        )?
        .ok_or_else(|| io::ErrorKind::TimedOut.into())
    }
}

impl Drop for Running {
    /// @brief Kills and reaps a target that nobody waited for.
    fn drop(&mut self) {
        if !self.reaped {
            self.kill();
            let _ = self.reap(GRACE);
        }
    }
}

/// @brief Waits until a process ends.
///
/// @param pidfd Descriptor of the process.
///
/// @param timeout How long to wait.
///
/// @return Whether it ended in time.
///
/// @retval `Err(_)` The descriptor cannot be polled.
fn await_end(pidfd: &OwnedFd, timeout: Duration) -> io::Result<bool> {
    let mut descriptors = [PollFd::new(pidfd, PollFlags::IN)];
    // Without a deadline if it is beyond what the clock can count.
    poll_until(&mut descriptors, Instant::now().checked_add(timeout))
}

/// @brief Waits until something happens to one of some descriptors.
///
/// @param\[in,out\] descriptors What to wait for, and what happened.
///
/// @param deadline When to give up. `None` is never.
///
/// @return Whether something happened in time.
///
/// @retval `Err(_)` The descriptors cannot be polled.
pub(crate) fn poll_until(
    descriptors: &mut [PollFd<'_>],
    deadline: Option<Instant>,
) -> io::Result<bool> {
    loop {
        let left = deadline.map_or(LONGEST_POLL, |deadline| {
            deadline.saturating_duration_since(Instant::now())
        });
        let wait = Timespec::try_from(left.min(LONGEST_POLL)).map_err(io::Error::other)?;
        match rustix::event::poll(descriptors, Some(&wait)) {
            Ok(0) if left.is_zero() => return Ok(false),
            Ok(0) | Err(Errno::INTR) => {}
            Ok(_) => return Ok(true),
            Err(error) => return Err(error.into()),
        }
    }
}

/// @brief Interprets the status of a process that ended by itself.
///
/// @param status The status.
///
/// @return The exit code or the signal.
///
/// @retval `Err(_)` It is neither, which the kernel does not document.
fn exit(status: &WaitIdStatus) -> io::Result<Exit> {
    let code = status
        .exit_status()
        .and_then(|code| u8::try_from(code).ok());
    let signal = status
        .terminating_signal()
        .and_then(|signal| u8::try_from(signal).ok())
        .and_then(Signal::new);
    code.map(Exit::Code)
        .or(signal.map(Exit::Signal))
        .ok_or_else(|| io::ErrorKind::InvalidData.into())
}

#[cfg(test)]
mod tests;
