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
//! Two things need the PID namespace of a [`Sandbox`], and are not covered without
//! one (ADR 0015): descendants of the target when the fuzzer itself is killed, and a
//! target that creates processes faster than they are killed. With one, a target is
//! started by the launcher, and everything ends with it.
//!
//! A process that is going to confine itself cannot start anything afterwards. It leaves
//! that to an [`Auxiliary`] process, and its targets are started, waited for and swept
//! through that one with the same functions.
//!
//! [`Auxiliary`]: crate::auxiliary::Auxiliary

use std::error::Error;
use std::ffi::OsString;
use std::os::fd::{AsFd as _, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};
use std::{fmt, io};

use rustix::event::{PollFd, PollFlags, Timespec};
use rustix::io::Errno;
use rustix::process::{Pid, PidfdFlags, WaitId, WaitIdOptions, WaitIdStatus};
use splicefuzz_core::Signal;

use crate::auxiliary::Auxiliary;
use crate::sandbox::landlock::Rules;
use crate::sandbox::scratch::{Abandoned, Scratch};
use crate::sandbox::template::Template;
use crate::sandbox::{self, Confinement, Layer, Link, Message, Sandbox, Trouble};

mod child;
mod orphans;

use child::Child;
pub(crate) use child::Failure;
pub use child::Protection;
pub use orphans::Sweep;

/// @brief Longest wait for a process that was sent a SIGKILL. It ends at once
/// unless the kernel has it in a wait that nothing interrupts, such as a file
/// system that does not answer.
pub(crate) const GRACE: Duration = Duration::from_secs(10);

/// @brief Longest wait for the launcher to execute the program. It needs some
/// milliseconds, and more only if a file system does not answer.
pub(crate) const LONGEST_START: Duration = Duration::from_secs(60);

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

/// @brief An argument, or the value of a variable.
///
/// A target is told where a descriptor is by its number, and the number is only known
/// when the target starts. So whoever describes the start names the descriptor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Word {
    /// @brief This text.
    Text(OsString),
    /// @brief The number of the descriptor with this place in [`Launch::inherit`].
    NumberOf(usize),
    /// @brief A path that leads the target to that descriptor, after this text.
    PathOf(&'static str, usize),
}

impl Word {
    /// @brief Writes the word.
    ///
    /// @param number Gives the number of a descriptor in the target, by its place.
    ///
    /// @return The text, or `None` if there is no such descriptor.
    pub(crate) fn written(&self, number: impl Fn(usize) -> Option<i32>) -> Option<OsString> {
        Some(match self {
            Self::Text(text) => text.clone(),
            Self::NumberOf(place) => number(*place)?.to_string().into(),
            Self::PathOf(before, place) => {
                format!("{before}/proc/self/fd/{}", number(*place)?).into()
            }
        })
    }
}

impl<T: Into<OsString>> From<T> for Word {
    /// @brief Takes a text.
    ///
    /// @param text The text.
    ///
    /// @return The word.
    fn from(text: T) -> Self {
        Self::Text(text.into())
    }
}

/// @brief What to start, without the descriptors: what is the same each time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    /// @brief As [`Launch::program`].
    pub program: PathBuf,
    /// @brief As [`Launch::args`].
    pub args: Vec<Word>,
    /// @brief As [`Launch::env`].
    pub env: Vec<(OsString, Word)>,
    /// @brief Whether it gets a standard input that is not `/dev/null`.
    pub stdin: bool,
    /// @brief Whether it gets a standard output that is not `/dev/null`.
    pub stdout: bool,
    /// @brief How many descriptors it inherits besides.
    pub inherit: usize,
    /// @brief As [`Launch::core_dumps`].
    pub core_dumps: CoreDumps,
    /// @brief As [`Launch::limits`].
    pub limits: Limits,
}

/// @brief What to start, and with what.
#[derive(Debug)]
pub struct Launch {
    /// @brief The program. A name without a slash is a file of the working
    /// directory: `PATH` is not searched.
    pub program: PathBuf,
    /// @brief Its arguments, without the name of the program.
    pub args: Vec<Word>,
    /// @brief Its whole environment. Nothing is inherited.
    pub env: Vec<(OsString, Word)>,
    /// @brief Its standard input. `None` is `/dev/null`.
    pub stdin: Option<OwnedFd>,
    /// @brief Its standard output. `None` is `/dev/null`.
    pub stdout: Option<OwnedFd>,
    /// @brief Its standard error.
    pub stderr: OwnedFd,
    /// @brief Descriptors that are open in the target. Every other descriptor of this
    /// process is closed there.
    ///
    /// Without a sandbox they have the same number there. In one they have the numbers
    /// from 3 on, in this order. [`Word`] names them in both cases.
    pub inherit: Vec<OwnedFd>,
    /// @brief Whether it may leave a core dump.
    pub core_dumps: CoreDumps,
    /// @brief How much it may use.
    pub limits: Limits,
}

impl Launch {
    /// @brief Joins what is the same each time with what is not.
    ///
    /// @param plan What to start.
    ///
    /// @param stdin Its standard input, if the plan says that it has one.
    ///
    /// @param stderr Its standard error.
    ///
    /// @param inherit The descriptors that it inherits, as many as the plan says.
    ///
    /// @return What to start, without a standard output.
    #[must_use]
    pub fn of(plan: Plan, stdin: Option<OwnedFd>, stderr: OwnedFd, inherit: Vec<OwnedFd>) -> Self {
        Self {
            program: plan.program,
            args: plan.args,
            env: plan.env,
            stdin,
            stdout: None,
            stderr,
            inherit,
            core_dumps: plan.core_dumps,
            limits: plan.limits,
        }
    }

    /// @brief Separates what is the same each time from the descriptors.
    ///
    /// @param link The end of the launcher of a [`Link`].
    ///
    /// @return The plan, and the descriptors in the order in which a [`Template`] takes
    /// them.
    pub(crate) fn split(self, link: OwnedFd) -> (Plan, Vec<OwnedFd>) {
        let plan = Plan {
            program: self.program,
            args: self.args,
            env: self.env,
            stdin: self.stdin.is_some(),
            stdout: self.stdout.is_some(),
            inherit: self.inherit.len(),
            core_dumps: self.core_dumps,
            limits: self.limits,
        };
        let descriptors = [self.stderr, link]
            .into_iter()
            .chain(self.stdin)
            .chain(self.stdout)
            .chain(self.inherit);
        (plan, descriptors.collect())
    }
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
    /// @brief A step of the confinement failed, so the program was not executed.
    Confine {
        /// @brief The step.
        step: Confinement,
        /// @brief What it is about, if it is about a path.
        path: Option<PathBuf>,
        /// @brief The reason.
        source: io::Error,
    },
    /// @brief The launcher could not be started, or ended before it executed the
    /// program.
    Launcher(io::Error),
    /// @brief The auxiliary process could not be started, does not answer, or has ended.
    /// With [`AuxiliaryLost`](crate::auxiliary::AuxiliaryLost) inside, nothing can be started any more.
    Auxiliary(io::Error),
    /// @brief The auxiliary process was not told about this start when it was created,
    /// and takes no other.
    Unplanned,
    /// @brief The auxiliary process has as many targets alive as it may.
    Busy,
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
            Self::Confine { step, path, .. } => {
                write!(f, "the sandbox could not be prepared: cannot {step}")?;
                if let Some(path) = path {
                    let path = path.as_os_str().as_bytes();
                    write!(f, " ({})", splicefuzz_core::Escaped::truncated(path, 4096))?;
                }
                if *step == Confinement::Crowded {
                    f.write_str(", so only `--sandbox off` can run the target")?;
                }
                Ok(())
            }
            Self::Launcher(_) => f.write_str("the launcher of the sandbox does not work"),
            Self::Auxiliary(_) => {
                f.write_str("the auxiliary process, which starts the targets, does not work")
            }
            Self::Unplanned => f.write_str("the auxiliary process does not know this start"),
            Self::Busy => f.write_str("too many targets are alive at the same time"),
        }
    }
}

impl From<Failure> for SpawnError {
    /// @brief Names what failed in the new process.
    ///
    /// @param failure What it said.
    ///
    /// @return The error.
    fn from(failure: Failure) -> Self {
        match failure {
            Failure::Protect(protection, source) => Self::Protect { protection, source },
            Failure::Restrict(source) => Self::Confine {
                step: Confinement::Restrict,
                path: None,
                source,
            },
            Failure::Execute(source) => Self::Execute(source),
        }
    }
}

impl Error for SpawnError {
    /// @brief Gives the error of the system.
    ///
    /// @return `None` for what is found before asking the system.
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::ZeroByte | Self::Unplanned | Self::Busy => None,
            Self::Process(source)
            | Self::Protect { source, .. }
            | Self::Execute(source)
            | Self::Confine { source, .. }
            | Self::Launcher(source)
            | Self::Auxiliary(source) => Some(source),
        }
    }
}

/// @brief The launcher ended and did not say how the target had ended.
///
/// Somebody killed it, or the kernel did because there was no memory. A target cannot
/// cause it: whatever the target does, the launcher sees its end and tells it over a
/// connection that the target does not have. So this is never a verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LauncherLost;

impl fmt::Display for LauncherLost {
    /// @brief Writes what happened.
    ///
    /// @param f Destination.
    ///
    /// @return The result of writing.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(
            "the launcher of the target was killed from outside, so nobody knows how the target \
             ended",
        )
    }
}

impl Error for LauncherLost {}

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
#[derive(Debug, Clone)]
pub struct Supervisor {
    /// @brief Where the targets run. `None` is where this process runs.
    sandbox: Option<Arc<Sandbox>>,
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
        Ok(Self { sandbox: None })
    }

    /// @brief Starts the targets in a sandbox from now on.
    ///
    /// @param sandbox The sandbox. `None`, or one without layers, is none.
    ///
    /// @return The supervisor.
    #[must_use]
    pub fn within(self, sandbox: Option<Sandbox>) -> Self {
        let sandbox = sandbox.filter(|sandbox| !sandbox.layers().is_empty());
        Self {
            sandbox: sandbox.map(Arc::new),
        }
    }

    /// @brief Gives the sandbox.
    ///
    /// @return `None` if targets run where this process does.
    #[must_use]
    pub fn sandbox(&self) -> Option<&Sandbox> {
        self.sandbox.as_deref()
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
    /// @retval `Err(SpawnError::Confine { .. })` A layer of the sandbox cannot be
    /// used. The program was not executed.
    ///
    /// @retval `Err(SpawnError::Launcher(_))` The launcher does not work.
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
        let Some(sandbox) = &self.sandbox else {
            return Self::start(launch);
        };
        let (link, theirs) = Link::pair().map_err(SpawnError::Process)?;
        let (plan, descriptors) = launch.split(theirs);
        let launcher = if let Some(auxiliary) = sandbox.auxiliary() {
            auxiliary.launch(&plan, descriptors)?
        } else {
            let template = Template::new(sandbox, &plan)?;
            template.start(sandbox.launcher(), &std::env::temp_dir(), descriptors, None)?
        };
        launcher.introduce(link, sandbox)
    }

    /// @brief Starts a program where this process runs.
    ///
    /// @param launch What to start.
    ///
    /// @return The program, already running.
    ///
    /// @retval `Err(_)` As [`Supervisor::spawn`], without what is about a sandbox.
    pub(crate) fn start(launch: Launch) -> Result<Running, SpawnError> {
        let child = Child::new(&launch, rustix::process::getpid())?;
        Self::create(launch, child)
    }

    /// @brief Starts a program that goes on when this process ends.
    ///
    /// @param launch What to start. It has to see by itself that this process ended.
    ///
    /// @return As [`Supervisor::start`].
    ///
    /// @retval `Err(_)` As [`Supervisor::start`].
    pub(crate) fn start_apart(launch: Launch) -> Result<Running, SpawnError> {
        let child = Child::new(&launch, rustix::process::getpid())?;
        Self::create(launch, child.apart())
    }

    /// @brief Creates a process that executes a program.
    ///
    /// @param launch What to start.
    ///
    /// @param child The same, prepared.
    ///
    /// @return As [`Supervisor::start`].
    ///
    /// @retval `Err(_)` As [`Supervisor::start`].
    fn create(launch: Launch, child: Child) -> Result<Running, SpawnError> {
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
                Some(failure) => failure.into(),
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
                    link: None,
                    inner: None,
                    scratch: None,
                    auxiliary: None,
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
    ///
    /// @note If an auxiliary process starts the targets, it is the one that adopts what
    /// they leave, and it does this.
    pub fn reap_orphans(&self) -> io::Result<Sweep> {
        if let Some(auxiliary) = self.sandbox().and_then(Sandbox::auxiliary) {
            return auxiliary.sweep();
        }
        let own = orphans::Numbers::Own;
        // They are taken before the sweep. The target of one that is left meanwhile, by
        // another thread, can have processes that this sweep did not see.
        let left = Abandoned::take();
        let sweep = orphans::sweep(&registry(), orphans::TASKS, own, orphans::MAX_ROUNDS)?;
        if sweep.complete {
            // Now nobody is left who could write in them.
            left.remove();
        }
        Ok(sweep)
    }

    /// @brief Kills what a target that goes on running has left.
    ///
    /// @param running The target. In a PID namespace of its own nothing can leave it, so
    /// the first process of the namespace is asked. If not, this is
    /// [`Supervisor::reap_orphans`], but an auxiliary process is not asked if the kernel
    /// says that it has no other child.
    ///
    /// @return What was found.
    ///
    /// @retval `Err(_)` The orphans cannot be searched for.
    pub fn reap_orphans_of(&self, running: &Running) -> io::Result<Sweep> {
        let Some(link) = &running.link else {
            if let Some((auxiliary, _)) = &running.auxiliary
                && auxiliary.has_only(running)
            {
                return Ok(Sweep {
                    killed: 0,
                    rounds: 1,
                    complete: true,
                });
            }
            return self.reap_orphans();
        };
        // It can wait as long as this for each process, and then it gives up.
        let (killed, rounds, complete) = link.sweep(GRACE.saturating_mul(2))?;
        let number = |number: u32| usize::try_from(number).unwrap_or(usize::MAX);
        Ok(Sweep {
            killed: number(killed),
            rounds: number(rounds),
            complete,
        })
    }
}

/// @brief A target that was started and not reaped yet.
///
/// Dropping it kills the target and its process group.
///
/// @invariant Until `reaped` is set, the process is a child of this one that
/// nobody has reaped, so its PID, which is also the number of its group, cannot
/// have been given to another process. If an auxiliary process started it, it is a child
/// of that one, and this one never sends it a signal.
#[derive(Debug)]
pub struct Running {
    /// @brief The process, which leads a group with the same number.
    pid: Pid,
    /// @brief Descriptor of the process, readable when it ends.
    pidfd: OwnedFd,
    /// @brief Whether it has left the registry.
    reaped: bool,
    /// @brief The connection to the launcher, if the process is one and the target is
    /// in a PID namespace.
    link: Option<Link>,
    /// @brief The PID of the target in its namespace, if it has one of its own.
    inner: Option<u32>,
    /// @brief The temporary directory of the target, if it is one of the host. It goes
    /// with the next sweep after this.
    scratch: Option<Scratch>,
    /// @brief Who started it, if it was not this process, and the number that it has
    /// there.
    auxiliary: Option<(Auxiliary, u32)>,
}

impl Running {
    /// @brief Describes a process that an auxiliary one started.
    ///
    /// @param auxiliary Who started it.
    ///
    /// @param number Its number there.
    ///
    /// @param pid Its PID.
    ///
    /// @param pidfd Its descriptor, to wait for its end.
    ///
    /// @return The process.
    pub(crate) fn elsewhere(auxiliary: Auxiliary, number: u32, pid: Pid, pidfd: OwnedFd) -> Self {
        Self {
            pid,
            pidfd,
            reaped: false,
            link: None,
            inner: None,
            scratch: None,
            auxiliary: Some((auxiliary, number)),
        }
    }

    /// @brief Gives it the temporary directory that goes with it.
    ///
    /// @param scratch The directory.
    ///
    /// @return The same process.
    pub(crate) fn with_scratch(mut self, scratch: Option<Scratch>) -> Self {
        self.scratch = scratch;
        self
    }

    /// @brief Waits until the launcher has started the target.
    ///
    /// @param link The connection to it.
    ///
    /// @param sandbox Where the target runs.
    ///
    /// @return The same process. It is the launcher, which ends as the target does, or
    /// the target itself without a PID namespace.
    ///
    /// @retval `Err(_)` The program was not executed. The launcher has ended.
    pub(crate) fn introduce(mut self, link: Link, sandbox: &Sandbox) -> Result<Self, SpawnError> {
        let refused = |code| {
            Failure::decode(&io::Error::from_raw_os_error(code)).map_or_else(
                || SpawnError::Launcher(io::ErrorKind::InvalidData.into()),
                SpawnError::from,
            )
        };
        let error = match link.receive(LONGEST_START) {
            Ok(Some(Message::Started(pid))) => {
                self.link = Some(link);
                self.inner = Some(pid);
                return Ok(self);
            }
            // The launcher is the target now, and has closed its end.
            Ok(None) if !sandbox.layers().has(Layer::Pid) => return Ok(self),
            Ok(None) => self.launcher_lost(),
            Ok(Some(Message::Failed(trouble @ Trouble { step, .. }))) => SpawnError::Confine {
                step,
                path: sandbox.path(trouble.index).map(Path::to_owned),
                source: trouble.error(),
            },
            Ok(Some(Message::Refused(code))) => refused(code),
            Ok(Some(_)) => SpawnError::Launcher(io::ErrorKind::InvalidData.into()),
            Err(error) => SpawnError::Launcher(error),
        };
        let scratch = self.scratch.take();
        drop(self);
        // Nobody has written in it, and nobody may sweep after this.
        if let Some(scratch) = scratch {
            scratch.remove();
        }
        Err(error)
    }

    /// @brief Finds out why a launcher ended before it said anything.
    ///
    /// @return That somebody killed it, or the auxiliary process, with which it dies.
    fn launcher_lost(&mut self) -> SpawnError {
        if let Some((auxiliary, number)) = &self.auxiliary {
            // This is its end too: what is known about it is taken here.
            self.reaped = true;
            if let Err(error) = auxiliary.finish(*number, true) {
                return SpawnError::Auxiliary(error);
            }
        }
        SpawnError::Launcher(io::Error::other(LauncherLost))
    }

    /// @brief Gives the PID of the process that this one started.
    ///
    /// @return The PID, which is also the number of its process group. In a sandbox it
    /// is the launcher.
    #[must_use]
    pub fn id(&self) -> u32 {
        self.pid.as_raw_nonzero().get().unsigned_abs()
    }

    /// @brief Gives the PID that the target has for itself.
    ///
    /// @return The number that `getpid` gives it, to compare with the one in a report.
    /// In a sandbox it means nothing outside of the namespace. Never send a signal to
    /// it.
    #[must_use]
    pub fn own_id(&self) -> u32 {
        self.inner.unwrap_or_else(|| self.id())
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
    /// after a SIGKILL. The kind is then [`io::ErrorKind::TimedOut`]. With
    /// [`LauncherLost`] inside, the launcher was killed by somebody else, and with
    /// [`AuxiliaryLost`](crate::auxiliary::AuxiliaryLost) the auxiliary process ended.
    ///
    /// @post No process of the group is running. After a deadline in a sandbox, the
    /// kernel is ending the others, and [`Supervisor::reap_orphans`] waits for them.
    pub fn wait(mut self, timeout: Duration) -> io::Result<Exit> {
        let ended = await_end(&self.pidfd, timeout)?;
        let exit = if let Some((auxiliary, number)) = &self.auxiliary {
            self.reaped = true;
            let exit = auxiliary.finish(*number, !ended)?;
            if !ended {
                return Ok(Exit::TimedOut);
            }
            exit
        } else {
            self.kill();
            let status = self.reap(GRACE)?;
            if !ended {
                return Ok(Exit::TimedOut);
            }
            exit(&status)?
        };
        match &self.link {
            Some(link) => confirm(link, exit),
            None => Ok(exit),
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
        if self.reaped {
            return;
        }
        if let Some((auxiliary, number)) = &self.auxiliary {
            let _ = auxiliary.finish(*number, true);
        } else {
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
pub(crate) fn await_end(pidfd: &OwnedFd, timeout: Duration) -> io::Result<bool> {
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

/// @brief Checks that the launcher ended as it said that the target had.
///
/// @param link The connection to it.
///
/// @param exit How it ended.
///
/// @return The same.
///
/// @retval `Err(_)` It said nothing, or something else.
fn confirm(link: &Link, exit: Exit) -> io::Result<Exit> {
    let lost = || io::Error::other(LauncherLost);
    // It has ended, so everything that it said is there. An answer to a sweep that
    // nobody waited for can come first.
    while let Some(message) = link.receive(GRACE).map_err(|_| lost())? {
        if let Message::Ended(ending) = message {
            let said = match ending {
                sandbox::Ending::Code(code) => Some(Exit::Code(code)),
                sandbox::Ending::Signal(number) => Signal::new(number).map(Exit::Signal),
            };
            return (said == Some(exit)).then_some(exit).ok_or_else(lost);
        }
    }
    Err(lost())
}

/// @brief Kills the children of process 1 of a sandbox, except the target.
///
/// @param target The target.
///
/// @param own_proc Whether `/proc` is the one of the namespace.
///
/// @return What was found.
///
/// @retval `Err(_)` They cannot be listed or watched.
pub(crate) fn sweep_inside(target: Pid, own_proc: bool) -> io::Result<Sweep> {
    let numbers = if own_proc {
        orphans::Numbers::Own
    } else {
        orphans::Numbers::Outside
    };
    orphans::sweep(&[target], orphans::TASKS, numbers, orphans::MAX_ROUNDS)
}

/// @brief Protects this process and executes a program in it.
///
/// @param launch What to execute, and with what. Its descriptors are not used: the
/// ones of this process are.
///
/// @param path A path that leads to the program.
///
/// @param inherit Descriptors that the program gets.
///
/// @param rules What Landlock denies the program, if anything.
///
/// @param parent The parent of this process.
///
/// @return Why it failed, as [`Failure`] writes it. If it succeeds, it does not
/// return.
pub(crate) fn become_target(
    launch: &Launch,
    path: &Path,
    inherit: &[OwnedFd],
    rules: Option<Rules>,
    parent: Pid,
) -> io::Error {
    let child = Child::new(launch, parent).ok();
    match child.and_then(|child| child.through(path).ok()) {
        Some(child) => child.under(rules).enter(inherit),
        None => io::Error::from_raw_os_error(libc::EINVAL),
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
