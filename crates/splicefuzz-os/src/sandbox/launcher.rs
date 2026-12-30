/*
 * @file launcher.rs
 * @brief The launcher: the processes between the fuzzer and a target in a sandbox.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.8.0
 * @copyright Apache-2.0
 */

//! @brief The launcher: the processes between the fuzzer and a target in a sandbox.
//!
//! This code runs in a program that was executed for it, with one thread. So after a
//! `fork` the new process can do everything that the old one could, and memory can be
//! allocated.
//!
//! The first step that fails is told to the fuzzer, and the process ends. There is no
//! path that goes on with less than what was ordered.

use std::ffi::{OsStr, OsString};
use std::fs::{self, File};
use std::io::{self, Read as _, Write as _};
use std::os::fd::{AsFd, AsRawFd as _, BorrowedFd, FromRawFd as _, OwnedFd, RawFd};
use std::os::unix::fs::FileExt as _;
use std::path::{Path, PathBuf};
use std::process;

use rustix::event::{PollFd, PollFlags, Timespec};
use rustix::fs::SealFlags;
use rustix::io::Errno;
use rustix::process::{DumpableBehavior, Pid, PidfdFlags, Resource, Rlimit, Signal, WaitOptions};
use rustix::thread::{CapabilitySet, CapabilitySets, UnshareFlags};

use super::link::{Ending, Link, Message, SWEEP};
use super::order::{FIRST_INHERITED, Order};
use super::template::NONE;
use super::{Confinement, ENTRY, Hiding, Layer, Layers, Trouble, failed, landlock, mounts, trial};
use crate::auxiliary;
use crate::spawn::{self, Launch};

/// @brief Exit code after an error that the fuzzer was told about, or that has nobody
/// to be told to. It is no evidence: the fuzzer reads the messages.
const FAILED: i32 = 125;

/// @brief Exit code for arguments that are not the ones of the fuzzer.
const USAGE: i32 = 2;

/// @brief Most bytes of an order. The kernel takes less than this for the arguments
/// and the environment of a program.
const LONGEST_ORDER: usize = 64 << 20;

/// @brief What an order has to be sealed against.
const SEALS: SealFlags = SealFlags::WRITE
    .union(SealFlags::GROW)
    .union(SealFlags::SHRINK);

/// @brief Most arguments that are looked at. Both entries take fewer.
const MOST_ARGUMENTS: usize = 64;

/// @brief The variable that says where a target finds a directory for temporary files.
pub(super) const TMPDIR: &str = "TMPDIR";

/// @brief The number that the kernel uses for the first process of a PID namespace.
const FIRST: Pid = Pid::INIT;

/// @brief Is the launcher or the auxiliary process, if this program was started as one.
///
/// A program that names itself as the launcher of a [`Sandbox`](super::Sandbox) calls
/// this before anything else in its `main`, while it has one thread.
///
/// @param args The arguments of this program, with its name.
///
/// @return Nothing, if they are for neither. If they are, it never returns: a launcher
/// ends as the target does, and an [`Auxiliary`](crate::auxiliary::Auxiliary) process
/// when the fuzzer does.
///
/// @note The entry is not a part of any interface. It trusts neither its arguments
/// nor what it reads, and gives nothing that whoever calls it does not have.
///
/// @example
///
/// ```
/// splicefuzz_os::sandbox::enter(std::env::args_os());
/// // The program goes on here if it was started by a user.
/// ```
pub fn enter(args: impl IntoIterator<Item = OsString>) {
    let mut args = args.into_iter().skip(1);
    let first = args.next();
    let first = first.as_deref().and_then(OsStr::to_str);
    let Some(entry) = first.filter(|first| [ENTRY, auxiliary::ENTRY].contains(first)) else {
        return;
    };
    let args: Vec<OsString> = args.take(MOST_ARGUMENTS).collect();
    let args: Vec<&OsStr> = args.iter().map(OsString::as_os_str).collect();
    let refused = if entry == auxiliary::ENTRY {
        auxiliary::run(&args)
    } else {
        be_launcher(&args)
    };
    let code = refused.unwrap_or_else(|| {
        let _ = writeln!(
            io::stderr(),
            "error: `{entry}` is only for splicefuzz, which starts a target with it"
        );
        USAGE
    });
    process::exit(code);
}

/// @brief Is the launcher.
///
/// @param args The arguments after the first one: the connection for a trial. For a
/// target they are the order, the connection, the temporary directory of the host or
/// [`NONE`], the rules of Landlock that were begun or [`NONE`], and the descriptors that
/// the target inherits.
///
/// @return The exit code. `None` if these are not the arguments of the fuzzer.
fn be_launcher(args: &[&OsStr]) -> Option<i32> {
    if let [link] = args {
        return descriptor(link).map(|link| trial::run(&Link::from_descriptor(link)));
    }
    let [order, link, scratch, rules, inherit @ ..] = args else {
        return None;
    };
    let rules = Some(rules).filter(|rules| **rules != NONE);
    let numbers = [order, link].into_iter().chain(rules).chain(inherit);
    let mut descriptors = descriptors(numbers)?.into_iter();
    let order = descriptors.next()?;
    let link = Link::from_descriptor(descriptors.next()?);
    let own = Own {
        scratch: (*scratch != NONE).then(|| PathBuf::from(scratch)),
        rules: rules.and_then(|_| descriptors.next()),
        inherit: descriptors.collect(),
    };
    Some(run(order, link, own))
}

/// @brief What a start has that is not in its order.
struct Own {
    /// @brief The temporary directory of the host for the target, if it gets one.
    scratch: Option<PathBuf>,
    /// @brief The rules of Landlock with what is the same in every start, if whoever
    /// started this process has them.
    rules: Option<OwnedFd>,
    /// @brief The descriptors for the target.
    inherit: Vec<OwnedFd>,
}

/// @brief Takes descriptors that this process inherited.
///
/// @param numbers Their numbers, as text.
///
/// @return Them. `None` if one is not there, is a standard one, or comes twice, because
/// it would be closed twice.
pub(crate) fn descriptors<'text>(
    numbers: impl IntoIterator<Item = &'text &'text OsStr>,
) -> Option<Vec<OwnedFd>> {
    let mut taken: Vec<OwnedFd> = Vec::new();
    for number in numbers {
        let number = number.to_str()?.parse().ok()?;
        if taken.iter().any(|other| other.as_raw_fd() == number) {
            return None;
        }
        taken.push(adopt(number)?);
    }
    Some(taken)
}

/// @brief Takes a descriptor that this process inherited.
///
/// @param number Its number, as text.
///
/// @return The descriptor, or `None` if there is none with this number, or it is one
/// of the standard ones.
fn descriptor(number: &OsStr) -> Option<OwnedFd> {
    let number = number.to_str()?.parse().ok()?;
    adopt(number)
}

/// @brief Takes a descriptor that this process inherited.
///
/// @param number Its number.
///
/// @return The descriptor, which is closed when a program is executed. `None` if there
/// is none, or it is one of the standard ones.
fn adopt(number: RawFd) -> Option<OwnedFd> {
    if number < 3 {
        return None;
    }
    // SAFETY: The call takes two integers. A number without a descriptor is an error.
    let open = unsafe { libc::fcntl(number, libc::F_SETFD, libc::FD_CLOEXEC) };
    if open < 0 {
        return None;
    }
    // SAFETY: The descriptor is open. This process has just been executed and has
    // opened none that it keeps, so whoever started it left this one to it, and the
    // callers take each number once.
    Some(unsafe { OwnedFd::from_raw_fd(number) })
}

/// @brief Reads the order, and starts what it asks for.
///
/// @param order Where the order is.
///
/// @param link The connection to the fuzzer.
///
/// @param own What else came with it.
///
/// @return The exit code, if the target did not end by a signal.
fn run(order: OwnedFd, link: Link, own: Own) -> i32 {
    let (order, link, own) = match prepare(order, link, own) {
        Ok(prepared) => prepared,
        Err((link, trouble)) => {
            let _ = link.send(Message::Failed(trouble));
            return FAILED;
        }
    };
    match start(&order, own, &link) {
        Ok(Ending::Code(code)) => i32::from(code),
        Ok(Ending::Signal(number)) => {
            // Nobody waits for the connection after this.
            drop(link);
            end_by(number);
            FAILED
        }
        Err(Stop::Trouble(trouble)) => {
            // If the fuzzer is gone, there is nobody to tell.
            let _ = link.send(Message::Failed(trouble));
            FAILED
        }
        Err(Stop::Silent) => FAILED,
    }
}

/// @brief Why the launcher ends without the end of a target.
enum Stop {
    /// @brief A step failed.
    Trouble(Trouble),
    /// @brief The fuzzer was told already, or sees it by itself.
    Silent,
}

impl From<Trouble> for Stop {
    /// @brief Stops because of a step.
    ///
    /// @param trouble The step.
    ///
    /// @return The reason.
    fn from(trouble: Trouble) -> Self {
        Self::Trouble(trouble)
    }
}

/// @brief Reads the order, and gives each descriptor the number that the target is told.
///
/// @param order Where the order is. It closes it.
///
/// @param link The connection to the fuzzer.
///
/// @param own What else came with it.
///
/// @return The order with the directory in it, the connection, and the rest.
///
/// @retval `Err(_)` The order is none, or what came with it does not fit it. The
/// connection is there to say so.
fn prepare(order: OwnedFd, link: Link, own: Own) -> Result<(Order, Link, Own), (Link, Trouble)> {
    let trouble = |error: io::Error| failed(Confinement::Order)(error);
    let order = match read_order(&File::from(order)) {
        Ok(order) => order,
        Err(error) => return Err((link, trouble(error))),
    };
    let Own {
        scratch,
        rules,
        inherit,
    } = own;
    let needs_scratch = order.sandbox.hiding() == Some(Hiding::Landlock);
    if inherit.len() != order.inherit
        || scratch.is_some() != needs_scratch
        || (rules.is_some() && !needs_scratch)
        || scratch.as_deref().is_some_and(Path::is_relative)
    {
        return Err((link, trouble(Errno::INVAL.into())));
    }
    let order = with_scratch(order, scratch);
    match renumber(&inherit, link.socket(), rules.as_ref()) {
        Ok((high, rules_moved, moved)) => {
            // The numbers are free from here on.
            drop((inherit, link, rules));
            let link = Link::from_descriptor(high);
            let own = |inherit| Own {
                scratch: None,
                rules: rules_moved,
                inherit,
            };
            match settle(moved) {
                Ok(inherit) => Ok((order, link, own(inherit))),
                Err(error) => Err((link, trouble(error))),
            }
        }
        Err(error) => Err((link, trouble(error))),
    }
}

/// @brief Reads an order.
///
/// @param file Where it is. The next launcher can share the position in it, which is not
/// changed.
///
/// @return The order.
///
/// @retval `Err(_)` It cannot be read, is not sealed, or is none.
pub(super) fn read_order(file: &File) -> io::Result<Order> {
    let len = usize::try_from(file.metadata()?.len()).unwrap_or(usize::MAX);
    if len > LONGEST_ORDER {
        return Err(io::ErrorKind::FileTooLarge.into());
    }
    // Nobody can change it between here and the target.
    if !rustix::fs::fcntl_get_seals(file)?.contains(SEALS) {
        return Err(Errno::INVAL.into());
    }
    let mut bytes = vec![0; len];
    file.read_exact_at(&mut bytes, 0)?;
    Order::decode(&bytes).ok_or_else(|| Errno::INVAL.into())
}

/// @brief Tells the target about its temporary directory.
///
/// @param order The order.
///
/// @param scratch The directory, if it gets one of the host.
///
/// @return The order with it. A variable `TMPDIR` of the user stays.
fn with_scratch(mut order: Order, scratch: Option<PathBuf>) -> Order {
    if let Some(directory) = &scratch
        && order.env.iter().all(|(name, _)| name != TMPDIR)
    {
        order.env.push((TMPDIR.into(), directory.into()));
    }
    order.scratch = scratch;
    order
}

/// @brief Copies descriptors to numbers above the ones that the target is told.
///
/// @param inherit The ones for the target.
///
/// @param link The one of the connection.
///
/// @param rules The ones of the rules, if there are any.
///
/// @return The copy of the connection, the one of the rules, and the ones for the target.
///
/// @retval `Err(_)` There are none left.
fn renumber(
    inherit: &[OwnedFd],
    link: impl AsFd,
    rules: Option<&OwnedFd>,
) -> io::Result<(OwnedFd, Option<OwnedFd>, Vec<OwnedFd>)> {
    let count = i32::try_from(inherit.len()).map_err(io::Error::other)?;
    let above = FIRST_INHERITED.saturating_add(count);
    let copy = |descriptor: BorrowedFd<'_>| rustix::io::fcntl_dupfd_cloexec(descriptor, above);
    let link = copy(link.as_fd())?;
    let rules = rules.map(|rules| copy(rules.as_fd())).transpose()?;
    let moved: Result<_, Errno> = inherit.iter().map(|own| copy(own.as_fd())).collect();
    Ok((link, rules, moved?))
}

/// @brief Gives descriptors the numbers that the target is told.
///
/// @param moved The descriptors, above these numbers.
///
/// @return The same ones, from [`FIRST_INHERITED`] on.
///
/// @retval `Err(_)` Something else has one of the numbers.
fn settle(moved: Vec<OwnedFd>) -> io::Result<Vec<OwnedFd>> {
    let mut settled = Vec::new();
    for (number, descriptor) in (FIRST_INHERITED..).zip(moved) {
        // It takes the first number that is free, from this one on.
        let own = rustix::io::fcntl_dupfd_cloexec(&descriptor, number)?;
        if own.as_raw_fd() != number {
            return Err(Errno::BUSY.into());
        }
        settled.push(own);
    }
    Ok(settled)
}

/// @brief Does what process A does.
///
/// @param order What to do.
///
/// @param own The descriptors for the target, and the rules.
///
/// @param link The connection to the fuzzer.
///
/// @return How the target ended, after the fuzzer was told.
///
/// @retval `Err(_)` It was not started, or its end is not known.
fn start(order: &Order, own: Own, link: &Link) -> Result<Ending, Stop> {
    // The fuzzer, or its auxiliary process, started this one, which asked to end with it
    // before it executed this program. Until the request is repeated, the parent cannot
    // change unseen.
    let parent = rustix::process::getppid();
    alone()?;

    let layers = order.sandbox.layers;
    isolate(layers)?;
    // The kernel can withdraw the request when the user namespace changes.
    end_with(parent)?;
    let program = if layers.has(Layer::Mount) {
        mounts::separate()?;
        mounts::arrange(order)?
    } else if layers.has(Layer::Landlock) {
        mounts::stay(order)?
    } else {
        order.program.clone()
    };
    let target = Target {
        program: &program,
        order,
        inherit: own.inherit,
        rules: own.rules,
    };
    if layers.has(Layer::Pid) {
        supervise(target, link)
    } else {
        // Without a PID namespace nobody has to wait inside: this process becomes the
        // target, and the fuzzer is its parent.
        renounce(layers)?;
        Err(target.execute(parent, link))
    }
}

/// @brief Refuses to go on in a process with several threads, where only a few
/// functions may be called after a `fork`.
///
/// @return Nothing.
///
/// @retval `Err(_)` There are several, or the kernel does not say.
pub(super) fn alone() -> Result<(), Trouble> {
    let status = fs::read("/proc/self/status").map_err(failed(Confinement::Alone))?;
    let alone = status
        .split(|byte| *byte == b'\n')
        .any(|line| line == b"Threads:\t1");
    alone
        .then_some(())
        .ok_or(Errno::MFILE)
        .map_err(failed(Confinement::Alone))
}

/// @brief Creates the namespaces, with the same user and group in them.
///
/// @param layers Which ones.
///
/// @return Nothing.
///
/// @retval `Err(_)` The kernel refuses.
pub(super) fn isolate(layers: Layers) -> Result<(), Trouble> {
    let mut flags = UnshareFlags::empty();
    for (layer, flag) in [
        (Layer::User, UnshareFlags::NEWUSER),
        (Layer::Pid, UnshareFlags::NEWPID),
        (Layer::Network, UnshareFlags::NEWNET),
        (Layer::Mount, UnshareFlags::NEWNS),
        (Layer::Ipc, UnshareFlags::NEWIPC),
    ] {
        if layers.has(layer) {
            flags |= flag;
        }
    }
    if flags.is_empty() {
        return Ok(());
    }
    let user = rustix::process::geteuid().as_raw();
    let group = rustix::process::getegid().as_raw();
    // SAFETY: Without the flag that separates descriptor tables, `unshare` changes
    // nothing that another part of this program counts on.
    unsafe { rustix::thread::unshare_unsafe(flags) }.map_err(failed(Confinement::Namespaces))?;
    let write = |file: &str, text: &str| {
        fs::write(Path::new("/proc/self").join(file), text).map_err(failed(Confinement::Identity))
    };
    // The kernel demands it before a process without privileges maps a group. Without
    // it, a process could leave a group whose members are denied something.
    write("setgroups", "deny")?;
    write("uid_map", &format!("{user} {user} 1\n"))?;
    write("gid_map", &format!("{group} {group} 1\n"))
}

/// @brief Asks to be killed when the parent ends.
///
/// @param parent The parent that is expected.
///
/// @return Nothing.
///
/// @retval `Err(_)` It has ended already.
fn end_with(parent: Option<Pid>) -> Result<(), Trouble> {
    rustix::process::set_parent_process_death_signal(Some(Signal::KILL))
        .map_err(failed(Confinement::ParentDeath))?;
    if rustix::process::getppid() == parent {
        Ok(())
    } else {
        Err(failed(Confinement::ParentDeath)(Errno::SRCH))
    }
}

/// @brief Gives up every capability, also for what is executed later.
///
/// Outside of a user namespace of its own, a normal user has none, and may not change
/// the set that limits them. It does not matter: this process cannot gain privileges,
/// so what it executes gets none that it does not have. Root gives up its own there, as
/// in a namespace. It is still the owner of its files.
///
/// @param layers The layers in place.
///
/// @return Nothing.
///
/// @retval `Err(_)` The kernel refuses.
fn renounce(layers: Layers) -> Result<(), Trouble> {
    // What a program of root gets when it is executed is limited by this set.
    for number in 0..u64::BITS {
        let capability = CapabilitySet::from_bits_retain(1 << number);
        match rustix::thread::remove_capability_from_bounding_set(capability) {
            Ok(()) => {}
            // The first number that is no capability.
            Err(Errno::INVAL) if number > 0 => break,
            Err(Errno::PERM) if !layers.has(Layer::User) => break,
            Err(error) => return Err(failed(Confinement::Capabilities)(error)),
        }
    }
    let none = CapabilitySets {
        effective: CapabilitySet::empty(),
        permitted: CapabilitySet::empty(),
        inheritable: CapabilitySet::empty(),
    };
    rustix::thread::set_capabilities(None, none).map_err(failed(Confinement::Capabilities))
}

/// @brief Creates a process.
///
/// @return The new process for the old one, and `None` in the new one.
///
/// @retval `Err(_)` There is no room for one.
pub(super) fn fork() -> Result<Option<Pid>, Trouble> {
    // SAFETY: This process has one thread, which `alone` has checked, so no lock is
    // held by another one, and the new process can go on with everything.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(failed(Confinement::Fork)(io::Error::last_os_error()));
    }
    Ok(Pid::from_raw(pid))
}

/// @brief Waits for a child.
///
/// @param child The child.
///
/// @return How it ended.
///
/// @retval `Err(_)` It is not a child.
pub(super) fn wait_for(child: Pid) -> io::Result<Ending> {
    loop {
        match rustix::process::waitpid(Some(child), WaitOptions::empty()) {
            Ok(Some((_, status))) => {
                if let Some(ending) = ending(status) {
                    return Ok(ending);
                }
            }
            Ok(None) | Err(Errno::INTR) => {}
            Err(error) => return Err(error.into()),
        }
    }
}

/// @brief Reads a status.
///
/// @param status The status.
///
/// @return How the process ended, or `None` if it did not.
fn ending(status: rustix::process::WaitStatus) -> Option<Ending> {
    let byte = |number: i32| u8::try_from(number).ok();
    let code = status.exit_status().and_then(byte).map(Ending::Code);
    code.or_else(|| {
        status
            .terminating_signal()
            .and_then(byte)
            .map(Ending::Signal)
    })
}

/// @brief Sends the output of this process to nowhere, so that it does not keep the
/// files of the target open.
///
/// @return Nothing.
///
/// @retval `Err(_)` There is no `/dev/null`.
fn be_quiet() -> Result<(), Trouble> {
    let nowhere = File::options()
        .read(true)
        .write(true)
        .open("/dev/null")
        .map_err(failed(Confinement::Closed))?;
    rustix::stdio::dup2_stdin(&nowhere).map_err(failed(Confinement::Closed))?;
    rustix::stdio::dup2_stdout(&nowhere).map_err(failed(Confinement::Closed))?;
    rustix::stdio::dup2_stderr(&nowhere).map_err(failed(Confinement::Closed))
}

/// @brief Starts process 1 and waits for it.
///
/// @param target What it starts.
///
/// @param link The connection to the fuzzer.
///
/// @return How the target ended, after the fuzzer was told.
///
/// @retval `Err(_)` It was not started, or its end is not known.
fn supervise(target: Target<'_>, link: &Link) -> Result<Ending, Stop> {
    let me = rustix::process::pidfd_open(rustix::process::getpid(), PidfdFlags::empty())
        .map_err(failed(Confinement::Fork))?;
    let (mut result, writer) = io::pipe().map_err(failed(Confinement::Fork))?;
    // From here on the target cannot trace this process, nor open its descriptors
    // or its memory. Process 1 inherits it, and executing the program ends it. It
    // also keeps the end of this process from being a crash that the system hears of.
    rustix::process::set_dumpable_behavior(DumpableBehavior::NotDumpable)
        .map_err(failed(Confinement::Closed))?;
    let Some(first) = fork()? else {
        drop(result);
        // Its end is for the process above, and this never returns.
        let code = match first_process(target, link, &me) {
            Ok(ending) => {
                let bytes = match ending {
                    Ending::Code(code) => [0, code],
                    Ending::Signal(number) => [1, number],
                };
                i32::from((&writer).write_all(&bytes).is_err())
            }
            Err(Stop::Trouble(trouble)) => {
                let _ = link.send(Message::Failed(trouble));
                FAILED
            }
            Err(Stop::Silent) => FAILED,
        };
        process::exit(code);
    };
    let layers = target.order.sandbox.layers;
    drop((target, writer));
    renounce(layers)?;
    be_quiet()?;
    // When process 1 has ended, the kernel has ended every other one.
    wait_for(first).map_err(|_| Stop::Silent)?;
    let mut bytes = [0; 2];
    if result.read_exact(&mut bytes).is_err() {
        // It was killed, or it told the fuzzer what failed.
        return Err(Stop::Silent);
    }
    let ending = match bytes {
        [0, code] => Ending::Code(code),
        [_, number] => Ending::Signal(number),
    };
    link.send(Message::Ended(ending))
        .map_err(|_| Stop::Silent)?;
    Ok(ending)
}

/// @brief Does what process B does.
///
/// @param target What to start.
///
/// @param link The connection to the fuzzer.
///
/// @param above The process above.
///
/// @return How the target ended. No other process is left in the namespace.
///
/// @retval `Err(_)` It was not started.
fn first_process(target: Target<'_>, link: &Link, above: &OwnedFd) -> Result<Ending, Stop> {
    rustix::process::set_parent_process_death_signal(Some(Signal::KILL))
        .map_err(failed(Confinement::ParentDeath))?;
    // The parent is outside of the namespace and has no number here, so its
    // descriptor says whether it had ended before the line above.
    if has_ended(above).map_err(failed(Confinement::ParentDeath))? {
        return Err(Stop::Silent);
    }
    if !is_first() {
        return Err(failed(Confinement::Namespaces)(Errno::CHILD).into());
    }
    let own_proc = target.order.sandbox.layers.has(Layer::Proc);
    if own_proc {
        new_proc()?;
    }
    // The target gets no terminal that it could type into.
    rustix::process::setsid().map_err(failed(Confinement::Closed))?;
    renounce(target.order.sandbox.layers)?;
    let ends = Ends::watch().map_err(failed(Confinement::Wait))?;
    let (mut executed, waiting) = io::pipe().map_err(failed(Confinement::Fork))?;
    let Some(child) = fork()? else {
        drop(executed);
        // The pipe is closed when the program is executed. A byte says that it was not.
        let stop = ends.forget().map_or_else(
            |error| failed(Confinement::Wait)(error).into(),
            |()| target.execute(Some(FIRST), link),
        );
        if let Stop::Trouble(trouble) = stop {
            let _ = link.send(Message::Failed(trouble));
        }
        let _ = (&waiting).write_all(&[1]);
        process::exit(FAILED);
    };
    let landlock = target.order.sandbox.landlock;
    drop((target, waiting));
    be_quiet()?;
    if let Some(landlock) = landlock {
        landlock::withdraw(landlock)?;
    }
    if executed.read(&mut [0]).map_err(failed(Confinement::Wait))? != 0 {
        return Err(Stop::Silent);
    }
    let pid = child.as_raw_nonzero().get().unsigned_abs();
    link.send(Message::Started(pid)).map_err(|_| Stop::Silent)?;
    let ending = attend(child, link, &ends, own_proc).map_err(failed(Confinement::Wait));
    // Also if the wait failed.
    end_everything();
    Ok(ending?)
}

/// @brief Tells whether a process has ended.
///
/// @param process Its descriptor.
///
/// @return Whether it has.
///
/// @retval `Err(_)` It cannot be watched.
fn has_ended(process: &OwnedFd) -> io::Result<bool> {
    let now = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    let mut descriptors = [PollFd::new(process, PollFlags::IN)];
    Ok(rustix::event::poll(&mut descriptors, Some(&now))? > 0)
}

/// @brief Tells whether this is the first process of a PID namespace.
///
/// @return Whether it is.
pub(super) fn is_first() -> bool {
    rustix::process::getpid() == FIRST
}

/// @brief Mounts the `/proc` of the namespace, and forbids user namespaces in it.
///
/// A target that creates one would have all the capabilities there. They give it
/// nothing of the host, but they reach much of the kernel that a normal process does
/// not.
///
/// @return Nothing.
///
/// @retval `Err(_)` The kernel refuses.
///
/// @pre This is process 1 of its namespace, with its own mounts.
pub(super) fn new_proc() -> Result<(), Trouble> {
    mounts::mount_proc().map_err(failed(Confinement::Proc))?;
    // The number is the one of the user namespace of whoever writes it.
    fs::write("/proc/sys/user/max_user_namespaces", "0\n").map_err(failed(Confinement::Nested))?;
    if rustix::process::geteuid().is_root() {
        mounts::seal_proc().map_err(failed(Confinement::Proc))?;
    }
    Ok(())
}

/// @brief Ends all processes of the PID namespace of this one, and waits for them.
///
/// It does nothing anywhere else. The number that means every process would mean the
/// ones of the user there.
fn end_everything() {
    if !is_first() {
        return;
    }
    // SAFETY: The call takes two integers. This is process 1 of a PID namespace, so
    // it reaches the processes of the namespace and no other, and not this one.
    unsafe { libc::kill(-1, libc::SIGKILL) };
    // The ones whose parent ends become children of this one.
    while !matches!(
        rustix::process::wait(WaitOptions::empty()),
        Err(Errno::CHILD)
    ) {}
}

/// @brief Hears when a child ends.
struct Ends {
    /// @brief Readable when there is something to wait for.
    descriptor: OwnedFd,
    /// @brief The signals that were blocked before.
    before: libc::sigset_t,
}

impl Ends {
    /// @brief Starts to listen.
    ///
    /// @return What hears it.
    ///
    /// @retval `Err(_)` The kernel refuses.
    fn watch() -> io::Result<Self> {
        let mut set = empty_set();
        // SAFETY: The pointer is to a set that this function owns.
        unsafe { libc::sigaddset(&raw mut set, libc::SIGCHLD) };
        let mut before = empty_set();
        // SAFETY: Both pointers are to sets that this function owns.
        if unsafe { libc::sigprocmask(libc::SIG_BLOCK, &raw const set, &raw mut before) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let flags = libc::SFD_CLOEXEC | libc::SFD_NONBLOCK;
        // SAFETY: The pointer is to a set that this function owns. The first argument
        // asks for a new descriptor.
        let descriptor = unsafe { libc::signalfd(-1, &raw const set, flags) };
        if descriptor < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            // SAFETY: The kernel has just opened it, and nobody else knows it.
            descriptor: unsafe { OwnedFd::from_raw_fd(descriptor) },
            before,
        })
    }

    /// @brief Lets the signals through again, for the program that is executed.
    ///
    /// @return Nothing.
    ///
    /// @retval `Err(_)` The kernel refuses.
    fn forget(&self) -> io::Result<()> {
        // SAFETY: The set was filled by the kernel, and no old one is asked for.
        let result = unsafe {
            libc::sigprocmask(
                libc::SIG_SETMASK,
                &raw const self.before,
                std::ptr::null_mut(),
            )
        };
        if result == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }
}

/// @brief Gives a set without signals.
///
/// @return The set.
fn empty_set() -> libc::sigset_t {
    let mut set = std::mem::MaybeUninit::uninit();
    // SAFETY: The pointer is to memory of the right size, which the call fills.
    unsafe { libc::sigemptyset(set.as_mut_ptr()) };
    // SAFETY: The call before has filled it. It has no way to fail.
    unsafe { set.assume_init() }
}

/// @brief Waits for the target, reaps what it leaves, and ends that when the fuzzer
/// asks.
///
/// @param target The target.
///
/// @param link The connection to the fuzzer.
///
/// @param ends What hears that a child ended.
///
/// @param own_proc Whether `/proc` is the one of this namespace.
///
/// @return How the target ended.
///
/// @retval `Err(_)` It cannot be watched.
fn attend(target: Pid, link: &Link, ends: &Ends, own_proc: bool) -> io::Result<Ending> {
    let mut asked = true;
    loop {
        loop {
            match rustix::process::wait(WaitOptions::NOHANG) {
                Ok(Some((pid, status))) if pid == target => {
                    if let Some(ending) = ending(status) {
                        return Ok(ending);
                    }
                }
                Ok(Some(_)) | Err(Errno::INTR) => {}
                Ok(None) => break,
                Err(error) => return Err(error.into()),
            }
        }
        let mut descriptors = vec![PollFd::new(&ends.descriptor, PollFlags::IN)];
        if asked {
            descriptors.push(PollFd::new(link.socket(), PollFlags::IN));
        }
        match rustix::event::poll(&mut descriptors, None) {
            Ok(_) | Err(Errno::INTR) => {}
            Err(error) => return Err(error.into()),
        }
        let is_ready = |place: usize| {
            descriptors
                .get(place)
                .is_some_and(|descriptor| !descriptor.revents().is_empty())
        };
        let request = is_ready(1);
        if is_ready(0) {
            // It only says that there is something to wait for.
            let _ = rustix::io::read(&ends.descriptor, &mut [0_u8; 512]);
        }
        if request {
            let mut byte = [0];
            match link.socket().read(&mut byte) {
                Ok(1) if byte == [SWEEP] => {
                    let sweep = spawn::sweep_inside(target, own_proc)?;
                    let number = |count: usize| u32::try_from(count).unwrap_or(u32::MAX);
                    link.send(Message::Swept {
                        killed: number(sweep.killed),
                        rounds: number(sweep.rounds),
                        complete: sweep.complete,
                    })?;
                }
                // The fuzzer has closed its end: it is about to end all of this.
                _ => asked = false,
            }
        }
    }
}

/// @brief The program that the last process executes.
struct Target<'order> {
    /// @brief The path that leads to it now.
    program: &'order Path,
    /// @brief What was asked for.
    order: &'order Order,
    /// @brief The descriptors that it gets.
    inherit: Vec<OwnedFd>,
    /// @brief The rules of Landlock that were begun.
    rules: Option<OwnedFd>,
}

impl Target<'_> {
    /// @brief Executes the program in this process.
    ///
    /// @param parent The parent of this process.
    ///
    /// @param link The connection to the fuzzer, which hears what failed.
    ///
    /// @return Why it was not executed. If it was, this does not return.
    fn execute(self, parent: Option<Pid>, link: &Link) -> Stop {
        let order = self.order;
        let Some(parent) = parent else {
            return failed(Confinement::ParentDeath)(Errno::SRCH).into();
        };
        if let Some(most) = order
            .sandbox
            .processes
            .filter(|_| order.sandbox.layers.has(Layer::Processes))
        {
            // The processes of the launcher are in the namespace too.
            let launcher = if order.sandbox.layers.has(Layer::Pid) {
                2
            } else {
                0
            };
            if let Err(error) = limit_processes(most.saturating_add(launcher)) {
                return error.into();
            }
        }
        // As the standard library leaves it for a program that it starts. It ignores
        // the signal in this one.
        // SAFETY: The call takes two integers, and sets no function to be called.
        unsafe { libc::signal(libc::SIGPIPE, libc::SIG_DFL) };
        // A group of its own, as without a sandbox. It is one already without a PID
        // namespace, where the fuzzer kills by it.
        if order.sandbox.layers.has(Layer::Pid)
            && let Err(error) = rustix::process::setpgid(None, None)
        {
            return failed(Confinement::Closed)(error).into();
        }
        let stderr = match rustix::io::dup(rustix::stdio::stderr()) {
            Ok(stderr) => stderr,
            Err(error) => return failed(Confinement::Order)(error).into(),
        };
        let launch = Launch {
            program: order.program.clone(),
            args: order.args.iter().map(Into::into).collect(),
            env: order
                .env
                .iter()
                .map(|(name, value)| (name.clone(), value.into()))
                .collect(),
            stdin: None,
            stdout: None,
            stderr,
            inherit: Vec::new(),
            core_dumps: order.core_dumps,
            limits: order.limits,
        };
        // The files are the ones that the target will find, and the limits, which can be
        // too low for this, are not in place yet.
        let rules = match landlock::prepare(order, &self.inherit, self.rules) {
            Ok(rules) => rules,
            Err(error) => return error.into(),
        };
        // Executing the program would lose them.
        write_counters();
        let error = spawn::become_target(&launch, self.program, &self.inherit, rules, parent);
        let code = error.raw_os_error().unwrap_or(libc::EIO);
        let _ = link.send(Message::Refused(code));
        Stop::Silent
    }
}

/// @brief Limits the number of processes of the user namespace.
///
/// The kernel counts the ones of the user in each user namespace, and a limit that is
/// set inside is compared with the ones inside.
///
/// @param most The limit.
///
/// @return Nothing.
///
/// @retval `Err(_)` The kernel refuses.
pub(super) fn limit_processes(most: u64) -> Result<(), Trouble> {
    // One that is lower already stays, because it cannot be raised.
    let hard = rustix::process::getrlimit(Resource::Nproc).maximum;
    let most = hard.map_or(most, |hard| hard.min(most));
    let limit = Rlimit {
        current: Some(most),
        maximum: Some(most),
    };
    rustix::process::setrlimit(Resource::Nproc, limit).map_err(failed(Confinement::Processes))
}

/// @brief Ends this process by a signal, as the target ended.
///
/// @param number The signal.
///
/// @note This process leaves no core dump: it is not dumpable.
fn end_by(number: u8) {
    write_counters();
    let number = i32::from(number);
    // SAFETY: The call takes two integers, and sets no function to be called. It
    // refuses the signals that cannot be changed, which have their effect anyway.
    unsafe { libc::signal(number, libc::SIG_DFL) };
    let none = empty_set();
    // SAFETY: The set was filled a moment ago, and no old one is asked for.
    unsafe { libc::sigprocmask(libc::SIG_SETMASK, &raw const none, std::ptr::null_mut()) };
    let me = rustix::process::getpid().as_raw_nonzero().get();
    // SAFETY: The call takes two integers. The process is this one.
    unsafe { libc::kill(me, number) };
}

/// @brief Writes the counters of the coverage of this program, which are otherwise
/// written when it exits. Only a program that is built to count them has any.
#[cfg(coverage)]
fn write_counters() {
    // SAFETY: These are the declarations of the profile runtime of LLVM, which is
    // linked with every program that counts its coverage.
    unsafe extern "C" {
        /// @brief Adds the counters to the file of this process.
        ///
        /// @return 0, or another number if the file could not be written.
        fn __llvm_profile_write_file() -> libc::c_int;
        /// @brief Sets the counters to zero.
        fn __llvm_profile_reset_counters();
    }
    // SAFETY: The function takes nothing, and this process has one thread.
    unsafe { __llvm_profile_write_file() };
    // Written again, they would count twice.
    // SAFETY: The function takes nothing, and this process has one thread.
    unsafe { __llvm_profile_reset_counters() };
}

/// @brief Does nothing: this program does not count its coverage.
#[cfg(not(coverage))]
const fn write_counters() {}

#[cfg(test)]
mod tests {
    use rustix::fs::MemfdFlags;

    use super::*;
    use crate::memfd::SealedInput;
    use crate::sandbox::Sandbox;
    use crate::spawn::{CoreDumps, Limits};

    /// @brief Far more than a message needs that was sent already.
    const SECOND: std::time::Duration = std::time::Duration::from_secs(1);

    #[test]
    fn a_program_that_a_user_starts_goes_on() {
        for args in [&[][..], &["program"], &["program", "fuzz", ENTRY]] {
            enter(args.iter().map(OsString::from));
        }
    }

    #[test]
    fn only_an_open_descriptor_is_taken() {
        for number in ["", "x", "-1", "0", "2", "99999", "4294967296"] {
            assert!(descriptor(number.as_ref()).is_none(), "{number}");
            assert!(descriptors([&number.as_ref()]).is_none(), "{number}");
        }
        let file = OwnedFd::from(File::open("/dev/null").unwrap());
        let number = std::os::fd::IntoRawFd::into_raw_fd(file);
        let taken = descriptor(number.to_string().as_ref()).unwrap();
        assert_eq!(taken.as_raw_fd(), number);
        // One that comes twice would be closed twice.
        let number = std::os::fd::IntoRawFd::into_raw_fd(taken).to_string();
        let number: &OsStr = number.as_ref();
        assert!(descriptors([&number, &number]).is_none());
    }

    /// @brief Gives a memory file with an order in it.
    fn sealed(order: &Order) -> OwnedFd {
        let file = SealedInput::new(&order.encode()).unwrap();
        file.reader().unwrap()
    }

    /// @brief An order for a program that takes no descriptor.
    fn order(layers: Layers) -> Order {
        Order {
            sandbox: Sandbox::new(PathBuf::new(), layers, 1, None),
            scratch: None,
            directory: None,
            program: "/bin/false".into(),
            resolved: "/bin/false".into(),
            args: Vec::new(),
            env: Vec::new(),
            inherit: 0,
            core_dumps: CoreDumps::Suppress,
            limits: Limits::default(),
        }
    }

    #[test]
    fn what_does_not_fit_its_order_is_refused_and_the_fuzzer_is_told() {
        let null = || OwnedFd::from(File::open("/dev/null").unwrap());
        let plain = || order(Layers::default().with(Layer::User));
        let with_two = || Order {
            inherit: 2,
            ..plain()
        };
        // No message is this long, and the memory for it is not asked for.
        let long = rustix::fs::memfd_create("long", MemfdFlags::CLOEXEC).unwrap();
        rustix::fs::ftruncate(&long, LONGEST_ORDER as u64 + 1).unwrap();
        let open_to_changes = rustix::fs::memfd_create("open", MemfdFlags::ALLOW_SEALING).unwrap();
        rustix::io::pwrite(&open_to_changes, &plain().encode(), 0).unwrap();
        let own = |scratch: Option<&str>, rules: bool, inherit: usize| Own {
            scratch: scratch.map(PathBuf::from),
            rules: rules.then(null),
            inherit: (0..inherit).map(|_| null()).collect(),
        };
        let mut cases = vec![
            (null(), own(None, false, 0), libc::EINVAL),
            (sealed(&plain()), own(None, false, 1), libc::EINVAL),
            (sealed(&with_two()), own(None, false, 1), libc::EINVAL),
            // Nothing is hidden by Landlock, so these are for another order.
            (sealed(&plain()), own(Some("/tmp"), false, 0), libc::EINVAL),
            (sealed(&plain()), own(None, true, 0), libc::EINVAL),
            (long, own(None, false, 0), libc::EIO),
            // The same bytes as in the last case, and somebody could still change them.
            (open_to_changes, own(None, false, 0), libc::EINVAL),
        ];
        let landlock = order(Layers::default().with(Layer::Landlock));
        if landlock.sandbox.hiding().is_some() {
            for own in [own(None, false, 0), own(Some("tmp"), true, 0)] {
                cases.push((sealed(&landlock), own, libc::EINVAL));
            }
        }
        for (place, (order, own, errno)) in cases.into_iter().enumerate() {
            let (ours, theirs) = Link::pair().unwrap();
            assert_eq!(run(order, Link::from_descriptor(theirs), own), FAILED);
            let told = ours.receive(SECOND).unwrap();
            let Some(Message::Failed(trouble)) = told else {
                panic!("{place}: {told:?}");
            };
            assert_eq!((trouble.step, trouble.errno), (Confinement::Order, errno));
            // It says one thing, and is gone.
            assert_eq!(ours.receive(SECOND).unwrap(), None, "{place}");
        }
        // This one fits, and a process with several threads is no launcher.
        let (ours, theirs) = Link::pair().unwrap();
        let link = Link::from_descriptor(theirs);
        assert_eq!(run(sealed(&plain()), link, own(None, false, 0)), FAILED);
        let told = ours.receive(SECOND).unwrap();
        assert!(
            matches!(told, Some(Message::Failed(trouble)) if trouble.step == Confinement::Alone),
            "{told:?}"
        );
    }

    #[test]
    fn a_target_is_told_its_temporary_directory_and_keeps_its_own_value() {
        let layers = Layers::default().with(Layer::User);
        let told = with_scratch(order(layers), Some("/tmp/own".into()));
        assert_eq!(told.env, [(TMPDIR.into(), "/tmp/own".into())]);
        assert_eq!(told.scratch.as_deref(), Some(Path::new("/tmp/own")));
        let mut other = order(layers);
        other.env.push((TMPDIR.into(), "/other".into()));
        let told = with_scratch(other.clone(), Some("/tmp/own".into()));
        assert_eq!(told.env, other.env);
        assert_eq!(with_scratch(other.clone(), None), other);
    }

    #[test]
    fn a_process_whose_parent_is_another_one_does_not_go_on() {
        let parent = rustix::process::getppid();
        assert_eq!(end_with(parent), Ok(()));
        let trouble = end_with(Some(rustix::process::getpid())).unwrap_err();
        rustix::process::set_parent_process_death_signal(None).unwrap();
        assert_eq!(trouble.step, Confinement::ParentDeath);
        assert_eq!(trouble.errno, libc::ESRCH);
    }

    #[test]
    fn a_process_that_is_not_a_child_is_not_waited_for() {
        let error = wait_for(rustix::process::getpid()).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::ECHILD));
    }

    #[test]
    fn a_process_that_is_not_the_first_ends_nothing() {
        // If it did, the test and whoever started it would not get further.
        assert!(!is_first());
        end_everything();
    }

    #[test]
    fn a_program_with_several_threads_is_no_launcher() {
        // The test runs in a thread, and the first one waits for it.
        let trouble = alone().unwrap_err();
        assert_eq!(trouble.step, Confinement::Alone);
    }
}
