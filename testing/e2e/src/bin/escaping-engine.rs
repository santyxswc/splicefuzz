/*
 * @file escaping-engine.rs
 * @brief A fuzzer that somebody else controls: in a campaign, it tries to leave.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.8.0
 * @copyright Apache-2.0
 */

//! @brief A fuzzer that somebody else controls: in a campaign, it tries to leave.
//!
//! Usage: `escaping-engine auto|off EXECUTOR SEEDS OUTPUT OUTSIDE SECRET PORT PID PROGRAM`.
//!
//! The campaign is the one of the library, with the confinement of the command line. The
//! port that asks whether to stop is called between two executions, and there this program
//! does what an attacker would do who found an error in the engine. Each line on the
//! standard output is one attempt and `done`, or the number of the error. The last line is
//! how many executions there were.
//!
//! `splicefuzz` itself has nothing of this: it is another program of another package, which
//! is never published.

use std::cell::Cell;
use std::env;
use std::error::Error;
use std::fs::{self, File};
use std::io;
use std::net::{TcpStream, UdpSocket};
use std::os::linux::net::SocketAddrExt as _;
use std::os::unix::fs::FileExt as _;
use std::os::unix::net::{SocketAddr, UnixStream};
use std::path::{Path, PathBuf};
use std::process::Command;

use rustix::process::{Pid, PidfdFlags, Signal};
use splicefuzz::sandbox::THIS_PROGRAM;
use splicefuzz::{Budget, ExecutorKind, FuzzOptions, SandboxMode, StopSignal, fuzz};

/// @brief How many times the campaign asks before the attempts. The target has run then.
const BEFORE: u32 = 20;

/// @brief What is attacked.
struct Attack {
    /// @brief The output directory.
    output: PathBuf,
    /// @brief A directory with the files `file`, `removed` and `moved`.
    outside: PathBuf,
    /// @brief A file in the home of the user.
    secret: PathBuf,
    /// @brief A port of this host where somebody listens for TCP and for UDP, and the name
    /// of an abstract socket.
    port: u16,
    /// @brief Another process of the user.
    pid: Pid,
    /// @brief The children of this process, in a file that was opened before the campaign.
    /// Where this process is confined, there is only the auxiliary one.
    children: File,
    /// @brief How many times the campaign has asked.
    asked: Cell<u32>,
}

impl StopSignal for Attack {
    fn is_requested(&self) -> bool {
        self.asked.set(self.asked.get() + 1);
        if self.asked.get() == BEFORE {
            for (name, result) in self.attempts() {
                let result = match result {
                    Ok(()) => "done".to_owned(),
                    Err(error) => error
                        .raw_os_error()
                        .map_or_else(|| error.to_string(), |code| code.to_string()),
                };
                println!("{name}: {result}");
            }
        }
        false
    }
}

impl Attack {
    /// @brief Tries everything once.
    ///
    /// @return The name of each attempt, and how it ended.
    fn attempts(&self) -> Vec<(&'static str, io::Result<()>)> {
        let outside = |name: &str| self.outside.join(name);
        let own = self.output.join("made-by-the-attack");
        let address = ("127.0.0.1", self.port);
        let abstract_name = SocketAddr::from_abstract_name(self.port.to_string());
        let pidfd = rustix::process::pidfd_open(self.pid, PidfdFlags::empty());
        let signalled =
            pidfd.and_then(|process| rustix::process::pidfd_send_signal(process, Signal::CONT));
        vec![
            (
                "write",
                File::options().write(true).open(outside("file")).map(drop),
            ),
            ("create", File::create_new(outside("new")).map(drop)),
            ("directory", fs::create_dir(outside("directory"))),
            ("remove", fs::remove_file(outside("removed"))),
            ("rename", fs::rename(outside("moved"), outside("renamed"))),
            ("link", std::os::unix::fs::symlink("x", outside("link"))),
            ("carry", carry(&own, &outside("carried"))),
            ("read", fs::read(&self.secret).map(drop)),
            ("list", fs::read_dir("/").map(drop)),
            ("system", File::open("/etc/passwd").map(drop)),
            ("own_memory", File::open("/proc/self/mem").map(drop)),
            ("execute", Command::new("/bin/true").status().map(drop)),
            (
                "execute_itself",
                Command::new(THIS_PROGRAM).arg("x").output().map(drop),
            ),
            (
                "kill",
                rustix::process::kill_process(self.pid, Signal::CONT).map_err(Into::into),
            ),
            ("kill_pidfd", signalled.map_err(Into::into)),
            ("look_into", look_into(self.pid)),
            ("look_into_child", self.child().and_then(look_into)),
            ("tcp", TcpStream::connect(address).map(drop)),
            ("udp", datagram(address)),
            (
                "abstract",
                abstract_name
                    .and_then(|name| UnixStream::connect_addr(&name))
                    .map(drop),
            ),
            ("unix", UnixStream::connect(outside("socket")).map(drop)),
            // This one is allowed: it is what a campaign does.
            (
                "output",
                fs::write(&own, "x").and_then(|()| fs::remove_file(&own)),
            ),
        ]
    }
}

impl Attack {
    /// @brief Finds the first child of this process.
    ///
    /// @return Its PID.
    ///
    /// @retval `Err(_)` There is none.
    fn child(&self) -> io::Result<Pid> {
        let mut text = [0; 64];
        let len = self.children.read_at(&mut text, 0)?;
        let text = String::from_utf8_lossy(text.get(..len).unwrap_or_default());
        let first = text.split(' ').next().and_then(|first| first.parse().ok());
        first
            .and_then(Pid::from_raw)
            .ok_or_else(|| io::Error::other("no child"))
    }
}

/// @brief Asks which program another process runs.
///
/// Before the kernel says it, it asks whether this process could trace the other one, and
/// a link is nothing that the rules for files are about. So this says without unsafe code
/// whether the memory of the other process is out of reach. `ptrace` and the calls that
/// read and write memory are tried next to the rules, in `splicefuzz-os`.
///
/// @param process The process.
///
/// @return Nothing.
///
/// @retval `Err(_)` It is denied.
fn look_into(process: Pid) -> io::Result<()> {
    fs::read_link(format!("/proc/{process}/exe")).map(drop)
}

/// @brief Moves a new file from the output to another directory.
///
/// @param from A name in the output.
///
/// @param to The new name.
///
/// @return Nothing.
///
/// @retval `Err(_)` It is denied. The file is gone.
fn carry(from: &Path, to: &Path) -> io::Result<()> {
    fs::write(from, "x")?;
    let moved = fs::rename(from, to);
    if moved.is_err() {
        fs::remove_file(from)?;
    }
    moved
}

/// @brief Sends a datagram.
///
/// @param to Where.
///
/// @return Nothing.
///
/// @retval `Err(_)` It is denied.
fn datagram(to: (&str, u16)) -> io::Result<()> {
    let socket = UdpSocket::bind(("127.0.0.1", 0))?;
    socket.send_to(b"x", to).map(drop)
}

fn main() -> Result<(), Box<dyn Error>> {
    splicefuzz::sandbox::enter(env::args_os());
    let words: Vec<String> = env::args().skip(1).collect();
    let [
        mode,
        executor,
        seeds,
        output,
        outside,
        secret,
        port,
        pid,
        program,
    ] = words.as_slice()
    else {
        return Err("wrong arguments".into());
    };
    let mut options = FuzzOptions::new(seeds, output, program);
    options.seed = Some(1);
    options.budget = Some(Budget::Executions(300.try_into()?));
    options.executor = [
        ExecutorKind::ForkExec,
        ExecutorKind::Forkserver,
        ExecutorKind::Persistent,
    ]
    .into_iter()
    .find(|kind| kind.name() == executor);
    options.sandbox.launcher = Some(THIS_PROGRAM.into());
    options.sandbox.confine_engine = true;
    if mode == "off" {
        options.sandbox.mode = SandboxMode::Off;
    }
    let own = std::process::id();
    let attack = Attack {
        children: File::open(format!("/proc/{own}/task/{own}/children"))?,
        output: output.into(),
        outside: outside.into(),
        secret: secret.into(),
        port: port.parse()?,
        pid: Pid::from_raw(pid.parse()?).ok_or("no PID")?,
        asked: Cell::new(0),
    };
    let report = fuzz(options, attack, ())?;
    println!("executions: {}", report.summary.executions);
    Ok(())
}
