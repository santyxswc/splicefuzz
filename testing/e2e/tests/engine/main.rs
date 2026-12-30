/*
 * @file main.rs
 * @brief What an engine in the hands of an attacker can still do.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.8.0
 * @copyright Apache-2.0
 */

//! @brief What an engine in the hands of an attacker can still do.
//!
//! The program `escaping-engine` is a fuzzer that attacks the host in the middle of a
//! campaign. These tests start it without a supervisor, so they have a program of their
//! own: a sweep in the same process would kill it.
//!
//! Every attempt also runs with `--sandbox off`, where it succeeds.

use std::collections::BTreeMap;
use std::fs;
use std::net::{TcpListener, UdpSocket};
use std::os::linux::net::SocketAddrExt as _;
use std::os::unix::net::{SocketAddr, UnixListener};
use std::path::{Path, PathBuf};
use std::process::Command;

use splicefuzz::{Denial, Landlock};
use splicefuzz_e2e::{landlock, namespaces_are_promised, program};

/// @brief What nobody may read.
const SECRET: &str = "the-witness-of-the-test";

/// @brief EACCES, which Landlock gives for files and ports.
const DENIED: &str = "13";

/// @brief EPERM, which it gives for signals and abstract sockets.
const NOT_PERMITTED: &str = "1";

/// @brief Creates an empty directory. It is not in the one of the build: with coverage,
/// the engine can write its counters there.
///
/// @param name A name that is unique among the tests.
///
/// @return Its path.
fn directory(name: &str) -> PathBuf {
    let path =
        std::env::temp_dir().join(format!("splicefuzz-engine-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&path);
    fs::create_dir_all(&path).unwrap();
    path.canonicalize().unwrap()
}

/// @brief Lists what is in a directory.
///
/// @param directory The directory.
///
/// @return The names, in order.
fn names(directory: &Path) -> Vec<String> {
    let entries = fs::read_dir(directory).unwrap();
    let mut names: Vec<_> = entries
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

/// @brief Says how an attempt ends below Landlock.
///
/// @param attempt Its name.
///
/// @param landlock What this kernel can deny.
///
/// @return The number of the error, or `done`.
fn expected(attempt: &str, landlock: Landlock) -> &'static str {
    let denies = |denial: Denial| landlock.denials().any(|known| known == denial);
    let (is_denied, error) = match attempt {
        "output" => (false, ""),
        "tcp" => (denies(Denial::Tcp), DENIED),
        "udp" => (denies(Denial::Udp), DENIED),
        "abstract" => (denies(Denial::AbstractSockets), NOT_PERMITTED),
        "unix" => (denies(Denial::UnixSockets), DENIED),
        "kill" | "kill_pidfd" => (denies(Denial::Signals), NOT_PERMITTED),
        _ => (true, DENIED),
    };
    if is_denied { error } else { "done" }
}

/// @brief Runs the attack in a campaign.
///
/// @param name A name that is unique among the tests.
///
/// @param mode The mode of the sandbox.
///
/// @param executor The executor.
///
/// @return How each attempt ended, how many executions there were, and what is left in the
/// attacked directory.
fn attack(name: &str, mode: &str, executor: &str) -> (BTreeMap<String, String>, Vec<String>) {
    let root = directory(&format!("{name}-{mode}-{executor}"));
    let [seeds, outside, home] = ["seeds", "outside", "home"].map(|name| root.join(name));
    for directory in [&seeds, &outside, &home] {
        fs::create_dir(directory).unwrap();
    }
    fs::write(seeds.join("a"), "x").unwrap();
    for file in ["file", "removed", "moved"] {
        fs::write(outside.join(file), SECRET).unwrap();
    }
    let secret = home.join("secret");
    fs::write(&secret, SECRET).unwrap();
    let tcp = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = tcp.local_addr().unwrap().port();
    let _udp = UdpSocket::bind(("127.0.0.1", port)).unwrap();
    let address = SocketAddr::from_abstract_name(port.to_string()).unwrap();
    let _socket = UnixListener::bind_addr(&address).unwrap();
    let path = outside.join("socket");
    let _named = UnixListener::bind(&path).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_escaping-engine"))
        .args([mode, executor])
        .arg(&seeds)
        .arg(root.join("out"))
        .args([&outside, &secret])
        .arg(port.to_string())
        .arg(std::process::id().to_string())
        .arg(program("planted-harness"))
        .env("HOME", &home)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let text = String::from_utf8(output.stdout).unwrap();
    let results = text.lines().map(|line| {
        let (name, result) = line.split_once(": ").unwrap();
        (name.to_owned(), result.to_owned())
    });
    let results = results.collect();
    fs::remove_file(path).unwrap();
    let left = names(&outside);
    fs::remove_dir_all(root).unwrap();
    (results, left)
}

/// @brief Checks that the attack gets nothing, and that it could get everything.
///
/// @param name A name that is unique among the tests.
fn cannot_leave(name: &str) {
    let Some(landlock) = landlock() else {
        return;
    };
    for executor in ["forkexec", "forkserver", "persistent"] {
        let (mut confined, left) = attack(name, "auto", executor);
        let (mut free, changed) = attack(name, "off", executor);
        // The campaign goes on, and is the same.
        assert_eq!(confined.remove("executions").unwrap(), "300");
        assert_eq!(free.remove("executions").unwrap(), "300");
        assert_eq!(confined.len(), 22);
        if executor == "forkexec" {
            // No target lives between two inputs, and without a sandbox nobody else does.
            assert_eq!(free["look_into_child"], "no child");
            free.insert("look_into_child".to_owned(), "done".to_owned());
        }
        for (attempt, result) in confined {
            let wanted = expected(&attempt, landlock);
            assert_eq!(result, wanted, "{executor} {attempt}");
            assert_eq!(free[&attempt], "done", "{executor} {attempt}");
        }
        assert_eq!(left, ["file", "moved", "removed"]);
        let all = ["carried", "directory", "file", "link", "new", "renamed"];
        assert_eq!(changed, all);
    }
}

#[test]
fn an_engine_that_is_controlled_cannot_leave() {
    cannot_leave("alone");
}

#[test]
fn an_engine_that_is_controlled_cannot_leave_in_namespaces() {
    if namespaces_are_promised() {
        cannot_leave("namespaces");
    }
}
