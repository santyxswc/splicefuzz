/*
 * @file namespaces.rs
 * @brief What a hostile target gets in the sandbox, and what it gets without it.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.8.0
 * @copyright Apache-2.0
 */

//! @brief What a hostile target gets in the sandbox, and what it gets without it.
//!
//! These tests need a place that allows namespaces, and are skipped where nobody
//! promises one:
//! `./dev.sh userns env SPLICEFUZZ_TEST_NAMESPACES=available cargo nextest run namespaces`.
//! The last tests are about places that do not, and run in both.
//!
//! Where it is possible, the same attack also runs with `--sandbox off` and
//! succeeds. Otherwise a test would pass with an attack that never works.

use std::fs;
use std::io::{ErrorKind, Read as _, Write as _};
use std::net::{TcpListener, UdpSocket};
use std::os::linux::net::SocketAddrExt as _;
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::net::{SocketAddr, UnixListener};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant};

use serde_json::Value;
use splicefuzz_contract::marked;
use splicefuzz_e2e::{namespaces_are_promised as promised, program};

use crate::campaign::{Place, SEEDS, finish, start};
use crate::landlock;
use crate::roadblocks::{Kind, Roadblock};
use crate::support::{
    children, complaint, input, parse, repro, splicefuzz, starter, stdout, take_sandbox, vacant,
};

/// @brief The exit code of `escape` when it got nothing.
pub const NOTHING: i64 = 7;

/// @brief What the files hold that a target must not read.
pub const SECRET: &str = "the-witness-of-the-test";

/// @brief How long something may take that needs no time.
pub const LONG: Duration = Duration::from_secs(60);

/// @brief The layers, as the reports name them.
const LAYERS: &str = "user, pid, network, mount, proc, process_limit, ipc";

/// @brief Tells whether namespaces are denied here.
///
/// @return What `doctor` finds.
pub fn denied() -> bool {
    let output = splicefuzz().args(["doctor", "--format", "json"]).output();
    let report = parse(&stdout(&output.unwrap(), 0));
    let checks = report["checks"].as_array().unwrap();
    let user = checks
        .iter()
        .find(|check| check["name"] == "namespace_user");
    user.unwrap()["status"] == "missing"
}

/// @brief Prepares a run of a target.
///
/// @param test A name that is unique among the tests, for the input.
///
/// @param options Options of `repro`.
///
/// @param target The target and its arguments.
///
/// @return The command.
pub fn target(test: &str, options: &str, target: &[&str]) -> Command {
    let mut command = splicefuzz();
    command.args(["repro", "--no-core", "--format", "json"]);
    if !options.contains("--timeout") {
        command.args(["--timeout", "120s"]);
    }
    command.args(options.split_whitespace());
    command.arg(input(&format!("namespaces-input-{test}"), b""));
    command.arg("--").args(target);
    command
}

/// @brief Runs `escape`.
///
/// @param test A name that is unique among the tests.
///
/// @param options Options of `repro`.
///
/// @param arguments What it tries.
///
/// @return Its exit code and what it wrote.
pub fn escape(test: &str, options: &str, arguments: &[&str]) -> (i64, String) {
    let path = program("escape");
    let arguments = [&[path.to_str().unwrap()], arguments].concat();
    told(&target(test, options, &arguments).output().unwrap())
}

/// @brief Reads how a target ended.
///
/// @param output What `repro` did.
///
/// @return The exit code of the target, and what it wrote.
pub fn told(output: &Output) -> (i64, String) {
    let report = parse(&stdout(output, 0));
    let text = report["diagnostics"]["text"].as_str().unwrap();
    let code = report["verdict"]["exit_code"].as_i64();
    (code.unwrap(), text.to_owned())
}

/// @brief Waits until something is true.
///
/// @param longest How long, before the test fails.
///
/// @param is_true Asks.
pub fn wait_until(longest: Duration, mut is_true: impl FnMut() -> bool) {
    let begin = Instant::now();
    while !is_true() {
        assert!(begin.elapsed() < longest, "it never happened");
        sleep(Duration::from_millis(2));
    }
}

/// @brief Finds the processes of a target.
///
/// @param mark A mark in its arguments.
///
/// @return Their PIDs, without the fuzzer, which has the same arguments.
fn target_processes(mark: &str) -> Vec<u32> {
    let is_target = |pid: &u32| {
        let program = fs::read_link(format!("/proc/{pid}/exe"));
        program.is_ok_and(|path| path != crate::support::binary())
    };
    marked(mark).into_iter().filter(is_target).collect()
}

/// @brief Sends SIGKILL.
///
/// @param pid The process.
fn kill(pid: u32) {
    signal(pid, "KILL");
}

/// @brief Sends a signal.
///
/// @param pid The process.
///
/// @param name The signal, without `SIG`.
fn signal(pid: u32, name: &str) {
    let status = Command::new("sh")
        .args(["-c", "kill -s \"$1\" \"$2\"", "sh", name])
        .arg(pid.to_string())
        .status();
    assert!(status.unwrap().success());
}

#[test]
fn a_target_reaches_no_socket_of_the_host() {
    if !promised() {
        return;
    }
    let stream = TcpListener::bind("127.0.0.1:0").unwrap();
    let datagram = UdpSocket::bind("127.0.0.1:0").unwrap();
    let name = format!("splicefuzz-namespaces-{}", std::process::id());
    let address = SocketAddr::from_abstract_name(&name).unwrap();
    let local = UnixListener::bind_addr(&address).unwrap();
    stream.set_nonblocking(true).unwrap();
    datagram.set_nonblocking(true).unwrap();
    local.set_nonblocking(true).unwrap();
    // Landlock can deny the same, so it says nothing that nobody can be reached.
    let own = fs::read_link("/proc/self/ns/net").unwrap();
    let look = ["sh", "-c", "readlink /proc/self/ns/net >&2"];
    let (_, network) = told(
        &target("sockets", "--sandbox require", &look)
            .output()
            .unwrap(),
    );
    assert!(network.starts_with("net:["), "{network}");
    assert!(!network.contains(own.to_str().unwrap()), "{network}");
    let ports = [
        stream.local_addr().unwrap().port().to_string(),
        datagram.local_addr().unwrap().port().to_string(),
    ];
    for (mode, code) in [("require", NOTHING), ("off", 0)] {
        let options = format!("--sandbox {mode}");
        for arguments in [
            ["tcp", ports[0].as_str()],
            ["udp", &ports[1]],
            ["abstract", &name],
        ] {
            let (found, text) = escape("sockets", &options, &arguments);
            assert_eq!(found, code, "{arguments:?} {mode}: {text}");
        }
        // The listeners say the same.
        let mut byte = [0; 8];
        let got = [
            stream.accept().map(|_| ()),
            datagram.recv(&mut byte).map(|_| ()),
            local.accept().map(|_| ()),
        ];
        for got in got {
            match got {
                Ok(()) => assert_eq!(mode, "off"),
                Err(error) => {
                    assert_eq!(error.kind(), ErrorKind::WouldBlock);
                    assert_eq!(mode, "require");
                }
            }
        }
    }
}

#[test]
fn a_target_does_not_find_the_files_of_the_user() {
    if !promised() {
        return;
    }
    let home = vacant("namespaces-home");
    fs::create_dir(&home).unwrap();
    // The other one is below a directory that somebody asks to hide.
    let more = vacant("namespaces-more");
    fs::create_dir(&more).unwrap();
    let files = [home.join("secret"), more.join("secret")];
    for file in &files {
        fs::write(file, SECRET).unwrap();
    }
    let hide = format!("--sandbox require --sandbox-hide {}", more.display());
    let escape = program("escape");
    let escape = escape.to_str().unwrap();
    for file in &files {
        let file = file.to_str().unwrap();
        let read = |options: &str| {
            let mut command = target("files", options, &[escape, "read", file]);
            told(&command.env("HOME", &home).output().unwrap())
        };
        assert_eq!(read("--sandbox off"), (0, SECRET.to_owned()));
        assert_eq!(read(&hide), (NOTHING, r"open: errno 2\x0a".to_owned()));
        // It is there for whoever asks, and cannot be changed.
        let shown = format!("{hide} --sandbox-show {file}");
        assert_eq!(read(&shown), (0, SECRET.to_owned()));
        let script = format!("echo x >> '{file}' || exit 9");
        let mut command = target("files", &shown, &["sh", "-c", &script]);
        let (code, text) = told(&command.env("HOME", &home).output().unwrap());
        assert_ne!(code, 0, "{text}");
        assert!(text.contains("Read-only file system"), "{text}");
        assert_eq!(fs::read_to_string(file).unwrap(), SECRET);
    }

    // Nobody but root can write in `/run`, so the test looks at what is there.
    let list = |mode: &str| {
        let options = format!("--sandbox {mode}");
        told(
            &target("run", &options, &["sh", "-c", "ls -A /run >&2"])
                .output()
                .unwrap(),
        )
    };
    assert_ne!(list("off"), (0, String::new()));
    assert_eq!(list("require"), (0, String::new()));

    // A campaign keeps what a target writes in its inputs' folders and its log.
    let place = Place::new("namespaces-witness", &SEEDS);
    let mut command = place.fuzz("--sandbox require --budget 20x --seed 1");
    command.env("HOME", &home).arg("--").arg(escape);
    command.arg("read").arg(&files[0]);
    let output = finish(start(&mut command));
    stdout(&output, 0);
    let mut kept = vec![output.stdout, output.stderr];
    kept.extend(place.tree().into_values());
    kept.push(fs::read(place.out.join("events.jsonl")).unwrap());
    for bytes in kept {
        assert!(!String::from_utf8_lossy(&bytes).contains(SECRET));
    }
}

#[test]
fn a_target_does_not_find_what_the_campaign_writes() {
    if !promised() {
        return;
    }
    for (mode, code) in [("require", 0), ("off", 1)] {
        let place = Place::new(&format!("namespaces-output-{mode}"), &SEEDS);
        let script = format!(
            "[ -e '{}/splicefuzz' ] && kill -ABRT $$; exit 0",
            place.out.display()
        );
        // Every seed crashes outside, which is a finding of its own.
        let options = format!("--sandbox {mode} --budget 10x --seed 1 --format json");
        let mut command = place.fuzz(&options);
        command.args(["--", "sh", "-c", &script]);
        let output = finish(start(&mut command));
        if code == 0 {
            let mut summary = parse(&stdout(&output, 0));
            let hidden = summary["sandbox"]["hidden"].to_string();
            assert!(hidden.contains(place.out.to_str().unwrap()), "{hidden}");
            assert_eq!(summary["findings"].take(), Value::Array(Vec::new()));
        } else {
            assert_ne!(output.status.code(), Some(0));
        }
    }
}

#[test]
fn nothing_that_a_target_leaves_outlives_it_in_namespaces() {
    if !promised() {
        return;
    }
    for (how, code) in [("hang", 1), ("leave", 0)] {
        let mark = format!("-namespaces-{how}");
        let path = program("escape");
        let arguments = [path.to_str().unwrap(), how, &mark];
        let options = "--sandbox require --timeout 500ms";
        let output = target(how, options, &arguments).output().unwrap();
        let report = parse(&stdout(&output, code));
        assert_eq!(report["diagnostics"]["text"], r"left\x0a");
        assert_eq!(report["cleanup_complete"], true);
        assert_eq!(marked(&mark), [0; 0]);
    }
}

#[test]
fn the_kernel_ends_what_a_target_leaves_in_namespaces() {
    if !promised() {
        return;
    }
    let mark = "-namespaces-kernel";
    let path = program("escape");
    let arguments = [path.to_str().unwrap(), "hang", mark];
    let mut child = start(&mut target(mark, "--sandbox require", &arguments));
    wait_until(LONG, || target_processes(mark).len() == 2);
    // The process that looks for what is left can do nothing now.
    let auxiliary = starter(child.id());
    assert_ne!(auxiliary, child.id());
    signal(auxiliary, "STOP");
    // The first one is the target, and the other one has left its group and its session.
    let first = target_processes(mark).into_iter().min();
    signal(first.unwrap(), "KILL");
    wait_until(LONG, || target_processes(mark).is_empty());
    signal(auxiliary, "CONT");
    child.kill().unwrap();
    child.wait().unwrap();
}

#[test]
fn a_target_that_kills_all_it_can_reaches_only_itself() {
    if !promised() {
        return;
    }
    let mut witness = Command::new("sleep").arg("600").spawn().unwrap();
    let (code, text) = escape("massacre", "--sandbox require", &["massacre"]);
    assert_eq!((code, text.as_str()), (0, r"alone\x0a"));
    // Without the PID namespace this would kill the test too, so there is no other half.
    let place = Place::new("namespaces-massacre", &SEEDS);
    let mut command = place.fuzz("--sandbox require --budget 30x --seed 1 --format json");
    command.arg("--").arg(program("escape")).arg("massacre");
    let summary = parse(&stdout(&finish(start(&mut command)), 0));
    assert_eq!(summary["executions"], 30);
    assert_eq!(witness.try_wait().unwrap(), None);
    witness.kill().unwrap();
    witness.wait().unwrap();
}

/// @brief Reads a number in what `escape` wrote.
///
/// @param text What it wrote.
///
/// @return The first word.
fn first_number(text: &str) -> usize {
    text.split(' ').next().unwrap().parse().unwrap()
}

#[test]
fn a_fork_bomb_has_a_limit_of_its_own_in_namespaces() {
    if !promised() {
        return;
    }
    let path = program("escape");
    // Two at the same time: a limit for all the processes of the user would stop
    // the second one earlier, and the test with them.
    let marks = ["-namespaces-bomb-1", "-namespaces-bomb-2"];
    let bombs = marks.map(|mark| {
        let arguments = [path.to_str().unwrap(), "multiply", mark];
        let options = "--sandbox require --process-limit 100";
        start(&mut target(mark, options, &arguments))
    });
    let mut bombs = bombs.map(Some);
    let mut most = [0; 2];
    wait_until(LONG, || {
        for (most, mark) in most.iter_mut().zip(marks) {
            *most = target_processes(mark).len().max(*most);
        }
        bombs
            .iter_mut()
            .flatten()
            .all(|bomb| bomb.try_wait().unwrap().is_some())
    });
    for (bomb, most) in bombs.iter_mut().zip(most) {
        let (code, text) = told(&bomb.take().unwrap().wait_with_output().unwrap());
        assert_eq!(code, 0);
        // The target itself is one of them. EAGAIN.
        assert_eq!(text, r"99 processes, errno 11\x0a");
        assert!((1..=100).contains(&most), "{most}");
    }
    let (_, text) = escape("bomb-default", "--sandbox require", &["multiply"]);
    assert_eq!(first_number(&text), 255);
    for mark in marks {
        assert_eq!(marked(mark), [0; 0]);
    }
}

#[test]
fn the_temporary_directories_have_a_size_in_namespaces() {
    if !promised() {
        return;
    }
    let directories = ["fill", "/tmp", "/var/tmp", "/dev/shm"];
    for (options, expected) in [("--sandbox-tmp-size 8MiB", 8), ("", 64)] {
        let options = format!("--sandbox require {options}");
        let (code, text) = escape("fill", &options, &directories);
        assert_eq!(code, 0);
        let size = first_number(&text);
        assert!(text.contains("MiB, errno 28"), "{text}");
        // A part of a page can go to the directories themselves.
        assert!((expected - 1..=expected).contains(&size), "{text}");
    }
    // Nothing of it was written outside.
    for directory in &directories[1..] {
        assert!(!Path::new(directory).join("escape-fill").exists());
    }
}

#[test]
fn the_temporary_directories_have_a_number_of_files_in_namespaces() {
    if !promised() {
        return;
    }
    // One file for each 1024 bytes of the size. Empty files take none of the size, and
    // memory of the kernel.
    let options = "--sandbox require --sandbox-tmp-size 2MiB";
    let (code, text) = escape("crowd", options, &["crowd", "/tmp"]);
    assert_eq!(code, 0);
    assert!(text.contains(" files, errno 28"), "{text}");
    // The root of the file system and its three directories are some of them.
    let files = first_number(&text);
    assert!((2048 - 8..2048).contains(&files), "{text}");
    assert!(!Path::new("/tmp/escape-crowd-0").exists());
}

#[test]
fn the_temporary_directory_is_told_to_the_target_in_namespaces() {
    if !promised() {
        return;
    }
    let path = program("environment");
    let variable = |options: &str| {
        let mut command = target("variables", options, &[path.to_str().unwrap()]);
        let (_, text) = told(&command.output().unwrap());
        let line = text
            .split(r"\x0a")
            .find_map(|line| line.strip_prefix("TMPDIR="));
        line.map(str::to_owned)
    };
    assert_eq!(variable("--sandbox require").as_deref(), Some("/tmp"));
    let given = variable("--sandbox require --env TMPDIR=/other");
    assert_eq!(given.as_deref(), Some("/other"));
    assert_eq!(variable("--sandbox off"), None);
}

/// @brief Starts a target that hangs with a process that ignores signals.
///
/// @param mark A mark for its arguments.
///
/// @return The fuzzer, and the two processes of the launcher.
fn hanging(mark: &str) -> (Child, u32, u32) {
    let path = program("escape");
    let arguments = [path.to_str().unwrap(), "hang", mark];
    let child = start(&mut target(mark, "--sandbox require", &arguments));
    wait_until(LONG, || target_processes(mark).len() == 2);
    let outer = children(starter(child.id()));
    let inner = children(outer[0]);
    assert_eq!((outer.len(), inner.len()), (1, 1));
    (child, outer[0], inner[0])
}

#[test]
fn nothing_outlives_a_fuzzer_that_is_killed_in_namespaces() {
    if !promised() {
        return;
    }
    let mark = "-namespaces-engine";
    let (mut child, outer, inner) = hanging(mark);
    child.kill().unwrap();
    child.wait().unwrap();
    wait_until(Duration::from_secs(1), || {
        let launchers = [outer, inner].map(|pid| fs::exists(format!("/proc/{pid}")).unwrap());
        marked(mark).is_empty() && launchers == [false; 2]
    });
}

#[test]
fn a_launcher_that_is_killed_is_an_error_and_not_a_verdict_in_namespaces() {
    if !promised() {
        return;
    }
    for which in ["outer", "inner"] {
        let mark = format!("-namespaces-launcher-{which}");
        let (child, outer, inner) = hanging(&mark);
        kill(if which == "outer" { outer } else { inner });
        let line = complaint(&finish(child), 4);
        assert!(
            line.contains("the launcher of the target was killed from outside"),
            "{line}"
        );
        wait_until(Duration::from_secs(1), || marked(&mark).is_empty());
    }
}

#[test]
fn a_target_cannot_say_that_its_launcher_was_killed_in_namespaces() {
    if !promised() {
        return;
    }
    let (code, text) = escape("forge", "--sandbox require", &["forge"]);
    assert_eq!((code, text.as_str()), (NOTHING, ""));
    // Whatever it ends with is a verdict, also what the launcher ends with.
    for code in [2, 125, 255] {
        let path = program("exit-code");
        let arguments = [path.to_str().unwrap(), &code.to_string()];
        let output = target("forge", "--sandbox require", &arguments).output();
        assert_eq!(told(&output.unwrap()).0, code);
    }
    let script = "kill -KILL $$";
    let output = target("forge", "--sandbox require", &["sh", "-c", script]).output();
    let report = parse(&stdout(&output.unwrap(), 1));
    assert_eq!(report["verdict"]["signal_name"], "SIGKILL");
}

#[test]
fn a_target_has_no_privilege_in_namespaces() {
    if !promised() {
        return;
    }
    let (code, text) = escape("rise", "--sandbox require", &["rise"]);
    let lines: Vec<&str> = text.trim_end_matches(r"\x0a").split(r"\x0a").collect();
    assert_eq!(code, NOTHING, "{text}");
    for (line, name) in lines
        .iter()
        .zip(["CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"])
    {
        let value = line.strip_prefix(&format!("{name}:")).unwrap();
        assert_eq!(value.trim_start_matches(r"\x09"), "0000000000000000");
    }
    // EPERM, and ENOSPC because the number of nested user namespaces is 0.
    let rest = [r"NoNewPrivs:\x091", "mount: errno 1", "unshare: errno 28"];
    assert_eq!(lines[5..], rest);
}

#[test]
fn a_library_in_a_hidden_directory_is_explained_in_namespaces() {
    if !promised() {
        return;
    }
    let path = program("coverage-split");
    let directory = path.parent().unwrap().to_str().unwrap();
    let run = |options: &str| {
        let options = format!("--sandbox require --sandbox-hide {directory} {options}");
        target("library", &options, &[path.to_str().unwrap()])
            .output()
            .unwrap()
    };
    let line = complaint(&run(""), 3);
    for part in [
        "a shared library was not found",
        directory,
        "--sandbox-show",
        "--sandbox off",
    ] {
        assert!(line.contains(part), "{part}: {line}");
    }
    let shown = format!("--sandbox-show {directory}/libcoverage-library.so");
    told(&run(&shown));
}

#[test]
fn a_hidden_working_directory_is_empty_and_told_in_namespaces() {
    if !promised() {
        return;
    }
    let home = vacant("namespaces-directory");
    fs::create_dir(&home).unwrap();
    fs::write(home.join("file"), "").unwrap();
    let script = "[ -e file ] && exit 1; [ \"$(pwd -P)\" = /tmp ] || exit 2; exit 7";
    let mut command = target("directory", "--sandbox require", &["sh", "-c", script]);
    command.current_dir(&home).env("HOME", &home);
    let report = parse(&stdout(&command.output().unwrap(), 0));
    assert_eq!(report["verdict"]["exit_code"], NOTHING);
    let warnings = report["warnings"].to_string();
    assert!(
        warnings.contains("the working directory is hidden"),
        "{warnings}"
    );
}

#[test]
fn the_mounts_of_the_host_do_not_change_in_namespaces() {
    if !promised() {
        return;
    }
    let mounts = || fs::read_to_string("/proc/self/mountinfo").unwrap();
    let before = mounts();
    escape("mounts", "--sandbox require", &["rise"]);
    let path = program("escape");
    let arguments = [path.to_str().unwrap(), "hang"];
    let options = "--sandbox require --timeout 200ms";
    stdout(&target("mounts", options, &arguments).output().unwrap(), 1);
    let (mut child, ..) = hanging("-namespaces-mounts");
    assert_eq!(mounts(), before);
    child.kill().unwrap();
    child.wait().unwrap();
    wait_until(LONG, || marked("-namespaces-mounts").is_empty());
    assert_eq!(mounts(), before);
}

#[test]
fn a_later_mount_of_the_host_does_not_reach_a_target_in_namespaces() {
    if !promised() {
        return;
    }
    let mark = "-namespaces-later-mount";
    let place = vacant("namespaces-later-mount");
    fs::create_dir(&place).unwrap();
    // Another namespace takes the part of the host, because only there this test can mount.
    // Its mounts are shared, as the ones of a host with systemd are.
    let mut command = Command::new("unshare");
    command.args(["--user", "--map-root-user", "--mount"]);
    command.args(["--propagation", "shared", "sh", "-c"]);
    command
        .arg("place=$1; shift; \"$@\" & read go; mount -t tmpfs later \"$place\"; echo $?; wait");
    command.arg("sh").arg(&place);
    let path = program("escape");
    let arguments = [path.to_str().unwrap(), "hang", mark];
    let run = target(mark, "--sandbox require", &arguments);
    command.arg(run.get_program()).args(run.get_args());
    // The container of the tests allows only the old system call.
    command.env("LIBMOUNT_FORCE_MOUNT2", "always");
    command.stdin(Stdio::piped()).stdout(Stdio::piped());
    let mut host = command.spawn().unwrap();
    let program = fs::canonicalize(&path).unwrap();
    let is_escape =
        |pid: &u32| fs::read_link(format!("/proc/{pid}/exe")).is_ok_and(|path| path == program);
    let targets = || -> Vec<u32> { marked(mark).into_iter().filter(is_escape).collect() };
    wait_until(LONG, || targets().len() == 2);
    let mut go = host.stdin.take().unwrap();
    go.write_all(b"go\n").unwrap();
    let mut answer = [0; 2];
    let mut told = host.stdout.take().unwrap();
    told.read_exact(&mut answer).unwrap();
    assert_eq!(&answer, b"0\n");

    let mounts = |pid: u32| fs::read_to_string(format!("/proc/{pid}/mountinfo")).unwrap();
    let has_it = |pid: u32| mounts(pid).contains(place.to_str().unwrap());
    assert!(has_it(host.id()));
    let reached: Vec<bool> = targets().into_iter().map(has_it).collect();
    // The fuzzer first, and the kernel ends the rest.
    let binary = crate::support::binary();
    let is_fuzzer = |pid: &u32| {
        fs::read_link(format!("/proc/{pid}/exe")).is_ok_and(|path| path == binary)
            && starter(*pid) != *pid
    };
    kill(marked(mark).into_iter().find(is_fuzzer).unwrap());
    host.wait().unwrap();
    wait_until(LONG, || marked(mark).is_empty());
    assert_eq!(reached, [false, false]);
}

/// @brief Runs a deterministic campaign.
///
/// @param name A name that is unique among the tests.
///
/// @param options More options.
///
/// @param target The target.
///
/// @return Its files, without the lines about the sandbox, and its summary without
/// the parts that say where it ran and for how long.
pub fn campaign(name: &str, options: &str, target: &str) -> (Vec<(PathBuf, Vec<u8>)>, Value) {
    let place = Place::new(name, &SEEDS);
    let options = format!("--deterministic --quiet --seed 2 --max-len 48 --format json {options}");
    let mut command = place.guided(&options);
    command.arg("--").arg(program(target));
    let mut summary = parse(&stdout(&finish(start(&mut command)), 1));
    for field in ["elapsed_us", "sandbox", "sandbox_restart", "output", "log"] {
        assert_ne!(summary[field].take(), "", "{field}");
    }
    let files = place.tree().into_iter().map(|(path, bytes)| {
        let is_other = |line: &&str| !line.contains("sandbox") && !line.contains("process-limit");
        let bytes = if path.ends_with("parameters") {
            let text = String::from_utf8(bytes).unwrap();
            text.lines().filter(is_other).collect::<String>().into()
        } else {
            bytes
        };
        (path, bytes)
    });
    (files.collect(), summary)
}

#[test]
fn a_campaign_finds_the_same_in_namespaces() {
    if promised() {
        landlock::finds_the_same("namespaces-same", "require");
    }
}

#[test]
fn a_target_changes_nothing_outside_in_namespaces() {
    if promised() {
        landlock::changes_nothing_outside("namespaces-changes", "require");
    }
}

#[test]
fn a_target_writes_where_it_is_allowed_in_namespaces() {
    if promised() {
        landlock::writes_where_it_is_allowed("namespaces-writes", "require");
    }
}

/// @brief The objects of the host that `escape` looks for. They are removed with it.
struct Objects(Vec<String>);

impl Drop for Objects {
    /// @brief Removes them.
    fn drop(&mut self) {
        let _ = self.ask("remove");
    }
}

impl Objects {
    /// @brief Runs `escape` outside of any sandbox.
    ///
    /// @param what What it does with them.
    ///
    /// @return What it wrote.
    fn ask(&self, what: &str) -> String {
        let output = Command::new(program("escape"))
            .arg(what)
            .args(&self.0)
            .output();
        String::from_utf8(output.unwrap().stderr).unwrap()
    }
}

#[test]
fn the_ipc_objects_of_the_host_are_not_found_in_namespaces() {
    if !promised() {
        return;
    }
    let number = 0x5f00_0000 + std::process::id();
    let objects = Objects(vec![number.to_string(), format!("/splicefuzz-{number}")]);
    let made = objects.ask("offer");
    assert_eq!(made.matches(": done\n").count(), 4, "{made}");
    let find = ["find", &objects.0[0], &objects.0[1]];
    let (code, text) = escape("ipc", "--sandbox require", &find);
    assert_eq!(code, NOTHING, "{text}");
    // It is ENOENT: they are not there.
    assert_eq!(text.matches(r": errno 2\x0a").count(), 4, "{text}");
    let (code, text) = escape("ipc", "--sandbox off", &find);
    assert_eq!(
        (code, text.matches(r": done\x0a").count()),
        (0, 4),
        "{text}"
    );
}

#[test]
fn a_roadblock_takes_the_same_executions_in_namespaces() {
    if !promised() {
        return;
    }
    for name in ["magic-bytes", "checksum"] {
        let roadblock = Roadblock::read(name);
        let inside = roadblock.solve(
            1,
            Kind::Comparisons("--cmp --auto-dictionary --sandbox require"),
        );
        let outside = roadblock.solve(
            1,
            Kind::Comparisons("--cmp --auto-dictionary --sandbox off"),
        );
        assert_eq!(inside, outside, "{name}");
    }
}

#[test]
fn every_command_says_what_the_sandbox_is_in_namespaces() {
    if !promised() {
        return;
    }
    let bytes = input("namespaces-commands", b"b");
    for command in [&["repro"][..], &["showmap"], &["showmap", "--cmp"]] {
        let run = |format: &str| {
            let is_compared = command.len() > 1;
            let target = program(if is_compared { "compare" } else { "coverage" });
            let mut splicefuzz = splicefuzz();
            splicefuzz.args(command);
            splicefuzz.args(["--sandbox", "require", "--format", format]);
            splicefuzz.arg(&bytes).arg("--").arg(target);
            stdout(&splicefuzz.output().unwrap(), 0)
        };
        let line = format!("\nsandbox    {LAYERS}, landlock; no process outlives it; denied by ");
        let text = run("text");
        assert!(text.contains(&line), "{text}");
        assert!(
            text.contains("; files hidden by mounts; the engine "),
            "{text}"
        );
        let mut report = parse(&run("json"));
        assert_eq!(report["sandbox"]["mode"], "require");
        report["sandbox"]["mode"] = "auto".into();
        assert!(take_sandbox(&mut report));
    }
}

#[test]
fn a_symbolizer_has_no_network_in_namespaces() {
    if !promised() {
        return;
    }
    // A program with the name of the symbolizer that tries to connect.
    let directory = vacant("namespaces-symbolizer");
    fs::create_dir(&directory).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    let script = format!("#!/bin/sh\n'{}' tcp {port}\n", program("escape").display());
    let path = directory.join("llvm-symbolizer");
    fs::write(&path, script).unwrap();
    let mode = fs::Permissions::from_mode(0o700);
    fs::set_permissions(&path, mode).unwrap();
    for mode in ["require", "off"] {
        let mut command = splicefuzz();
        command.args(["showmap", "--sandbox", mode]);
        command.arg(input("namespaces-symbolizer-input", b"a"));
        command.arg("--").arg(program("coverage"));
        let old = std::env::var_os("PATH").unwrap();
        let mut path = directory.clone().into_os_string();
        path.push(":");
        path.push(old);
        stdout(&command.env("PATH", path).output().unwrap(), 0);
        let connected = match listener.accept() {
            Ok((mut stream, _)) => {
                stream.set_nonblocking(false).unwrap();
                let mut text = Vec::new();
                stream.read_to_end(&mut text).is_ok()
            }
            Err(_) => false,
        };
        assert_eq!(connected, mode == "off", "{mode}");
        while listener.accept().is_ok() {}
    }
}

#[test]
fn the_private_entry_executes_nothing_that_it_is_told_without_an_order() {
    // It needs no namespaces: it ends before it creates them.
    let witness = vacant("namespaces-entry");
    let touch = format!("touch {}", witness.display());
    let huge = "9".repeat(400);
    let cases: [&[&str]; 16] = [
        &[],
        &["3"],
        &["0", "1"],
        &["0", "0"],
        &["1", "2"],
        &["-1", "-1"],
        &["", ""],
        &["3", "4"],
        &["3", "4", "5"],
        &["3", "4", "-", "-"],
        &["0", "3", "-", "-"],
        &["0", "1", "/tmp", "2", "3"],
        &["3", "4", "/tmp", "x", "-"],
        &[&huge, &huge],
        &["4294967295", "2147483648"],
        &["sh", "-c", &touch],
    ];
    for arguments in cases {
        // A text that somebody wrote is no order, whatever it says.
        let order = input("namespaces-entry-order", touch.as_bytes());
        let output = splicefuzz()
            .arg("__splicefuzz-launcher")
            .args(arguments)
            .stdin(fs::File::open(order).unwrap())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .unwrap();
        let code = output.status.code();
        assert!(matches!(code, Some(2 | 125)), "{arguments:?}: {output:?}");
        assert_eq!(output.stdout, b"");
        assert!(!witness.exists());
    }
}

#[test]
fn a_place_without_namespaces_is_told_and_can_be_refused() {
    if !denied() {
        eprintln!("skipped: namespaces are allowed here");
        return;
    }
    let reason = "cannot create the namespaces: Operation not permitted (os error 1)";
    let run = |options: &[&str]| {
        let mut command = repro();
        command.args(options).arg(input("namespaces-denied", b""));
        command.arg("--").arg(program("exit-code")).arg("7");
        command.output().unwrap()
    };
    let text = stdout(&run(&[]), 0);
    assert!(text.starts_with("verdict    completed with exit code 7\n"));
    // Landlock needs no namespace.
    let line = if splicefuzz_e2e::landlock().is_some() {
        let missing = format!("landlock; no {LAYERS}: {reason}; denied by Landlock (ABI ");
        format!("\nsandbox    {missing}")
    } else {
        "\nsandbox    none: ".to_owned()
    };
    assert_eq!(text.matches(&line).count(), 1, "{text}");
    let mut report = parse(&stdout(&run(&["--format", "json"]), 0));
    for layer in &report["sandbox"]["layers"].as_array().unwrap()[..7] {
        assert_eq!(layer["reason"], reason);
    }
    assert!(!take_sandbox(&mut report));
    let text = stdout(&run(&["--sandbox", "off"]), 0);
    assert!(
        text.contains("\nsandbox    none: it was turned off\n"),
        "{text}"
    );

    let line = complaint(&run(&["--sandbox", "require"]), 3);
    assert!(line.contains(reason), "{line}");
    let place = Place::new("namespaces-denied-campaign", &SEEDS);
    let mut command = place.fuzz("--sandbox require --budget 1x");
    command.arg("--").arg(program("exit-code"));
    complaint(&finish(start(&mut command)), 3);
    assert_eq!(place.events(), [Value::Null; 0]);
}

#[test]
fn the_limits_are_for_the_target_and_not_for_its_launcher_in_namespaces() {
    if !promised() {
        return;
    }
    // Less than splicefuzz itself has to have.
    let path = program("exit-code");
    let options = "--sandbox require --memory-limit 6MiB --file-size-limit 2MiB";
    let output = target("limits", options, &[path.to_str().unwrap(), "7"]).output();
    assert_eq!(told(&output.unwrap()).0, NOTHING);
    let path = program("resources");
    let mut command = splicefuzz();
    command.args([
        "repro",
        "--no-core",
        "--sandbox",
        "require",
        "--format",
        "json",
    ]);
    command.args(["--file-size-limit", "2MiB"]);
    command.arg(input("namespaces-input-writes", b"w"));
    let report = parse(&stdout(&command.arg("--").arg(path).output().unwrap(), 5));
    assert_eq!(report["verdict"]["kind"], "limit_reached");
}
