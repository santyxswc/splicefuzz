/*
 * @file spawn.rs
 * @brief Tests of starting, waiting and cleaning up.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

//! @brief Tests of starting, waiting and cleaning up.

use std::error::Error as _;
use std::io;
use std::os::fd::{AsRawFd as _, OwnedFd};
use std::path::Path;
use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags, Timespec};
use rustix::process::{Pid, PidfdFlags};
use splicefuzz_core::Signal;
use splicefuzz_os::memfd::{CappedCapture, SealedInput};
use splicefuzz_os::probe::hard_limits;
use splicefuzz_os::spawn::{CoreDumps, Exit, Limits, Protection, SpawnError};

use crate::support::{LONG, alone, script, supervisor, text};

const KIB: u64 = 1024;

/// @brief Runs a script to its end and gives what it wrote.
///
/// @param script_text The script.
///
/// @return How it ended, and its standard error.
fn output(script_text: &str) -> (Exit, String) {
    let capture = CappedCapture::new(64 * KIB).unwrap();
    let running = supervisor().spawn(script(script_text, &capture)).unwrap();
    let exit = running.wait(LONG).unwrap();
    (exit, text(&capture))
}

/// @brief Reads the PID of the parent of a process.
///
/// @param pid The process, which has to exist.
///
/// @return The PID of its parent.
fn parent_of(pid: &str) -> u32 {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
    let line = status
        .lines()
        .find(|line| line.starts_with("PPid:"))
        .unwrap();
    line["PPid:".len()..].trim().parse().unwrap()
}

#[test]
fn an_exit_code_and_a_signal_are_told_apart() {
    assert_eq!(output("exit 0").0, Exit::Code(0));
    assert_eq!(output("exit 137").0, Exit::Code(137));
    let killed = Exit::Signal(Signal::new(9).unwrap());
    assert_eq!(output("kill -KILL $$").0, killed);
}

#[test]
fn the_deadline_ends_a_target() {
    let capture = CappedCapture::new(KIB).unwrap();
    let running = supervisor()
        .spawn(script(
            "trap '' TERM INT HUP; while :; do :; done",
            &capture,
        ))
        .unwrap();
    let pid = running.id();
    let start = Instant::now();
    assert_eq!(
        running.wait(Duration::from_millis(100)).unwrap(),
        Exit::TimedOut
    );
    assert!(start.elapsed() >= Duration::from_millis(100));
    assert!(!Path::new(&format!("/proc/{pid}")).exists());
}

#[test]
fn a_deadline_beyond_the_clock_is_no_deadline() {
    let capture = CappedCapture::new(KIB).unwrap();
    let running = supervisor().spawn(script("exit 4", &capture)).unwrap();
    assert_eq!(running.wait(Duration::MAX).unwrap(), Exit::Code(4));
}

#[test]
fn only_the_given_descriptors_are_open_in_the_target() {
    let input = SealedInput::new(b"data").unwrap();
    let kept = input.reader().unwrap();
    let number = kept.as_raw_fd();
    let capture = CappedCapture::new(64 * KIB).unwrap();
    let mut launch = script("exec >&2; ls /proc/$$/fd", &capture);
    launch.inherit = vec![kept];
    let running = supervisor().spawn(launch).unwrap();
    assert_eq!(running.wait(LONG).unwrap(), Exit::Code(0));
    let listed = text(&capture);
    let mut open: Vec<i32> = listed
        .split_whitespace()
        .map(|number| number.parse().unwrap())
        .collect();
    open.sort_unstable();
    assert_eq!(open, [0, 1, 2, number]);
}

#[test]
fn a_descriptor_that_this_process_inherited_does_not_reach_the_target() {
    // The outer shell opens a descriptor without close-on-exec and runs this
    // same test binary, which is then a process that inherited it.
    let inner = "SPLICEFUZZ_TEST_INNER";
    if std::env::var_os(inner).is_some() {
        assert!(Path::new("/proc/self/fd/9").exists());
        let (exit, listed) = output("exec >&2; ls /proc/$$/fd");
        assert_eq!(exit, Exit::Code(0));
        assert_eq!(
            listed.split_whitespace().collect::<Vec<_>>(),
            ["0", "1", "2"]
        );
        return;
    }
    let capture = CappedCapture::new(64 * KIB).unwrap();
    let mut launch = script(
        "exec 9</dev/null; exec \"$0\" --exact \
         spawn::a_descriptor_that_this_process_inherited_does_not_reach_the_target >&2",
        &capture,
    );
    launch.args.push(std::env::current_exe().unwrap().into());
    launch.env.push((inner.into(), "1".into()));
    // Under coverage, it says where the inner run writes its counters.
    if let Some(file) = std::env::var_os("LLVM_PROFILE_FILE") {
        launch.env.push(("LLVM_PROFILE_FILE".into(), file));
    }
    let running = supervisor().spawn(launch).unwrap();
    let exit = running.wait(LONG).unwrap();
    assert_eq!(exit, Exit::Code(0), "{}", text(&capture));
    assert!(text(&capture).contains("1 passed"), "{}", text(&capture));
}

#[test]
fn a_target_has_its_own_group_and_the_protections() {
    let (exit, report) = output(
        "grep NoNewPrivs /proc/self/status >&2; ulimit -Sc >&2; ulimit -Hc >&2; \
         cut -d' ' -f5 /proc/$$/stat >&2; echo $$ >&2",
    );
    assert_eq!(exit, Exit::Code(0));
    let lines: Vec<&str> = report.lines().collect();
    assert_eq!(lines[0], "NoNewPrivs:\t1");
    // The shell counts the limit in blocks, so one byte is shown as zero.
    assert_eq!(&lines[1..3], ["0", "0"]);
    assert_eq!(lines[3], lines[4]);
}

#[test]
fn core_dumps_can_be_allowed() {
    let own = std::fs::read_to_string("/proc/self/limits").unwrap();
    let limit = |limits: &str| {
        let line = limits
            .lines()
            .find(|line| line.starts_with("Max core"))
            .unwrap();
        line.to_owned()
    };
    for (core_dumps, inherited) in [(CoreDumps::Allow, true), (CoreDumps::Suppress, false)] {
        let capture = CappedCapture::new(64 * KIB).unwrap();
        let mut launch = script("cat /proc/self/limits >&2", &capture);
        launch.core_dumps = core_dumps;
        let running = supervisor().spawn(launch).unwrap();
        assert_eq!(running.wait(LONG).unwrap(), Exit::Code(0));
        let limits = text(&capture);
        if inherited {
            assert_eq!(limit(&limits), limit(&own));
        } else {
            let words: Vec<String> = limit(&limits)
                .split_whitespace()
                .map(str::to_owned)
                .collect();
            assert_eq!(words[4..6], ["1", "1"]);
        }
    }
}

#[test]
fn descendants_in_the_group_end_with_the_target() {
    let _alone = alone();
    let (exit, pid) = output("sleep 1000 & echo $! >&2");
    assert_eq!(exit, Exit::Code(0));
    // It ends without a sweep: nothing else sends it a signal. It is a child of
    // this process now, so its PID is its own until the sweep below.
    let child = Pid::from_raw(pid.trim().parse().unwrap()).unwrap();
    let child = rustix::process::pidfd_open(child, PidfdFlags::empty()).unwrap();
    let limit = Timespec::try_from(LONG).unwrap();
    let ended = rustix::event::poll(&mut [PollFd::new(&child, PollFlags::IN)], Some(&limit));
    assert_eq!(ended, Ok(1));
    supervisor().reap_orphans().unwrap();
    assert!(!Path::new(&format!("/proc/{}", pid.trim())).exists());
}

#[test]
fn an_orphan_that_left_the_group_is_adopted_by_this_process_and_killed() {
    let _alone = alone();
    // The target waits until the descendant is in its own session and has a
    // child, and ends while both are running.
    let (exit, pids) = output(
        "mkfifo /tmp/ready.$$; \
         setsid sh -c 'sleep 1000 & echo $$ $! >&2; echo >/tmp/ready.'$$'; wait' & \
         read line </tmp/ready.$$; rm /tmp/ready.$$",
    );
    assert_eq!(exit, Exit::Code(0), "{pids}");
    let pids: Vec<&str> = pids.split_whitespace().collect();
    let [session, child] = pids[..] else {
        panic!("{pids:?}");
    };
    // Not by the init of the container, which would keep them alive.
    assert_eq!(parent_of(session), std::process::id());
    assert_eq!(parent_of(child).to_string(), session);

    let sweep = supervisor().reap_orphans().unwrap();
    assert!(sweep.complete);
    assert_eq!(sweep.killed, 2);
    // One round for each generation, and one that finds none.
    assert_eq!(sweep.rounds, 3);
    for pid in [session, child] {
        assert!(!Path::new(&format!("/proc/{pid}")).exists());
    }
}

#[test]
fn a_sweep_does_not_touch_a_target_that_is_running() {
    let _alone = alone();
    let capture = CappedCapture::new(KIB).unwrap();
    let mut launch = script("read line; exit 5", &capture);
    let (reader, writer) = io::pipe().unwrap();
    launch.stdin = Some(OwnedFd::from(reader));
    let running = supervisor().spawn(launch).unwrap();
    assert!(supervisor().reap_orphans().unwrap().complete);
    // It is still waiting for this.
    io::Write::write_all(&mut &writer, b"\n").unwrap();
    assert_eq!(running.wait(LONG).unwrap(), Exit::Code(5));
}

#[test]
fn targets_and_sweeps_of_several_threads_do_not_disturb_each_other() {
    let _alone = alone();
    std::thread::scope(|scope| {
        for code in 0..4_u8 {
            scope.spawn(move || {
                for _ in 0..25 {
                    let capture = CappedCapture::new(KIB).unwrap();
                    let running = supervisor()
                        .spawn(script(&format!("exit {code}"), &capture))
                        .unwrap();
                    assert!(supervisor().reap_orphans().unwrap().complete);
                    assert_eq!(running.wait(LONG).unwrap(), Exit::Code(code));
                }
            });
        }
    });
}

/// @brief Runs a script with limits on what it uses.
///
/// @param script_text The script.
///
/// @param limits The limits.
///
/// @return How it ended, and its standard error.
fn limited(script_text: &str, limits: Limits) -> (Exit, String) {
    let capture = CappedCapture::new(KIB).unwrap();
    let mut launch = script(script_text, &capture);
    launch.limits = limits;
    let running = supervisor().spawn(launch).unwrap();
    let exit = running.wait(LONG).unwrap();
    (exit, text(&capture))
}

#[test]
fn a_file_ends_at_its_limit_and_the_target_with_it() {
    let file = std::env::temp_dir().join(format!("limited-{}", std::process::id()));
    let limits = Limits {
        file_size: Some(8 * KIB),
        address_space: None,
    };
    // Without the limit it would be 64 KiB. The shell is the one that writes.
    let write = format!(
        "exec >{}; line=$(printf %1023s); i=0; \
         while [ $i -lt 64 ]; do echo \"$line\" || exit 7; i=$((i+1)); done",
        file.display()
    );
    let size = || std::fs::metadata(&file).unwrap().len();
    let (exit, _) = limited(&write, limits);
    assert_eq!(exit, Exit::Signal(Signal::new(25).unwrap()));
    assert_eq!(size(), 8 * KIB);
    // Who ignores the signal gets an error, and the limit is still there.
    let (exit, _) = limited(&format!("trap '' XFSZ; {write}"), limits);
    assert_eq!(exit, Exit::Code(7));
    assert_eq!(size(), 8 * KIB);
    assert_eq!(limited(&write, Limits::default()).0, Exit::Code(0));
    assert_eq!(size(), 64 * KIB);
    std::fs::remove_file(file).unwrap();
}

#[test]
fn a_target_cannot_raise_its_limits() {
    let limits = Limits {
        file_size: Some(8 * KIB),
        address_space: Some(KIB << 20),
    };
    let (exit, report) = limited(
        "ulimit -Sf 17 2>/dev/null && exit 1; ulimit -v unlimited 2>/dev/null && exit 2; \
         grep -E 'Max (file size|address)' /proc/self/limits >&2",
        limits,
    );
    assert_eq!(exit, Exit::Code(0), "{report}");
    let words: Vec<&str> = report.split_whitespace().collect();
    assert_eq!(words[..5], ["Max", "file", "size", "8192", "8192"]);
    let address_space = "1073741824";
    assert_eq!(
        words[6..11],
        ["Max", "address", "space", address_space, address_space]
    );
}

#[test]
fn a_limit_that_cannot_be_set_is_an_error_and_nothing_runs() {
    // Only a limit of this process that is not infinite can be too low, so the
    // test runs again under one.
    const NESTED: &str = "SPLICEFUZZ_TEST_LOW_LIMIT";
    if std::env::var_os(NESTED).is_none() {
        let capture = CappedCapture::new(64 * KIB).unwrap();
        let mut launch = script(
            "exec \"$0\" --exact spawn::a_limit_that_cannot_be_set_is_an_error_and_nothing_runs >&2",
            &capture,
        );
        launch
            .args
            .push(std::env::current_exe().unwrap().into_os_string());
        launch.env.push((NESTED.into(), "1".into()));
        launch.limits.file_size = Some(KIB << 20);
        let exit = supervisor().spawn(launch).unwrap().wait(LONG).unwrap();
        assert_eq!(exit, Exit::Code(0), "{}", text(&capture));
        assert!(text(&capture).contains("1 passed"), "{}", text(&capture));
        return;
    }
    assert_eq!(hard_limits().file_size, Some(KIB << 20));
    // Whoever is root can raise a hard limit.
    if rustix::process::geteuid().is_root() {
        return;
    }
    let capture = CappedCapture::new(KIB).unwrap();
    let mut launch = script("echo it ran >&2", &capture);
    launch.limits.file_size = Some((KIB << 20) + 1);
    let error = supervisor().spawn(launch).unwrap_err();
    assert_eq!(
        error.to_string(),
        "the new process could not be protected: the limit on the size of a file"
    );
    assert!(matches!(
        error,
        SpawnError::Protect {
            protection: Protection::FileSize,
            ..
        }
    ));
    assert_eq!(text(&capture), "");
}

#[test]
fn a_program_that_cannot_be_executed_is_an_error() {
    let garbage = std::env::temp_dir().join(format!("garbage-{}", std::process::id()));
    std::fs::copy("/bin/sh", &garbage).unwrap();
    std::fs::write(&garbage, "exit 0\n").unwrap();
    let cases = [
        (Path::new("/nonexistent/program"), libc::ENOENT),
        (Path::new("/etc/passwd"), libc::EACCES),
        (Path::new("/tmp"), libc::EACCES),
        // `execvp` would give this one to the shell, and it would exit with 0.
        (&garbage, libc::ENOEXEC),
    ];
    for (program, errno) in cases {
        let capture = CappedCapture::new(KIB).unwrap();
        let mut launch = script("", &capture);
        launch.program = program.into();
        let error = supervisor().spawn(launch).unwrap_err();
        assert!(error.source().is_some());
        assert_eq!(error.to_string(), "the program could not be executed");
        let SpawnError::Execute(source) = error else {
            panic!("{program:?}: {error:?}");
        };
        assert_eq!(source.raw_os_error(), Some(errno), "{program:?}");
    }
    std::fs::remove_file(garbage).unwrap();
}

#[test]
fn a_zero_byte_is_an_error() {
    let capture = CappedCapture::new(KIB).unwrap();
    let mut program = script("", &capture);
    program.program = "/bin/sh\0".into();
    let mut argument = script("", &capture);
    argument.args.push("a\0b".into());
    let mut variable = script("", &capture);
    variable.env.push(("A".into(), "\0".into()));
    for launch in [program, argument, variable] {
        let error = supervisor().spawn(launch).unwrap_err();
        assert!(matches!(error, SpawnError::ZeroByte), "{error:?}");
        assert!(error.source().is_none());
        assert!(error.to_string().contains("zero byte"));
    }
}

#[test]
fn the_standard_output_is_kept_only_if_somebody_wants_it() {
    let (stdout, stderr) = (
        CappedCapture::new(4096).unwrap(),
        CappedCapture::new(4096).unwrap(),
    );
    for wanted in [false, true] {
        let mut launch = script("echo out; echo err >&2", &stderr);
        launch.stdout = wanted.then(|| stdout.writer().unwrap());
        let running = supervisor().spawn(launch).unwrap();
        assert_eq!(running.wait(LONG).unwrap(), Exit::Code(0));
        let expected = if wanted { &b"out\n"[..] } else { b"" };
        assert_eq!(stdout.contents().unwrap(), expected);
        assert_eq!(stderr.contents().unwrap(), b"err\n");
    }
}
