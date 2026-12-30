/*
 * @file tests.rs
 * @brief The auxiliary process against a hostile fuzzer, and the other way round.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.8.0
 * @copyright Apache-2.0
 */

//! @brief The auxiliary process against a hostile fuzzer, and the other way round.
//!
//! What it does runs in a thread here, and its launcher is a program that only stays
//! alive, or only ends. The tests of the command line have the real processes.

use std::path::{Path, PathBuf};

use rustix::fs::{Mode, OFlags};
use rustix::net::SendFlags;

use super::message::{LEN, Message};
use super::server::{Places, Server, errno};
use super::*;
use crate::memfd::CappedCapture;
use crate::sandbox::template::Shape;
use crate::spawn::Protection;

/// @brief A program that ends only if it is killed, whatever its arguments are.
const STAYS: &str = "/usr/bin/yes";

/// @brief One that ends at once.
const ENDS: &str = "/bin/false";

/// @brief Far more than anything here needs.
const LONG: Duration = Duration::from_secs(60);

/// @brief The fuzzer, in the hands of somebody else.
struct Hostile(OwnedFd);

impl Hostile {
    /// @brief Sends anything.
    fn send(&self, bytes: &[u8]) {
        let sent = rustix::net::send(&self.0, bytes, SendFlags::NOSIGNAL).unwrap();
        assert_eq!(sent, bytes.len());
    }

    /// @brief Asks for something, with some descriptors.
    fn ask(&self, request: Request, descriptors: usize) {
        // The kinds that a start takes: the second one is the connection to the launcher.
        let memory = CappedCapture::new(1).unwrap().writer().unwrap();
        let (pipe, _) = io::pipe().unwrap();
        let (socket, _) = message::pair().unwrap();
        let kinds = [memory.as_fd(), socket.as_fd(), pipe.as_fd()];
        let descriptors: Vec<_> = kinds.into_iter().cycle().take(descriptors).collect();
        message::send(&self.0, request, &descriptors).unwrap();
    }

    /// @brief Waits for an answer. `None` is the end.
    fn hear(&self) -> Option<(Answer, Vec<OwnedFd>)> {
        assert!(await_end(&self.0, LONG).unwrap());
        message::receive(&self.0).unwrap()
    }

    /// @brief Starts the only template.
    fn start(&self) -> (u32, OwnedFd) {
        self.ask(Request::Start(0), 3);
        match self.hear() {
            Some((Answer::Started { number, .. }, mut descriptors)) => {
                (number, descriptors.pop().unwrap())
            }
            other => panic!("{other:?}"),
        }
    }
}

/// @brief Opens `/dev/null`.
fn null() -> OwnedFd {
    let file = File::options().read(true).write(true).open("/dev/null");
    file.unwrap().into()
}

/// @brief Runs an auxiliary process with one template, which takes three descriptors.
///
/// @param launcher What it starts as the launcher.
///
/// @param test What the fuzzer does. When it returns, the connection is closed.
///
/// @post It ended.
fn serve(launcher: &str, test: impl FnOnce(&Hostile)) {
    let own = rustix::process::getpid();
    let own = rustix::process::pidfd_open(own, PidfdFlags::empty()).unwrap();
    serve_for(own, launcher, Vec::new(), test);
}

/// @brief Does what [`serve`] does for a fuzzer that is another process, with something
/// that was started already.
fn serve_for(
    engine: OwnedFd,
    launcher: &str,
    alive: Vec<(u32, Running)>,
    test: impl FnOnce(&Hostile),
) {
    let (ours, theirs) = message::pair().unwrap();
    let templates = vec![Template::from_parts(null(), Shape::from_number(1).unwrap())];
    let server = Server {
        socket: theirs,
        engine,
        launcher: launcher.into(),
        temporary: PathBuf::from("/nonexistent"),
        most: 2,
        places: Places::of(&templates),
        templates,
        supervisor: Supervisor::install().unwrap(),
        alive,
        next: u32::MAX,
    };
    std::thread::scope(|scope| {
        scope.spawn(|| server.serve());
        let hostile = Hostile(ours);
        assert_eq!(hostile.hear().unwrap().0, Answer::Ready);
        test(&hostile);
        drop(hostile);
    });
}

#[test]
fn garbage_ends_it_and_what_it_started() {
    let unknown = {
        let mut bytes = Request::Sweep.encode();
        bytes[0] = 4;
        bytes
    };
    let padded = {
        let mut bytes = Request::Kill(u32::MAX).encode();
        bytes[LEN - 1] = 1;
        bytes
    };
    let long = [Request::Sweep.encode().as_slice(), &[0]].concat();
    let cases: [&dyn Fn(&Hostile); 14] = [
        &|hostile| hostile.send(&Request::Sweep.encode()[..LEN - 1]),
        &|hostile| hostile.send(&[3]),
        &|hostile| hostile.send(&long),
        &|hostile| hostile.send(&[1; 4096]),
        &|hostile| hostile.send(&unknown),
        &|hostile| hostile.send(&padded),
        // What it says itself is no request, and there is none for a new template.
        &|hostile| hostile.send(&Answer::Ready.encode()),
        &|hostile| hostile.ask(Request::Start(1), 3),
        &|hostile| hostile.ask(Request::Start(u32::MAX), 3),
        &|hostile| hostile.ask(Request::Start(0), 2),
        &|hostile| hostile.ask(Request::Start(0), 4),
        &|hostile| hostile.ask(Request::Start(0), 0),
        &|hostile| hostile.ask(Request::Kill(u32::MAX), 1),
        &|hostile| hostile.ask(Request::Sweep, 1),
    ];
    for (index, case) in cases.into_iter().enumerate() {
        serve(STAYS, |hostile| {
            let (_, process) = hostile.start();
            assert!(!await_end(&process, Duration::ZERO).unwrap());
            case(hostile);
            // The end is the only answer.
            assert!(hostile.hear().is_none(), "{index}");
            assert!(await_end(&process, LONG).unwrap(), "{index}");
        });
    }
}

#[test]
fn a_target_gets_no_way_to_a_file_from_a_hostile_fuzzer() {
    let path = std::env::current_exe().unwrap();
    let open = |path: &Path, flags| {
        rustix::fs::open(path, flags | OFlags::CLOEXEC, Mode::empty()).unwrap()
    };
    // Landlock lets a confined process open the first two.
    let ways = [
        open("/".as_ref(), OFlags::PATH),
        open(&path, OFlags::PATH),
        open("/".as_ref(), OFlags::RDONLY),
        open(&path, OFlags::RDONLY),
        null(),
    ];
    let (pipe, _) = io::pipe().unwrap();
    let memory = CappedCapture::new(1).unwrap().writer().unwrap();
    let (socket, _) = message::pair().unwrap();
    let taken = [pipe.as_fd(), socket.as_fd(), memory.as_fd()];
    let mut attempts = Vec::new();
    for way in &ways {
        attempts.extend((0..3).map(|place| (place, way.as_fd())));
    }
    // Over a socket, any of them could be sent to the target later. And the launcher
    // gets nothing but a socket.
    attempts.extend([(0, socket.as_fd()), (2, socket.as_fd())]);
    attempts.extend([(1, pipe.as_fd()), (1, memory.as_fd())]);
    for (place, way) in attempts {
        serve(STAYS, |hostile| {
            let mut descriptors = taken;
            descriptors[place] = way;
            message::send(&hostile.0, Request::Start(0), &descriptors).unwrap();
            assert!(hostile.hear().is_none(), "{way:?} {place}");
        });
    }
    serve(STAYS, |hostile| {
        message::send(&hostile.0, Request::Start(0), &taken).unwrap();
        let (answer, _) = hostile.hear().unwrap();
        assert!(matches!(answer, Answer::Started { .. }), "{answer:?}");
    });
}

#[test]
fn it_ends_with_the_fuzzer_also_if_somebody_else_has_the_connection() {
    // One that no sweep of another test takes for an orphan.
    let fuzzer = start(STAYS);
    let engine = fuzzer.pidfd().try_clone().unwrap();
    serve_for(engine, STAYS, Vec::new(), |hostile| {
        let (_, process) = hostile.start();
        // A target that was given the end of the fuzzer would keep it open like this.
        let _copy = hostile.0.try_clone().unwrap();
        drop(fuzzer);
        assert!(hostile.hear().is_none());
        assert!(await_end(&process, LONG).unwrap());
    });
}

#[test]
fn only_what_it_started_is_killed_and_few_are_alive() {
    serve(STAYS, |hostile| {
        // Nobody was given these numbers. The PID of this process is one of them.
        for number in [0, 7, std::process::id()] {
            hostile.ask(Request::Kill(number), 0);
        }
        let (first, one) = hostile.start();
        let (second, two) = hostile.start();
        // The numbers begin again after the last one.
        assert_eq!((first, second), (u32::MAX, 0));
        for _ in 0..3 {
            hostile.ask(Request::Start(0), 3);
            let (answer, descriptors) = hostile.hear().unwrap();
            assert_eq!(answer, Answer::Refused(Refusal::Busy, 0));
            assert!(descriptors.is_empty());
        }
        // The second time it is not there any more.
        for _ in 0..2 {
            hostile.ask(Request::Kill(first), 0);
        }
        let ended = hostile.hear().unwrap().0;
        assert_eq!(ended, Answer::Ended(first, Exit::TimedOut));
        assert!(await_end(&one, Duration::ZERO).unwrap());
        assert!(!await_end(&two, Duration::ZERO).unwrap());
        // There is room again, and the number of one that is alive is not given twice.
        assert_eq!(hostile.start().0, 1);
        hostile.ask(Request::Sweep, 0);
        let answer = hostile.hear().unwrap().0;
        assert!(matches!(answer, Answer::Swept { complete: true, .. }));
        assert!(!await_end(&two, Duration::ZERO).unwrap());
    });
}

#[test]
fn a_number_that_is_still_alive_is_not_given_again() {
    let own = rustix::process::pidfd_open(rustix::process::getpid(), PidfdFlags::empty());
    let old = (u32::MAX, start(STAYS));
    serve_for(own.unwrap(), STAYS, vec![old], |hostile| {
        assert_eq!(hostile.start().0, 0);
    });
}

#[test]
fn an_error_travels_as_a_number_and_keeps_its_kind() {
    for (error, number) in [
        (io::Error::from_raw_os_error(libc::EPERM), libc::EPERM),
        (io::ErrorKind::TimedOut.into(), libc::ETIMEDOUT),
        (io::ErrorKind::Unsupported.into(), libc::EOPNOTSUPP),
        (io::Error::other("no number"), libc::EIO),
    ] {
        assert_eq!(errno(&error), number);
    }
}

#[test]
fn an_auxiliary_process_that_cannot_begin_ends_without_a_word() {
    use std::os::fd::IntoRawFd as _;
    let begin = |reserved: &str, more: &[&str]| {
        let (ours, theirs) = message::pair().unwrap();
        let own = rustix::process::pidfd_open(rustix::process::getpid(), PidfdFlags::empty());
        // It takes them, as a process does that has just been executed.
        let numbers = [theirs, own.unwrap()].map(|own| own.into_raw_fd().to_string());
        let mut args = vec![numbers[0].as_str(), &numbers[1], "/tmp", reserved, "4"];
        args.extend(more);
        let args: Vec<&std::ffi::OsStr> =
            args.into_iter().map(std::convert::AsRef::as_ref).collect();
        let code = run(&args);
        assert!(message::receive::<Answer>(&ours).unwrap().is_none());
        code
    };
    // The output that it has to remove is not there.
    assert_eq!(begin("/nonexistent/output", &[]), Some(1));
    // Half a template.
    assert_eq!(begin("-", &["9"]), None);
}

#[test]
fn an_end_is_told_and_a_launcher_that_is_not_there_is_an_error() {
    serve(ENDS, |hostile| {
        let (number, _process) = hostile.start();
        let ended = hostile.hear().unwrap().0;
        assert_eq!(ended, Answer::Ended(number, Exit::Code(1)));
    });
    serve("/nonexistent", |hostile| {
        hostile.ask(Request::Start(0), 3);
        let Some((Answer::Refused(Refusal::Launcher, code), _)) = hostile.hear() else {
            panic!("something was started");
        };
        let error = refused(Refusal::Launcher, code);
        assert!(matches!(error, SpawnError::Launcher(source)
            if source.kind() == io::ErrorKind::NotFound));
    });
}

#[test]
fn a_program_with_other_arguments_is_no_auxiliary_process() {
    let huge = "9".repeat(400);
    let cases: [&[&str]; 8] = [
        &[],
        &["3"],
        &["3", "4", "/tmp", "-"],
        &["0", "1", "/tmp", "-", "4"],
        &[&huge, &huge, "/tmp", "-", "4"],
        &["99998", "99999", "/tmp", "-", "4"],
        &["99998", "99998", "/tmp", "-", "4", "99997"],
        &["99998", "99999", "/tmp", "-", "x", "99997", "70000"],
    ];
    for args in cases {
        let args: Vec<&std::ffi::OsStr> = args.iter().map(std::convert::AsRef::as_ref).collect();
        assert_eq!(run(&args), None, "{args:?}");
    }
}

/// @brief Starts a program without arguments, which the sweeps of this process know.
///
/// @param program The program.
///
/// @return The process.
fn start(program: &str) -> Running {
    Supervisor::start(launch(program)).unwrap()
}

/// @brief Describes how to start a program without arguments.
///
/// @param program The program.
///
/// @return The start.
fn launch(program: &str) -> Launch {
    Launch {
        program: program.into(),
        args: Vec::new(),
        env: Vec::new(),
        stdin: None,
        stdout: None,
        stderr: null(),
        inherit: Vec::new(),
        core_dumps: CoreDumps::Suppress,
        limits: Limits::default(),
    }
}

/// @brief Connects to an auxiliary process that is this test.
///
/// @param plans What it can start.
///
/// @return The process for the fuzzer, and the other end.
fn impostor(plans: Vec<Plan>) -> (Auxiliary, OwnedFd) {
    let (ours, theirs) = message::pair().unwrap();
    let client = Client {
        plans,
        connection: Mutex::new(Connection {
            socket: Some(ours),
            ended: Vec::new(),
        }),
        children: None,
        process: start(ENDS),
    };
    (Auxiliary(Arc::new(client)), theirs)
}

/// @brief Describes a start.
fn plan(program: &str) -> Plan {
    Plan {
        program: program.into(),
        args: Vec::new(),
        env: Vec::new(),
        stdin: false,
        stdout: false,
        inherit: 0,
        core_dumps: CoreDumps::Suppress,
        limits: Limits::default(),
    }
}

/// @brief Tells whether an error says that the process is gone.
fn is_lost(error: &io::Error) -> bool {
    error
        .get_ref()
        .is_some_and(<dyn Error + Send + Sync>::is::<AuxiliaryLost>)
}

#[test]
fn the_fuzzer_believes_only_the_answer_to_its_question() {
    let swept = Answer::Swept {
        killed: 1,
        rounds: 2,
        complete: true,
    };
    // To a start: another answer, a start without its descriptor, and a PID that is none.
    for (answer, descriptors) in [
        (Answer::Ready, 0),
        (swept, 0),
        (Answer::Started { number: 1, pid: 1 }, 0),
        (Answer::Started { number: 1, pid: 1 }, 2),
        (Answer::Started { number: 1, pid: 0 }, 1),
    ] {
        let (auxiliary, theirs) = impostor(vec![plan("/a")]);
        let null = null();
        message::send(&theirs, answer, &vec![null.as_fd(); descriptors]).unwrap();
        let error = auxiliary.launch(&plan("/a"), Vec::new()).unwrap_err();
        assert!(matches!(&error, SpawnError::Auxiliary(source) if is_lost(source)));
        // After that nothing is asked any more.
        assert!(is_lost(&auxiliary.sweep().unwrap_err()));
        assert!(is_lost(&auxiliary.finish(1, true).unwrap_err()));
    }
    // To the other two.
    let (auxiliary, theirs) = impostor(Vec::new());
    message::send(&theirs, Answer::Ready, &[]).unwrap();
    assert!(is_lost(&auxiliary.sweep().unwrap_err()));
    let (auxiliary, theirs) = impostor(Vec::new());
    message::send(&theirs, swept, &[]).unwrap();
    assert!(is_lost(&auxiliary.finish(1, false).unwrap_err()));
    // Garbage, and an end.
    let (auxiliary, theirs) = impostor(Vec::new());
    rustix::net::send(&theirs, b"x", SendFlags::NOSIGNAL).unwrap();
    assert!(is_lost(&auxiliary.sweep().unwrap_err()));
    let (auxiliary, theirs) = impostor(Vec::new());
    drop(theirs);
    let error = auxiliary.finish(1, false).unwrap_err();
    assert_eq!(
        error.to_string(),
        "the auxiliary process ended before the fuzzer did"
    );
}

#[test]
fn ends_that_come_early_are_kept_until_somebody_asks() {
    let (auxiliary, theirs) = impostor(vec![plan("/a")]);
    let error = auxiliary.launch(&plan("/b"), Vec::new()).unwrap_err();
    assert!(matches!(error, SpawnError::Unplanned));
    for answer in [
        Answer::Ended(1, Exit::Code(1)),
        Answer::Ended(2, Exit::TimedOut),
        Answer::NotSwept(libc::EOPNOTSUPP),
        Answer::Lost(3, libc::ETIMEDOUT),
        Answer::Refused(Refusal::Busy, 0),
    ] {
        message::send(&theirs, answer, &[]).unwrap();
    }
    let error = auxiliary.sweep().unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::Unsupported);
    let error = auxiliary.launch(&plan("/a"), Vec::new()).unwrap_err();
    assert!(matches!(error, SpawnError::Busy));
    assert_eq!(auxiliary.finish(2, true).unwrap(), Exit::TimedOut);
    let error = auxiliary.finish(3, false).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    assert_eq!(auxiliary.finish(1, false).unwrap(), Exit::Code(1));
    assert_eq!(auxiliary, auxiliary.clone());
    assert_ne!(auxiliary, impostor(Vec::new()).0);
}

#[test]
fn an_error_of_a_start_is_the_same_on_both_sides() {
    let source = || io::Error::from_raw_os_error(libc::EAGAIN);
    let errors = [
        SpawnError::Process(source()),
        SpawnError::Launcher(source()),
        SpawnError::Protect {
            protection: Protection::ParentDeath,
            source: source(),
        },
        SpawnError::Confine {
            step: Confinement::Scratch,
            path: Some(std::env::temp_dir()),
            source: source(),
        },
    ];
    for error in errors {
        let expected = format!("{error:?}");
        let Answer::Refused(why, code) = refusal(error) else {
            panic!("it is an error");
        };
        assert_eq!(format!("{:?}", refused(why, code)), expected);
    }
    // It never happens there.
    let answer = refusal(SpawnError::ZeroByte);
    assert_eq!(answer, Answer::Refused(Refusal::Process, libc::EIO));
}

#[test]
fn what_cannot_be_an_auxiliary_process_is_an_error() {
    let layers = crate::sandbox::Layers::default();
    let sandbox = |launcher: &str| Sandbox::new(launcher.into(), layers, 1, None);
    let start = |launcher, plans| Auxiliary::start(&sandbox(launcher), plans, None).unwrap_err();
    // It ends, and does not say that it is ready.
    let error = start(ENDS, Vec::new());
    assert!(matches!(&error, SpawnError::Auxiliary(source) if is_lost(source)));
    let error = start("/nonexistent", Vec::new());
    assert!(matches!(&error, SpawnError::Auxiliary(source)
        if source.kind() == io::ErrorKind::NotFound));
    assert!(Path::new(ENDS).exists());
    let many = Plan {
        inherit: MOST_DESCRIPTORS,
        ..plan(ENDS)
    };
    let missing = start(ENDS, vec![plan("/nonexistent")]);
    assert!(matches!(missing, SpawnError::Execute(_)));
    for plans in [vec![many], vec![plan(ENDS); MOST_PLANS + 1]] {
        let error = start(ENDS, plans);
        assert!(matches!(&error, SpawnError::Auxiliary(source)
            if source.kind() == io::ErrorKind::InvalidInput));
    }
}

#[test]
fn a_launcher_that_dies_with_its_auxiliary_process_is_not_blamed() {
    let layers = crate::sandbox::Layer::ALL.into_iter().fold(
        crate::sandbox::Layers::default(),
        crate::sandbox::Layers::with,
    );
    // The launcher ends before it says anything. It is one that somebody killed, or the
    // auxiliary process ended and took it along.
    for lives in [true, false] {
        let (auxiliary, theirs) = impostor(vec![plan("/a")]);
        let sandbox = Sandbox::new(ENDS.into(), layers, 1, None).started_by(auxiliary);
        let supervisor = Supervisor::install().unwrap().within(Some(sandbox));
        std::thread::scope(|scope| {
            scope.spawn(move || {
                let (request, descriptors) = message::receive::<Request>(&theirs).unwrap().unwrap();
                assert_eq!(request, Request::Start(0));
                let own = rustix::process::getpid();
                let process = rustix::process::pidfd_open(own, PidfdFlags::empty()).unwrap();
                let started = Answer::Started { number: 1, pid: 1 };
                message::send(&theirs, started, &[process.as_fd()]).unwrap();
                if lives {
                    let ended = Answer::Ended(1, Exit::Code(125));
                    message::send(&theirs, ended, &[]).unwrap();
                    drop(descriptors);
                    // Until the other side has finished with it.
                    while message::receive::<Request>(&theirs).unwrap().is_some() {}
                }
            });
            let error = supervisor.spawn(launch("/a"));
            let error = error.unwrap_err();
            drop(supervisor);
            if lives {
                assert!(matches!(error, SpawnError::Launcher(_)), "{error:?}");
            } else {
                assert!(matches!(&error, SpawnError::Auxiliary(source) if is_lost(source)));
            }
        });
    }
}

#[test]
fn nobody_is_asked_if_a_target_is_the_only_child() {
    let (mut auxiliary, _theirs) = impostor(Vec::new());
    let target = start(STAYS);
    let own = target.id();
    // Without the list, or with one that is empty, only the process itself knows.
    assert!(!auxiliary.has_only(&target));
    let mut list = |text: &str| {
        let flags = rustix::fs::MemfdFlags::CLOEXEC;
        let file = File::from(rustix::fs::memfd_create("children", flags).unwrap());
        file.write_all_at(text.as_bytes(), 0).unwrap();
        Arc::get_mut(&mut auxiliary.0).unwrap().children = Some(file);
        auxiliary.has_only(&target)
    };
    let many = format!("{own} {}", "77 ".repeat(100));
    for other in [
        "",
        "77 ",
        &format!("{own}"),
        &format!("{own}7 "),
        &format!("7{own} "),
        &format!("{own} 77 "),
        &format!("77 {own} "),
        &many,
    ] {
        assert!(!list(other), "{other}");
    }
    let alone = format!("{own} ");
    assert!(list(&alone));
    // The number can be of somebody else then.
    rustix::process::pidfd_send_signal(target.pidfd(), rustix::process::Signal::KILL).unwrap();
    assert!(await_end(target.pidfd(), LONG).unwrap());
    assert!(!auxiliary.has_only(&target));
}

#[test]
fn the_list_of_the_children_is_the_one_of_the_process() {
    let target = start(STAYS);
    let list = children_of(target.id()).unwrap();
    assert_eq!(list.read_at(&mut [0; 8], 0).unwrap(), 0);
    assert!(children_of(u32::MAX).is_none());
}

#[test]
fn places_that_change_at_every_start_are_not_kept() {
    let Some(landlock) = crate::sandbox::Landlock::of_this_kernel() else {
        return;
    };
    // In a directory that is hidden as a whole, so what others do there changes nothing.
    let root = std::env::temp_dir().canonicalize().unwrap();
    let root = root.join(format!("auxiliary-places-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let hidden = root.join("hidden");
    std::fs::create_dir_all(&hidden).unwrap();
    let layers = crate::sandbox::Layers::default().with(crate::sandbox::Layer::Landlock);
    let plain = Sandbox::new(ENDS.into(), layers, 1, None);
    let mut sandbox = plain.clone();
    sandbox.show(&root).unwrap();
    sandbox.hide(&hidden).unwrap();
    assert_eq!(sandbox.landlock(), Some(landlock));
    let template = |sandbox: &Sandbox| Template::new(sandbox, &plan(ENDS)).unwrap();

    let mut places = Places::of(&[template(&plain), template(&plain)]);
    for _ in 0..100 {
        assert!(places.rules().is_some());
    }
    let mut places = Places::of(&[template(&sandbox)]);
    assert!(places.rules().is_some());
    for number in 1..16 {
        std::fs::write(root.join(number.to_string()), "").unwrap();
        assert!(places.rules().is_some(), "{number}");
    }
    std::fs::write(root.join("16"), "").unwrap();
    for _ in 0..2 {
        assert!(places.rules().is_none());
    }

    // Two sandboxes, and none.
    assert!(
        Places::of(&[template(&sandbox), template(&plain)])
            .rules()
            .is_none()
    );
    let nothing = Template::from_parts(null(), Shape::from_number(1).unwrap());
    assert!(Places::of(&[nothing]).rules().is_none());
    assert!(Places::of(&[]).rules().is_none());
    let mut places = Places::of(&[template(&sandbox)]);
    std::fs::remove_dir_all(&root).unwrap();
    assert!(places.rules().is_none());
}
