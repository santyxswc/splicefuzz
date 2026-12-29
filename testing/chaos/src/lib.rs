/*
 * @file lib.rs
 * @brief Cuts campaigns at any moment, and looks at what is left.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.8.0
 * @copyright Apache-2.0
 */

//! @brief Cuts campaigns at any moment, and looks at what is left.
//!
//! Everything here drives the real program from outside, as somebody who types its command
//! does. The property that all of it holds on to: **a deterministic campaign that is cut
//! any number of times and goes on leaves the same directory as one that never is.**
//!
//! No test waits a fixed time for something to be over. It looks again until it is, and
//! gives up after [`LONG`].

#![expect(
    clippy::missing_panics_doc,
    reason = "these are parts of tests, and a panic is how a test fails: `@note` says when"
)]

mod processes;
mod tree;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant};

pub use processes::{Process, family, kill, starter};
pub use splicefuzz_core::rng::Rng;
pub use tree::{Tree, tree};

/// @brief Longest time that something may take. Much more than it needs on a machine that
/// is busy, and less than a job of the CI has.
pub const LONG: Duration = Duration::from_secs(240);

/// @brief Time between two looks at something that is waited for.
const PAUSE: Duration = Duration::from_millis(2);

/// @brief The seed of every random decision of these tests. They print it.
pub const SEED: u64 = 0x0008_0000_2026_1228;

/// @brief The first inputs of every campaign.
const SEEDS: [(&str, &[u8]); 3] = [("a", b"name\n"), ("b", b"other\nline\n"), ("c", b"x")];

/// @brief Waits until something is true.
///
/// @param what What is waited for, for the message.
///
/// @param is_true Looks at it.
///
/// @note It panics after [`LONG`].
pub fn wait_until(what: &str, mut is_true: impl FnMut() -> bool) {
    let start = Instant::now();
    while !is_true() {
        assert!(start.elapsed() < LONG, "still not after {LONG:?}: {what}");
        sleep(PAUSE);
    }
}

/// @brief Waits until a process ends, and takes what it wrote.
///
/// @param child The process. What it writes has to fit in a pipe.
///
/// @return Its output.
///
/// @note It ends the process and panics after [`LONG`].
#[must_use]
pub fn finish(mut child: Child) -> Output {
    let start = Instant::now();
    while child.try_wait().expect("it can be waited for").is_none() {
        if start.elapsed() > LONG {
            let _ = child.kill();
            panic!("it did not end: {:?}", child.wait_with_output());
        }
        sleep(PAUSE);
    }
    child.wait_with_output().expect("its output can be read")
}

/// @brief Draws a number.
///
/// @param rng The random numbers.
///
/// @param below What it is below.
///
/// @return The number. 0 if nothing is below.
pub fn draw(rng: &mut Rng, below: u64) -> u64 {
    rng.next_u64() % below.max(1)
}

/// @brief A campaign that is run again and again.
#[derive(Debug, Clone)]
pub struct Scene {
    /// @brief The program that is tested.
    binary: PathBuf,
    /// @brief Where everything of this scene is.
    root: PathBuf,
    /// @brief The target.
    target: PathBuf,
    /// @brief An argument of the target that no other process has.
    mark: String,
    /// @brief The options that decide the campaign.
    options: Vec<String>,
}

impl Scene {
    /// @brief Prepares a campaign.
    ///
    /// @param binary The program that is tested.
    ///
    /// @param root A directory that no other test uses. What is in it is removed.
    ///
    /// @param target The target, which ignores its arguments.
    ///
    /// @param options The options that decide the campaign, separated by spaces.
    ///
    /// @return The campaign. Nothing runs yet.
    #[must_use]
    pub fn new(binary: PathBuf, root: PathBuf, target: PathBuf, options: &str) -> Self {
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("seeds")).expect("the directory of a test can be created");
        for (name, bytes) in SEEDS {
            fs::write(root.join("seeds").join(name), bytes).expect("a seed can be written");
        }
        let name = root.file_name().and_then(|name| name.to_str());
        let mark = format!("-chaos-{}", name.expect("the name of a test is text"));
        let options = options.split_whitespace().map(str::to_owned).collect();
        Self {
            binary,
            root,
            target,
            mark,
            options,
        }
    }

    /// @brief Gives a path of this scene.
    ///
    /// @param name Its name.
    ///
    /// @return The path.
    #[must_use]
    pub fn path(&self, name: &str) -> PathBuf {
        self.root.join(name)
    }

    /// @brief The command that begins the campaign.
    ///
    /// @param out Its output directory.
    ///
    /// @param more More options, separated by spaces.
    ///
    /// @return The command.
    #[must_use]
    pub fn begin(&self, out: &Path, more: &str) -> Command {
        let mut command = Command::new(&self.binary);
        command.args(["fuzz", "-i"]).arg(self.root.join("seeds"));
        self.complete(command, out, more)
    }

    /// @brief The command that goes on with it.
    ///
    /// @param out Its output directory.
    ///
    /// @param more More options, separated by spaces.
    ///
    /// @return The command.
    #[must_use]
    pub fn resume(&self, out: &Path, more: &str) -> Command {
        let mut command = Command::new(&self.binary);
        command.args(["fuzz", "--resume"]);
        self.complete(command, out, more)
    }

    /// @brief Adds what both commands have.
    ///
    /// @param command The start of the command.
    ///
    /// @param out The output directory.
    ///
    /// @param more More options, separated by spaces.
    ///
    /// @return The command.
    fn complete(&self, mut command: Command, out: &Path, more: &str) -> Command {
        command.arg("--quiet").arg("-o").arg(out);
        command.args(&self.options).args(more.split_whitespace());
        command.arg("--").arg(&self.target).arg(&self.mark);
        command.stdin(Stdio::null());
        command.stdout(Stdio::piped()).stderr(Stdio::piped());
        command
    }

    /// @brief Goes on with a campaign, or begins it if it has nothing to go on from.
    ///
    /// A directory without a checkpoint is one that was cut before its first execution. It
    /// has to be refused, and then somebody would remove it and begin again.
    ///
    /// @param out Its output directory.
    ///
    /// @param more More options, separated by spaces.
    ///
    /// @return The command, and whether the campaign begins.
    ///
    /// @note It panics if such a directory is accepted, or refused without saying why.
    #[must_use]
    pub fn go_on(&self, out: &Path, more: &str) -> (Command, bool) {
        if out.join("splicefuzz/checkpoint").exists() {
            return (self.resume(out, more), false);
        }
        if out.exists() {
            let child = self.resume(out, more).spawn();
            let output = finish(child.expect("the program can be started"));
            let said = String::from_utf8_lossy(&output.stderr);
            assert_eq!(output.status.code(), Some(2), "{said}");
            let reasons = [
                "the campaign has no checkpoint",
                "is not the output directory of a campaign",
            ];
            assert!(reasons.iter().any(|reason| said.contains(reason)), "{said}");
            fs::remove_dir_all(out).expect("what was cut can be removed");
        }
        (self.begin(out, more), true)
    }

    /// @brief Runs a command to its end.
    ///
    /// @param command The command.
    ///
    /// @return What it wrote on its standard error.
    ///
    /// @note It panics unless the exit code is the one of a campaign with findings, or if
    /// something of the campaign is left.
    pub fn run(&self, command: &mut Command) -> String {
        let output = finish(command.spawn().expect("the program can be started"));
        let said = String::from_utf8_lossy(&output.stderr).into_owned();
        assert_eq!(output.status.code(), Some(1), "{said}");
        self.nothing_is_left(&[]);
        said
    }

    /// @brief Runs the campaign without a cut.
    ///
    /// @param name The name of its output directory.
    ///
    /// @param more More options, separated by spaces.
    ///
    /// @return What it left.
    #[must_use]
    pub fn whole(&self, name: &str, more: &str) -> Tree {
        let out = self.path(name);
        self.run(&mut self.begin(&out, more));
        tree(&out)
    }

    /// @brief Kills a campaign, and waits until nothing of it runs.
    ///
    /// @param child The fuzzer.
    ///
    /// @param victim Who gets the SIGKILL.
    ///
    /// @return Whether the campaign was cut. It can have ended before.
    ///
    /// @note It panics if a process of the campaign is left after [`LONG`], or if the fuzzer
    /// says something else than an error when it lost its auxiliary process.
    #[must_use]
    pub fn cut(&self, mut child: Child, victim: Victim) -> bool {
        let fuzzer = child.id();
        let all = family(fuzzer);
        let auxiliary = starter(fuzzer).filter(|_| victim == Victim::Auxiliary);
        match auxiliary {
            Some(auxiliary) => kill(auxiliary),
            None => child.kill().expect("a process of this one can be killed"),
        }
        let output = finish(child);
        let was_cut = output.status.code() != Some(1);
        if auxiliary.is_some() && was_cut {
            let said = String::from_utf8_lossy(&output.stderr);
            assert_eq!(output.status.code(), Some(4), "{said}");
        }
        self.nothing_is_left(&all);
        was_cut
    }

    /// @brief Waits until no process of the campaign is there.
    ///
    /// @param known Processes that are known to be its own: the auxiliary process and the
    /// launchers have nothing in their arguments that tells whose they are.
    ///
    /// @note It panics after [`LONG`].
    pub fn nothing_is_left(&self, known: &[Process]) {
        wait_until("a process of the campaign is left", || {
            !known.iter().any(Process::is_alive) && self.marked().is_empty()
        });
    }

    /// @brief Finds the processes of the target, and its launchers.
    ///
    /// @return Their numbers. The fuzzer is not one of them.
    #[must_use]
    pub fn marked(&self) -> Vec<u32> {
        let mut found = splicefuzz_contract::marked(&self.mark);
        found.retain(|pid| !processes::has_argument(*pid, "fuzz"));
        found
    }

    /// @brief Removes everything of this scene. A test that fails leaves it.
    pub fn remove(self) {
        fs::remove_dir_all(&self.root).expect("the directory of a test can be removed");
    }
}

/// @brief Who gets the SIGKILL that cuts a campaign.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Victim {
    /// @brief The fuzzer.
    Fuzzer,
    /// @brief The process that starts the target for it, if there is one already.
    Auxiliary,
}

/// @brief What became of a campaign that was cut many times.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Cuts {
    /// @brief Kills that found it running.
    pub cuts: usize,
    /// @brief Those before its first checkpoint, after which it began again.
    pub early: usize,
    /// @brief Those of the auxiliary process.
    pub auxiliary: usize,
    /// @brief How many campaigns got to their end.
    pub ended: usize,
}

/// @brief Cuts a campaign at random moments until there were enough, and compares each one
/// that gets to its end with the one that was never cut.
///
/// @param scene The campaign.
///
/// @param more More options, separated by spaces.
///
/// @param cuts How many times.
///
/// @param rng Says when, and who is killed.
///
/// @return What happened.
pub fn cut_again_and_again(scene: &Scene, more: &str, cuts: usize, rng: &mut Rng) -> Cuts {
    let begin = Instant::now();
    let expected = scene.whole("whole", more);
    // So the moments are the same ones on a machine that is slow.
    let whole = u64::try_from(begin.elapsed().as_micros()).unwrap_or(u64::MAX);
    let out = scene.path("cut");
    let mut done = Cuts::default();
    let mut resumes = 0;
    while done.cuts < cuts {
        let (mut command, begins) = scene.go_on(&out, more);
        resumes = if begins { 0 } else { resumes + 1 };
        let child = command.spawn().expect("the program can be started");
        // Most of them early, where the directory is created or taken back.
        let limit = whole >> draw(rng, 9);
        sleep(Duration::from_micros(draw(rng, limit)));
        let victim = if draw(rng, 4) == 0 {
            Victim::Auxiliary
        } else {
            Victim::Fuzzer
        };
        if scene.cut(child, victim) {
            done.cuts += 1;
            done.auxiliary += usize::from(victim == Victim::Auxiliary);
            done.early += usize::from(!out.join("splicefuzz/checkpoint").exists());
        } else {
            expected.is_the_same(&tree(&out));
            done.ended += 1;
            fs::remove_dir_all(&out).expect("a campaign that ended can be removed");
        }
    }
    let (mut command, _) = scene.go_on(&out, more);
    scene.run(&mut command);
    expected.is_the_same(&tree(&out));
    done.ended += 1;
    println!("{done:?}, {resumes} resumes of the last one");
    done
}

/// @brief Which process of the target somebody else kills.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stranger {
    /// @brief The process that creates a copy of itself for the inputs.
    Forkserver,
    /// @brief The launcher, where the target has a PID namespace.
    Launcher,
}

/// @brief How long a process has to be there to be a forkserver. One that runs a single
/// input is gone long before, and a signal would be its verdict.
const SETTLED: Duration = Duration::from_millis(400);

impl Scene {
    /// @brief Kills a process that belongs to the target, once.
    ///
    /// @param child The fuzzer.
    ///
    /// @param stranger Which process.
    ///
    /// @return Whether one was killed. The campaign can have ended before.
    ///
    /// @note It panics if there is none for [`LONG`].
    pub fn disturb(&self, child: &mut Child, stranger: Stranger) -> bool {
        let start = Instant::now();
        while child.try_wait().expect("it can be waited for").is_none() {
            assert!(start.elapsed() < LONG, "there is no {stranger:?}");
            let found = self.stranger(child.id(), stranger);
            if let Some(process) = found {
                if stranger == Stranger::Forkserver {
                    sleep(SETTLED);
                }
                if process.is_alive() {
                    kill(process.pid);
                    return true;
                }
            }
            sleep(PAUSE);
        }
        false
    }

    /// @brief Finds a process to kill.
    ///
    /// @param fuzzer The fuzzer.
    ///
    /// @param stranger Which process.
    ///
    /// @return One of them.
    fn stranger(&self, fuzzer: u32, stranger: Stranger) -> Option<Process> {
        let auxiliary = starter(fuzzer)?;
        let mut below = family(auxiliary).into_iter();
        let is_target = |process: &Process| {
            let program = fs::read_link(format!("/proc/{}/exe", process.pid));
            program.is_ok_and(|path| path == self.target)
        };
        match stranger {
            // Its copies are below it, so it comes first.
            Stranger::Forkserver => below.find(is_target),
            // The first one below the auxiliary process.
            Stranger::Launcher => below.nth(1).filter(|process| !is_target(process)),
        }
    }
}
