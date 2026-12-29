/*
 * @file campaign.rs
 * @brief Prepares campaigns, runs them with a deadline and looks at what they leave.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

//! @brief Prepares campaigns, runs them with a deadline and looks at what they leave.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant};

use serde_json::Value;

use crate::support::{splicefuzz, vacant};

/// @brief How long a campaign may take before the test fails. They need a few
/// seconds; the rest is for a machine that is busy, and for a launcher that writes
/// its coverage at every start of a target.
const DEADLINE: Duration = Duration::from_secs(600);

/// @brief Seeds that keep the planted programs from ending with a signal.
pub const SEEDS: [(&str, &[u8]); 3] = [("a", b"name\n"), ("b", b"other\nline\n"), ("c", b"x")];

/// @brief The directories with inputs.
const FOLDERS: [&str; 4] = ["queue", "crashes", "hangs", "not-reproduced"];

/// @brief The directories of a campaign.
#[derive(Debug)]
pub struct Place {
    /// @brief The seeds.
    pub seeds: PathBuf,
    /// @brief The output directory. It does not exist yet.
    pub out: PathBuf,
}

impl Place {
    /// @brief Writes the seeds.
    ///
    /// @param test A name that is unique among the tests.
    ///
    /// @param seeds The name and the bytes of each.
    ///
    /// @return The directories.
    pub fn new(test: &str, seeds: &[(&str, &[u8])]) -> Self {
        let root = vacant(test);
        let place = Self {
            seeds: root.join("seeds"),
            out: root.join("out"),
        };
        fs::create_dir_all(&place.seeds).unwrap();
        for (name, bytes) in seeds {
            fs::write(place.seeds.join(name), bytes).unwrap();
        }
        place
    }

    /// @brief The start of `splicefuzz fuzz --blind`, with a long deadline for
    /// each execution. The target can be any program.
    ///
    /// @param options More options, separated by spaces.
    ///
    /// @return The command, without the target.
    pub fn fuzz(&self, options: &str) -> Command {
        self.guided(&format!("--blind {options}"))
    }

    /// @brief The same with coverage, for a target that `splicefuzz cc` built.
    ///
    /// @param options More options, separated by spaces.
    ///
    /// @return The command, without the target.
    pub fn guided(&self, options: &str) -> Command {
        let mut command = splicefuzz();
        command.arg("fuzz").arg("-i").arg(&self.seeds);
        command.arg("-o").arg(&self.out);
        command.args(options.split_whitespace());
        if !options.contains("--timeout") {
            command.args(["--timeout", "120s"]);
        }
        command
    }

    /// @brief Runs a blind campaign on a test program that reads a file.
    ///
    /// @param options The options, separated by spaces.
    ///
    /// @param program The test program.
    ///
    /// @return What the program did.
    pub fn run(&self, options: &str, program: &str) -> Output {
        let mut command = self.fuzz(options);
        finish(start(on(&mut command, program)))
    }

    /// @brief Reads the log.
    ///
    /// @return Its events. A last line without a line feed is not one.
    pub fn events(&self) -> Vec<Value> {
        let text = fs::read(self.out.join("events.jsonl")).unwrap_or_default();
        text.split_inclusive(|byte| *byte == b'\n')
            .filter(|line| line.ends_with(b"\n"))
            .map(|line| serde_json::from_slice(line).unwrap())
            .collect()
    }

    /// @brief Waits until the log has an event.
    ///
    /// @param name The name of the event.
    ///
    /// @param child The program, which must still be running.
    pub fn wait_for(&self, name: &str, child: &mut Child) {
        let start = Instant::now();
        while !self.events().iter().any(|event| event["event"] == name) {
            assert!(start.elapsed() < DEADLINE, "no event {name}");
            assert_eq!(child.try_wait().unwrap(), None, "it ended before {name}");
            sleep(Duration::from_millis(5));
        }
    }

    /// @brief Lists the inputs that the campaign saved.
    ///
    /// @return Their paths, in order.
    pub fn saved(&self) -> Vec<PathBuf> {
        FOLDERS
            .iter()
            .flat_map(|folder| list(&self.out.join(folder)))
            .filter(|path| !path.to_str().unwrap().contains(",before:"))
            .collect()
    }

    /// @brief Reads the part of the output directory that repeats, and the
    /// parameters.
    ///
    /// @return The bytes of each file, by its path in the directory.
    pub fn tree(&self) -> BTreeMap<PathBuf, Vec<u8>> {
        let mut files = self.saved();
        // With them, the earlier inputs of what was not reproduced.
        files.extend(list(&self.out.join("not-reproduced")));
        for folder in FOLDERS {
            files.extend(list(&self.out.join("splicefuzz/lineage").join(folder)));
        }
        for name in ["format", "seeds", "parameters"] {
            files.push(self.out.join("splicefuzz").join(name));
        }
        // It is there if the target gave a word.
        let words = self.out.join("splicefuzz/auto-dictionary");
        files.extend(words.exists().then_some(words));
        files
            .into_iter()
            .map(|path| {
                let bytes = fs::read(&path).unwrap();
                (path.strip_prefix(&self.out).unwrap().to_owned(), bytes)
            })
            .collect()
    }
}

/// @brief Lists the files of a directory, without the temporary ones.
///
/// @param directory The directory.
///
/// @return Their paths, in order.
pub fn list(directory: &Path) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = fs::read_dir(directory)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| {
            !path
                .file_name()
                .unwrap()
                .as_encoded_bytes()
                .starts_with(b".")
        })
        .collect();
    files.sort();
    files
}

/// @brief Adds a test program that reads the file in its first argument.
///
/// @param command The command.
///
/// @param program The test program.
///
/// @return The same command.
pub fn on<'command>(command: &'command mut Command, program: &str) -> &'command mut Command {
    command
        .arg("--")
        .arg(splicefuzz_e2e::program(program))
        .arg("@@")
}

/// @brief Starts the program and keeps what it writes.
///
/// @param command The command. What it writes has to fit in a pipe.
///
/// @return The process.
pub fn start(command: &mut Command) -> Child {
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap()
}

/// @brief Waits for the program, up to a deadline.
///
/// @param child The process.
///
/// @return What it did.
pub fn finish(mut child: Child) -> Output {
    let start = Instant::now();
    while child.try_wait().unwrap().is_none() {
        if start.elapsed() > DEADLINE {
            child.kill().unwrap();
            let output = child.wait_with_output().unwrap();
            panic!("it did not end in time: {output:?}");
        }
        sleep(Duration::from_millis(5));
    }
    child.wait_with_output().unwrap()
}

/// @brief Sends a signal to the program, and to no other process.
///
/// @param child The process.
///
/// @param signal The name of the signal, such as `INT`.
pub fn send(child: &Child, signal: &str) {
    // The shell has `kill` built in, so no package is needed for it.
    let status = Command::new("sh")
        .args(["-c", "kill -s \"$1\" \"$2\"", "sh", signal])
        .arg(child.id().to_string())
        .status()
        .unwrap();
    assert!(status.success());
}

/// @brief Checks that every saved input of a campaign can be rebuilt.
///
/// @param place The campaign.
///
/// @return How many there are.
pub fn all_rebuild(place: &Place) -> usize {
    let copy = place.out.with_file_name("rebuilt");
    let saved = place.saved();
    for path in &saved {
        let _ = fs::remove_file(&copy);
        let mut command = splicefuzz();
        command.arg("lineage").arg(path).arg("-o").arg(&copy);
        let output = finish(start(&mut command));
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        assert_eq!(fs::read(&copy).unwrap(), fs::read(path).unwrap());
    }
    saved.len()
}
