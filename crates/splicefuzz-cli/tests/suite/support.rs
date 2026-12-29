/*
 * @file support.rs
 * @brief Builds input files and runs the program.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

//! @brief Builds input files and runs the program.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::{Value, json};
use splicefuzz::Denial;

/// @brief The program under test: the one that cargo built with these tests, or
/// the one in the variable `SPLICEFUZZ_TEST_BINARY`, such as the static binary
/// that `builder/release.sh` leaves.
///
/// @return Its path.
pub fn binary() -> PathBuf {
    std::env::var_os("SPLICEFUZZ_TEST_BINARY")
        .map_or_else(|| env!("CARGO_BIN_EXE_splicefuzz").into(), PathBuf::from)
}

/// @brief The program, ready to receive arguments.
///
/// @return The command.
pub fn splicefuzz() -> Command {
    Command::new(binary())
}

/// @brief The start of `splicefuzz repro` for a target that has to end by
/// itself: a long deadline and no core dump.
///
/// @return The command, without input and target.
pub fn repro() -> Command {
    let mut command = splicefuzz();
    command.args(["repro", "--no-core", "--timeout", "120s"]);
    command
}

/// @brief Gives a path that no other test uses.
///
/// @param name A name that is unique among the tests.
///
/// @return The path, in the directory of the tests. Nothing is there.
pub fn vacant(name: &str) -> PathBuf {
    // Where only Landlock hides the output, each start of a target looks at all that is
    // next to it. So the directories of all the tests are not in a single one.
    let group = name.split('-').next().unwrap_or_default();
    let group = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("of-{group}"));
    std::fs::create_dir_all(&group).unwrap();
    let path = group.join(name);
    // Something can be left from an earlier run.
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_dir_all(&path);
    path
}

/// @brief Writes an input for one test.
///
/// @param name A name that is unique among the tests.
///
/// @param contents Its bytes.
///
/// @return Its path.
pub fn input(name: &str, contents: &[u8]) -> PathBuf {
    let path = vacant(name);
    std::fs::write(&path, contents).unwrap();
    path
}

/// @brief Runs a test program on an empty input.
///
/// @param test Name of the test, for the input.
///
/// @param options Options of `repro`.
///
/// @param program The test program.
///
/// @param arguments Its arguments.
///
/// @return What `splicefuzz` did.
pub fn run(test: &str, options: &[&str], program: &str, arguments: &[&str]) -> Output {
    repro()
        .args(options)
        .arg(input(test, b""))
        .arg("--")
        .arg(splicefuzz_e2e::program(program))
        .args(arguments)
        .output()
        .unwrap()
}

/// @brief Checks the exit code and gives the standard output.
///
/// @param output What the program did.
///
/// @param code The exit code it must have.
///
/// @return The standard output.
pub fn stdout(output: &Output, code: i32) -> String {
    let errors = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(code), "{errors}");
    harmless(&output.stdout);
    harmless(&output.stderr);
    String::from_utf8(output.stdout.clone()).unwrap()
}

/// @brief Checks that the program wrote one line of error and nothing else.
///
/// @param output What the program did.
///
/// @param code The exit code it must have.
///
/// @return The line, without its line feed.
pub fn complaint(output: &Output, code: i32) -> String {
    assert_eq!(stdout(output, code), "");
    let text = String::from_utf8(output.stderr.clone()).unwrap();
    let line = text.strip_suffix('\n').unwrap();
    assert!(line.starts_with("splicefuzz: "), "{line}");
    assert!(!line.contains('\n'), "{line}");
    line.to_owned()
}

/// @brief Checks that a terminal would find nothing to interpret.
///
/// @param bytes What the program wrote.
pub fn harmless(bytes: &[u8]) {
    let odd = bytes
        .iter()
        .find(|byte| !matches!(byte, b'\n' | b' '..=b'~'));
    assert_eq!(odd, None, "{}", bytes.escape_ascii());
}

/// @brief Runs a test program and reads the JSON output.
///
/// @param test Name of the test, for the input.
///
/// @param options More options of `repro`.
///
/// @param program The test program.
///
/// @param arguments Its arguments.
///
/// @param code The exit code it must have.
///
/// @return The object.
pub fn json(test: &str, options: &[&str], program: &str, arguments: &[&str], code: i32) -> Value {
    let options = [&["--format", "json"], options].concat();
    parse(&stdout(&run(test, &options, program, arguments), code))
}

/// @brief Reads a JSON object, which must end in a line feed.
///
/// @param text The standard output.
///
/// @return The object.
pub fn parse(text: &str) -> Value {
    assert!(text.ends_with("}\n"), "{text}");
    serde_json::from_str(text).unwrap()
}

/// @brief Lists the processes that have a parent.
///
/// @param parent The parent.
///
/// @return Their PIDs.
pub fn children(parent: u32) -> Vec<u32> {
    let text = std::fs::read_to_string(format!("/proc/{parent}/task/{parent}/children"));
    let text = text.unwrap_or_default();
    text.split_whitespace()
        .map(|pid| pid.parse().unwrap())
        .collect()
}

/// @brief Finds the process that starts the targets of a fuzzer.
///
/// @param fuzzer The fuzzer.
///
/// @return Its auxiliary process, or the fuzzer itself if it has none.
pub fn starter(fuzzer: u32) -> u32 {
    let is_auxiliary = |pid: &u32| {
        let arguments = std::fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
        let mut arguments = arguments.split(|byte| *byte == 0);
        arguments.nth(1) == Some(b"__splicefuzz-auxiliary")
    };
    let found = children(fuzzer).into_iter().find(is_auxiliary);
    found.unwrap_or(fuzzer)
}

/// @brief Checks what a report says about the sandbox and takes it out, because it
/// depends on the machine.
///
/// @param report A JSON object. Its field `sandbox` is `null` afterwards.
///
/// @return Whether every layer is in place.
pub fn take_sandbox(report: &mut Value) -> bool {
    let sandbox = report["sandbox"].take();
    assert_eq!(sandbox.as_object().unwrap().len(), 9, "{sandbox}");
    assert_eq!(sandbox["mode"], "auto");
    let layers = sandbox["layers"].as_array().unwrap();
    let names: Vec<&Value> = layers.iter().map(|layer| &layer["name"]).collect();
    assert_eq!(
        names,
        [
            "user",
            "pid",
            "network",
            "mount",
            "proc",
            "process_limit",
            "ipc",
            "landlock"
        ]
    );
    for layer in layers {
        let there = layer["state"] == "in_place";
        assert!(there || layer["state"] == "missing", "{layer}");
        assert_eq!(layer["reason"].is_null(), there, "{layer}");
    }
    let mounts = layers[3]["state"] == "in_place";
    assert_eq!(sandbox["tmp_size"].as_u64(), mounts.then_some(64 << 20));
    // What is said about Landlock is what this kernel can deny, and nothing more.
    let landlock = layers[7]["state"] == "in_place";
    let kernel = landlock.then(splicefuzz_e2e::landlock).flatten();
    let expected = kernel.map(|landlock| {
        let denied: Vec<_> = landlock.denials().map(Denial::name).collect();
        let open: Vec<_> = landlock.lacks().map(Denial::name).collect();
        json!({"abi": landlock.version(), "denied": denied, "not_denied": open})
    });
    assert_eq!(sandbox["landlock"], json!(expected));
    // The engine is denied the same, if its command confines it.
    let engine = &sandbox["engine"];
    assert_eq!(engine.as_object().unwrap().len(), 5, "{engine}");
    if engine["state"] == "in_place" {
        assert!(landlock && engine["reason"].is_null(), "{engine}");
        assert_eq!(engine["landlock"], sandbox["landlock"]);
    } else {
        let reason = engine["reason"].as_str().unwrap();
        let chosen = reason.starts_with("this command starts a symbolizer");
        assert_eq!(engine["state"], "missing");
        assert!(!landlock || chosen, "{engine}");
        assert!(engine["landlock"].is_null(), "{engine}");
        assert_eq!(
            (&engine["readable"], &engine["writable"]),
            (&json!([]), &json!([]))
        );
    }
    let hidden_by = match (mounts, landlock) {
        (true, _) => json!("mounts"),
        (false, true) => json!("landlock"),
        (false, false) => json!(null),
    };
    assert_eq!(sandbox["hidden_by"], hidden_by);
    let hidden = sandbox["hidden"].as_array().unwrap();
    assert_eq!(hidden.is_empty(), hidden_by.is_null());
    assert_eq!(sandbox["writable"], json!([]));
    let limit = layers[5]["state"] == "in_place";
    assert_eq!(sandbox["process_limit"].as_u64(), limit.then_some(256));
    let all = layers.iter().all(|layer| layer["state"] == "in_place");
    match std::env::var("SPLICEFUZZ_TEST_NAMESPACES").as_deref() {
        Ok("available") => assert!(all, "{sandbox}"),
        Ok("denied") => assert!(!all, "{sandbox}"),
        _ => {}
    }
    if std::env::var("SPLICEFUZZ_TEST_LANDLOCK").as_deref() == Ok("available") {
        assert!(landlock, "{sandbox}");
    }
    all
}

/// @brief Tells whether the symbolizer can be found, as `repro` looks for it.
///
/// @return Whether it is in `PATH`.
pub fn has_symbolizer() -> bool {
    let path = std::env::var_os("PATH").unwrap_or_default();
    std::env::split_paths(&path)
        .any(|directory| directory.join(OsStr::new("llvm-symbolizer")).is_file())
}
