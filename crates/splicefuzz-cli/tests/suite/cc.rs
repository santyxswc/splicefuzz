/*
 * @file cc.rs
 * @brief The compiler wrapper, with the compiler and with programs in its place.
 * @author Santiago Caicedo
 * @date 2026-12-26
 * @since 0.3.0
 * @copyright Apache-2.0
 */

//! @brief The compiler wrapper, with the compiler and with programs in its place.

use std::fs;
use std::io::Read as _;
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use crate::support::{binary, complaint, splicefuzz, stdout, vacant};

/// @brief A directory for one test, with one for temporary files inside.
struct Place(PathBuf);

impl Place {
    /// @brief Creates it.
    ///
    /// @param name A name that no other test uses.
    ///
    /// @return The directory.
    fn new(name: &str) -> Self {
        let path = vacant(name);
        fs::create_dir_all(path.join("tmp")).unwrap();
        Self(path)
    }

    /// @brief Writes a file in it.
    ///
    /// @param name Its name.
    ///
    /// @param text Its contents.
    fn write(&self, name: &str, text: &str) {
        fs::write(self.0.join(name), text).unwrap();
    }

    /// @brief Writes a script that takes the place of the compiler.
    ///
    /// @param text The script, without its first line.
    ///
    /// @return Its path.
    fn script(&self, text: &str) -> PathBuf {
        let path = self.0.join("compiler");
        fs::write(&path, format!("#!/bin/sh\n{text}\n")).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    /// @brief Prepares a command that runs here.
    ///
    /// @param program The program.
    ///
    /// @return The command, without arguments.
    fn command(&self, program: &Path) -> Command {
        let mut command = Command::new(program);
        command
            .current_dir(&self.0)
            .env("TMPDIR", self.0.join("tmp"))
            .env_remove("SPLICEFUZZ_ASAN")
            .env_remove("SPLICEFUZZ_UBSAN")
            .env_remove("SPLICEFUZZ_DRIVER");
        // The build script of the test programs has found clang there.
        if let Some(clang) = std::env::var_os("CC") {
            command.env("SPLICEFUZZ_CLANG", clang);
        }
        command
    }

    /// @brief Runs `splicefuzz` with some words.
    ///
    /// @param words The arguments.
    ///
    /// @return What it did.
    fn run(&self, words: &[&str]) -> Output {
        self.command(&binary()).args(words).output().unwrap()
    }

    /// @brief Links the program under another name.
    ///
    /// @param name The name.
    ///
    /// @return The path of the link.
    fn link(&self, name: &str) -> PathBuf {
        let path = self.0.join(name);
        symlink(binary(), &path).unwrap();
        path
    }

    /// @brief Checks that no temporary file is left.
    fn is_clean(&self) {
        let left: Vec<_> = fs::read_dir(self.0.join("tmp")).unwrap().collect();
        assert!(left.is_empty(), "{left:?}");
    }
}

/// @brief A program that says how it was compiled.
const HELLO: &str = "\
#include <stdio.h>
int main(void) {
#if __has_feature(address_sanitizer)
    puts(\"asan\");
#endif
#if __has_feature(undefined_behavior_sanitizer)
    puts(\"ubsan\");
#endif
    puts(\"hello\");
    return 0;
}
";

/// @brief Runs a program that was just built, and gives its output.
///
/// @param program Its path.
///
/// @return The text.
fn output_of(program: &Path) -> String {
    stdout(&Command::new(program).output().unwrap(), 0)
}

/// @brief Tells whether a file has the name of a callback of the runtime and the
/// one of a variable, which only the runtime has.
///
/// @param path The file.
///
/// @return Whether it has the runtime.
fn has_runtime(path: &Path) -> bool {
    let bytes = fs::read(path).unwrap();
    let variable = b"SPLICEFUZZ_MAP_FD";
    bytes.windows(variable.len()).any(|word| word == variable)
}

#[test]
fn a_program_is_built_in_one_step_or_in_two() {
    let place = Place::new("cc-build");
    place.write("hello.c", HELLO);
    let one = place.run(&["cc", "--", "-Wall", "-Werror", "hello.c", "-o", "one"]);
    assert_eq!(stdout(&one, 0), "");
    assert_eq!(output_of(&place.0.join("one")), "hello\n");
    assert!(has_runtime(&place.0.join("one")));

    let compile = place.run(&["cc", "--", "-Werror", "-c", "hello.c", "-o", "hello.o"]);
    assert_eq!(stdout(&compile, 0), "");
    assert!(!has_runtime(&place.0.join("hello.o")));
    let link = place.run(&["cc", "--", "-Werror", "hello.o", "-o", "two"]);
    assert_eq!(stdout(&link, 0), "");
    assert_eq!(output_of(&place.0.join("two")), "hello\n");
    assert!(has_runtime(&place.0.join("two")));

    // An assembler has no use for the instrumentation, and says nothing.
    place.write("empty.s", "");
    let assemble = place.run(&["cc", "--", "-Werror", "-c", "empty.s"]);
    assert_eq!(stdout(&assemble, 0), "");
    place.is_clean();
}

#[test]
fn the_sanitizers_are_options_or_variables() {
    let place = Place::new("cc-sanitizers");
    place.write("hello.c", HELLO);
    let words = ["cc", "--asan", "--ubsan", "--", "hello.c", "-o", "both"];
    assert_eq!(stdout(&place.run(&words), 0), "");
    assert_eq!(output_of(&place.0.join("both")), "asan\nubsan\nhello\n");

    let cc = place.link("splicefuzz-cc");
    for (asan, ubsan, expected) in [
        ("1", "", "asan\nhello\n"),
        ("0", "1", "ubsan\nhello\n"),
        ("", "0", "hello\n"),
    ] {
        let output = place
            .command(&cc)
            .env("SPLICEFUZZ_ASAN", asan)
            .env("SPLICEFUZZ_UBSAN", ubsan)
            .args(["hello.c", "-o", "program"])
            .output()
            .unwrap();
        assert_eq!(stdout(&output, 0), "");
        assert_eq!(output_of(&place.0.join("program")), expected);
    }
    // They say nothing to the command, which has options for that.
    let output = place
        .command(&binary())
        .env("SPLICEFUZZ_ASAN", "1")
        .args(["cc", "--", "hello.c", "-o", "plain"])
        .output()
        .unwrap();
    assert_eq!(stdout(&output, 0), "");
    assert_eq!(output_of(&place.0.join("plain")), "hello\n");

    let output = place
        .command(&cc)
        .env("SPLICEFUZZ_UBSAN", "yes\x1b")
        .arg("hello.c")
        .output()
        .unwrap();
    assert_eq!(
        complaint(&output, 2),
        r"splicefuzz: SPLICEFUZZ_UBSAN is yes\x1b, and it can be 1 or 0"
    );
    place.is_clean();
}

#[test]
fn the_comparison_log_is_an_option_or_a_variable() {
    let place = Place::new("cc-comparisons");
    place.write("hello.c", HELLO);
    let has_log = |name: &str| {
        let program = fs::read(place.0.join(name)).unwrap();
        let variable = b"SPLICEFUZZ_LOG_FD\0";
        program.windows(variable.len()).any(|word| word == variable)
    };
    let cc = place.link("splicefuzz-cc");
    let cxx = place.link("splicefuzz-c++");
    for (name, program, variable, words, expected) in [
        ("option", binary(), "", &["cc", "--cmp", "--"][..], true),
        ("neither", binary(), "1", &["cc", "--"], false),
        ("variable", cc.clone(), "1", &[], true),
        ("off", cc.clone(), "0", &[], false),
        ("cxx", cxx, "1", &["-x", "c++"], true),
        (
            "sanitized",
            binary(),
            "",
            &["cc", "--cmp", "--asan", "--ubsan", "--"],
            true,
        ),
    ] {
        let output = place
            .command(&program)
            .env("SPLICEFUZZ_CMP", variable)
            .args(words)
            .args(["hello.c", "-o", name])
            .output()
            .unwrap();
        assert_eq!(stdout(&output, 0), "", "{name}");
        assert_eq!(has_log(name), expected, "{name}");
        assert!(
            output_of(&place.0.join(name)).ends_with("hello\n"),
            "{name}"
        );
    }
    let output = place
        .command(&cc)
        .env("SPLICEFUZZ_CMP", "yes")
        .arg("hello.c")
        .output()
        .unwrap();
    assert_eq!(
        complaint(&output, 2),
        "splicefuzz: SPLICEFUZZ_CMP is yes, and it can be 1 or 0"
    );
    place.is_clean();
}

/// @brief A harness that says what it got.
const HARNESS: &str = "\
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    printf(\"%zu %.*s\\n\", size, (int)size, (const char *)data);
    return 0;
}
";

#[test]
fn a_harness_gets_a_main_in_three_ways() {
    let place = Place::new("cc-driver");
    place.write("harness.c", HARNESS);
    place.write("one", "first");
    place.write("two", "");
    let run = |name: &str, words: &[&str], code: i32| {
        let mut command = place.command(&place.0.join(name));
        let output = command.args(words).output().unwrap();
        let errors = String::from_utf8(output.stderr.clone()).unwrap();
        (stdout(&output, code), errors)
    };

    let words = ["cc", "--driver", "--", "harness.c", "-o", "option"];
    assert_eq!(stdout(&place.run(&words), 0), "");
    let sanitize = "-fsanitize=fuzzer,address";
    let words = ["cc", "--", sanitize, "harness.c", "-o", "sanitize"];
    assert_eq!(stdout(&place.run(&words), 0), "");
    let output = place
        .command(&place.link("splicefuzz-cc"))
        .env("SPLICEFUZZ_DRIVER", "1")
        .args(["harness.c", "-o", "variable"])
        .output()
        .unwrap();
    assert_eq!(stdout(&output, 0), "");
    for name in ["option", "sanitize", "variable"] {
        let (text, errors) = run(name, &["one", "-runs=1", "two"], 0);
        assert_eq!(text, "5 first\n0 \n");
        assert_eq!(
            errors,
            "splicefuzz: ignoring -runs=1: the driver has no options\n"
        );
    }
    // The test gives no standard input, and that is an empty one.
    assert_eq!(run("option", &[], 0), ("0 \n".into(), String::new()));
    let (text, errors) = run("option", &["one", "absent", "two"], 1);
    assert_eq!(text, "5 first\n");
    assert_eq!(errors, "splicefuzz: cannot read absent\n");

    // Without the driver there is no `main`, and with two there is one too many.
    let without = place.run(&["cc", "--", "harness.c", "-o", "none"]);
    assert_eq!(without.status.code(), Some(1));
    place.write("hello.c", HELLO);
    let twice = place.run(&["cc", "--driver", "--", "hello.c", "harness.c"]);
    assert_eq!(twice.status.code(), Some(1));
    // A command that links nothing has no use for it, and says nothing.
    let object = place.run(&["cc", "--driver", "--", "-Werror", "-c", "harness.c"]);
    assert_eq!((stdout(&object, 0), object.stderr), (String::new(), vec![]));
    place.is_clean();
}

#[test]
fn a_build_system_can_use_the_names() {
    let place = Place::new("cc-names");
    place.write("hello.c", HELLO);
    place.write(
        "hello.cc",
        "#include <iostream>\nint main() { std::cout << \"hello\\n\"; }\n",
    );
    let (cc, cxx) = (place.link("splicefuzz-cc"), place.link("splicefuzz-c++"));
    let run = |program: &Path, words: &[&str]| {
        let mut command = place.command(program);
        stdout(&command.args(words).output().unwrap(), 0)
    };
    // What a configure script asks, before anything else.
    assert!(run(&cc, &["--version"]).contains("clang version"));
    assert_eq!(
        run(&cc, &["-dumpmachine"]),
        run(&binary(), &["cc", "--", "-dumpmachine"])
    );
    // `--asan` is a word for the wrapper only before `--`, and here for nobody.
    let output = place.command(&cc).arg("--asan").output().unwrap();
    assert_eq!(output.status.code(), Some(1));

    run(&cc, &["hello.c", "-o", "c"]);
    assert_eq!(output_of(&place.0.join("c")), "hello\n");
    // Without the C++ library, `clang` could not link this.
    if place
        .command(Path::new("clang++"))
        .args(["-x", "c++", "-fsyntax-only", "hello.cc"])
        .output()
        .is_ok_and(|output| output.status.success())
    {
        run(&cxx, &["hello.cc", "-o", "cxx"]);
        assert_eq!(output_of(&place.0.join("cxx")), "hello\n");
        assert!(has_runtime(&place.0.join("cxx")));
        run(&binary(), &["c++", "--", "hello.cc", "-o", "cxx2"]);
        assert_eq!(output_of(&place.0.join("cxx2")), "hello\n");
    }
    place.is_clean();
}

#[test]
fn the_errors_and_the_exit_code_are_those_of_the_compiler() {
    let place = Place::new("cc-errors");
    place.write("bad.c", "int main(void) { return x; }\n");
    let output = place.run(&["cc", "--", "bad.c"]);
    assert_eq!(output.status.code(), Some(1));
    let errors = String::from_utf8(output.stderr).unwrap();
    assert!(errors.contains("bad.c:1:"), "{errors}");
    assert!(!errors.contains("splicefuzz"), "{errors}");

    for (script, code) in [("exit 77", 77), ("kill -KILL $$", 137)] {
        let compiler = place.script(script);
        let output = place
            .command(&binary())
            .env("SPLICEFUZZ_CLANG", &compiler)
            .args(["cc", "--", "-c", "a.c"])
            .output()
            .unwrap();
        assert_eq!(stdout(&output, code), "");
        assert_eq!(output.stderr, b"");
        fs::remove_file(compiler).unwrap();
    }
    place.is_clean();
}

#[test]
fn the_compiler_gets_the_arguments_as_they_are() {
    let place = Place::new("cc-arguments");
    // It also shows that the directory of the runtime is private.
    let compiler = place.script(
        "for word; do printf '<%s>' \"$word\"; done; echo\n\
         stat -c %a \"$TMPDIR\"/splicefuzz-cc-*",
    );
    let output = place
        .command(&binary())
        .env("SPLICEFUZZ_CLANGXX", &compiler)
        .args([
            "c++", "--", "-m32", "a b.cc", "--asan", "", "@file", "-x", "c",
        ])
        .output()
        .unwrap();
    let text = stdout(&output, 0);
    let lines: Vec<&str> = text.lines().collect();
    // One compilation for each file of the runtime, and then the program.
    assert_eq!(lines.len(), 6);
    assert_eq!([lines[1], lines[3], lines[5]], ["700"; 3]);
    assert!(
        lines[0].starts_with("<-m32><-x><c><-std=c11><-O2><-fPIC><-fno-sanitize=all><-c><-o>"),
        "{text}"
    );
    assert!(lines[0].ends_with("/splicefuzz-runtime.c>"), "{text}");
    assert!(lines[2].ends_with("/splicefuzz-server.c>"), "{text}");
    let (_, after) = lines[4].split_once("<--end-no-unused-arguments>").unwrap();
    assert!(
        after.starts_with(
            "<-m32><a b.cc><--asan><><@file><-x><c><--start-no-unused-arguments><-Xlinker></"
        ),
        "{text}"
    );
    assert!(
        after.ends_with("/splicefuzz-server.o><--end-no-unused-arguments>"),
        "{text}"
    );
    place.is_clean();
}

#[test]
fn without_a_compiler_or_a_place_the_wrapper_says_so() {
    let place = Place::new("cc-refusals");
    let run = |variable: &str, value: &Path, words: &[&str]| {
        let mut command = place.command(&binary());
        command.env(variable, value).args(words);
        command.output().unwrap()
    };
    let build = ["cc", "--", "a.c"];
    let absent = run("SPLICEFUZZ_CLANG", Path::new("no-such-clang"), &build);
    assert_eq!(
        complaint(&absent, 3),
        "splicefuzz: there is no compiler no-such-clang in PATH"
    );
    let nowhere = run("SPLICEFUZZ_CLANG", Path::new("/nonexistent/clang"), &build);
    let line = complaint(&nowhere, 3);
    assert!(line.contains("/nonexistent/clang"), "{line}");

    let line = complaint(&run("TMPDIR", Path::new("/nonexistent"), &build), 4);
    assert!(
        line.starts_with("splicefuzz: cannot write /nonexistent/splicefuzz-cc-"),
        "{line}"
    );

    // A compiler that is not clang refuses the runtime, and nothing is linked.
    let compiler = place.script("exit 5");
    let line = complaint(&run("SPLICEFUZZ_CLANG", &compiler, &build), 3);
    assert!(
        line.contains("did not compile the runtime of splicefuzz, and ended with 5"),
        "{line}"
    );
    place.is_clean();

    for words in [&["cc"][..], &["cc", "a.c"], &["c++", "--"], &["cc", "--"]] {
        assert_eq!(place.run(words).status.code(), Some(2), "{words:?}");
    }
}

#[test]
fn an_interruption_ends_the_compiler_and_leaves_nothing() {
    let place = Place::new("cc-interrupted");
    let compiler = place.script("echo started; exec sleep 1000");
    let mut child = place
        .command(&binary())
        .env("SPLICEFUZZ_CLANG", &compiler)
        .args(["cc", "--", "a.c"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut started = [0; 8];
    child
        .stdout
        .as_mut()
        .unwrap()
        .read_exact(&mut started)
        .unwrap();
    assert_eq!(&started, b"started\n");
    let killed = Command::new("/bin/sh")
        .args(["-c", &format!("kill -INT {}", child.id())])
        .status()
        .unwrap();
    assert!(killed.success());
    // 128 and the number of SIGTERM.
    let status = child.wait().unwrap();
    assert_eq!(status.code(), Some(143));
    place.is_clean();
}

#[test]
fn the_help_says_how_a_build_system_uses_it() {
    for name in ["cc", "c++"] {
        let output = splicefuzz().args([name, "--help"]).output().unwrap();
        let text = stdout(&output, 0);
        for words in [
            "--asan",
            "SPLICEFUZZ_UBSAN=1",
            "SPLICEFUZZ_DRIVER=1",
            "splicefuzz-c++",
            "ARGUMENT",
        ] {
            assert!(text.contains(words), "{name}: {words}");
        }
    }
}
