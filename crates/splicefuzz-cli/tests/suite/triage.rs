/*
 * @file triage.rs
 * @brief The triage of the planted bugs, from the output directory to the report.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.7.0
 * @copyright Apache-2.0
 */

//! @brief The triage of the planted bugs, from the output directory to the report.

use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use serde_json::{Value, json};
use splicefuzz_e2e::{BUGS, Bug, program};

use crate::campaign::{finish, start};
use crate::support::{complaint, harmless, parse, splicefuzz, stdout, take_sandbox, vacant};

/// @brief The sum of the schema of SARIF, which `testing/schemas/THIRD-PARTY.md` has too.
const SCHEMA_SUM: &str = "c3b4bb2d6093897483348925aaa73af03b3e3f4bd4ca38cef26dcb4212a2682e";

/// @brief The findings of a campaign that nobody ran, and a place for the report.
pub struct Found {
    /// @brief The output directory.
    pub out: PathBuf,
    /// @brief The directory for the report. It does not exist yet.
    pub report: PathBuf,
}

impl Found {
    /// @brief Writes what a triage reads of an output directory.
    ///
    /// @param test A name that is unique among the tests.
    ///
    /// @param inputs The path of each input in the directory, and its bytes.
    ///
    /// @return The directories.
    pub fn new(test: &str, inputs: &[(&str, &[u8])]) -> Self {
        let root = vacant(test);
        let found = Self {
            out: root.join("out"),
            report: root.join("report"),
        };
        for folder in ["splicefuzz", "crashes", "hangs", "not-reproduced"] {
            fs::create_dir_all(found.out.join(folder)).unwrap();
        }
        fs::write(found.out.join("splicefuzz/format"), "splicefuzz-output 1\n").unwrap();
        for (path, bytes) in inputs {
            fs::write(found.out.join(path), bytes).unwrap();
        }
        found
    }

    /// @brief The start of `splicefuzz triage`, with a long deadline and without core
    /// dumps.
    ///
    /// @param options More options, separated by spaces.
    ///
    /// @return The command, without the target.
    pub fn triage(&self, options: &str) -> Command {
        let mut command = splicefuzz();
        command.arg("triage").arg(&self.out).arg("--no-core");
        if !options.contains("--timeout") {
            command.args(["--timeout", "120s"]);
        }
        command.args(options.split_whitespace());
        command
    }

    /// @brief Triages with a test program that reads its standard input.
    ///
    /// @param options More options, separated by spaces.
    ///
    /// @param name The test program.
    ///
    /// @return What the program did.
    pub fn run(&self, options: &str, name: &str) -> Output {
        let mut command = self.triage(options);
        command.arg("--").arg(program(name));
        finish(start(&mut command))
    }

    /// @brief The same, and it writes the report too.
    ///
    /// @param options More options, separated by spaces.
    ///
    /// @param name The test program.
    ///
    /// @return What the program did.
    pub fn report(&self, options: &str, name: &str) -> Output {
        let mut command = self.triage(options);
        command.arg("--report").arg(&self.report);
        command.arg("--").arg(program(name));
        finish(start(&mut command))
    }

    /// @brief Reads a file of the report.
    ///
    /// @param path Its path there.
    ///
    /// @return The text.
    pub fn read(&self, path: &str) -> String {
        fs::read_to_string(self.report.join(path)).unwrap()
    }

    /// @brief Reads the object of the report.
    ///
    /// @return The object.
    pub fn json(&self) -> Value {
        parse(&self.read("report.json"))
    }
}

/// @brief Validates a log against the schema of OASIS.
///
/// @param log The log.
///
/// @return The exit code of `validate.py`, and what it wrote.
pub fn validate(log: &str) -> (Option<i32>, String) {
    let schemas = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testing/schemas");
    let mut child = Command::new("python3")
        .arg(schemas.join("validate.py"))
        .arg(schemas.join("sarif-2.1.0/sarif-schema-2.1.0.json"))
        .arg(SCHEMA_SUM)
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(log.as_bytes()).unwrap();
    drop(stdin);
    let output = child.wait_with_output().unwrap();
    let errors = String::from_utf8(output.stderr).unwrap();
    (output.status.code(), errors)
}

/// @brief The planted bugs as the findings of one target: `dispatch`, which becomes the
/// program that the first letter of an input names.
struct Planted {
    /// @brief The bugs.
    bugs: Vec<Bug>,
    /// @brief The findings: both inputs of each bug, and its harmless one.
    found: Found,
}

impl Planted {
    /// @brief Writes the findings.
    ///
    /// @param test A name that is unique among the tests.
    ///
    /// @return They.
    fn new(test: &str) -> Self {
        let bugs = Bug::all();
        let found = Found::new(test, &[]);
        let mut number = 0;
        for (index, bug) in bugs.iter().enumerate() {
            for key in ["input-1", "harmless", "input-2"] {
                let letter = char::from(b'a' + u8::try_from(index).unwrap());
                let path = format!("crashes/id:{number:06},sig:06");
                fs::write(found.out.join(path), format!("{letter}{}", bug.get(key))).unwrap();
                number += 1;
            }
        }
        Self { bugs, found }
    }

    /// @brief The target. Its first file does not show that the others have a sanitizer, so
    /// there can be no limit on the memory.
    ///
    /// @return The words after `--`.
    fn target(&self) -> Vec<PathBuf> {
        let programs = self.bugs.iter().map(|bug| program(&bug.program("")));
        [program("dispatch"), "@@".into()]
            .into_iter()
            .chain(programs)
            .collect()
    }

    /// @brief Triages them.
    ///
    /// @param options More options, separated by spaces.
    ///
    /// @return What the program did. The report is written.
    fn triage(&self, options: &str) -> Output {
        let sources = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../targets");
        let mut command = self.found.triage(options);
        command.arg("--report").arg(&self.found.report);
        command
            .arg("--source-root")
            .arg(sources.canonicalize().unwrap());
        finish(start(command.arg("--").args(self.target())))
    }

    /// @brief Says which bug an input is of.
    ///
    /// @param path Its path in the output directory.
    ///
    /// @return The number of the bug.
    fn bug_of(path: &Value) -> usize {
        let number = path.as_str().unwrap().strip_prefix("crashes/id:").unwrap();
        number[..6].parse::<usize>().unwrap() / 3
    }
}

#[test]
fn every_planted_bug_has_one_group_of_its_own_in_the_three_forms() {
    let planted = Planted::new("triage-planted");
    let output = planted.triage("--memory-limit none");
    let text = stdout(&output, 1);
    assert_eq!(
        output.stderr,
        b"",
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    println!("{text}");
    assert!(text.starts_with(&format!(
        "found      {} findings in {BUGS} groups\n",
        2 * BUGS
    )));
    assert!(text.contains(&format!("not again  {BUGS} inputs\n")));

    let found = &planted.found;
    let object = found.json();
    let groups = object["groups"].as_array().unwrap();
    assert_eq!(groups.len(), BUGS);
    let page = found.read("report.md");
    let sarif = found.read("report.sarif");
    harmless(page.as_bytes());
    harmless(sarif.as_bytes());
    let log = parse(&sarif);
    let results = log["runs"][0]["results"].as_array().unwrap();
    assert_eq!(results.len(), BUGS);
    let mut seen = vec![0; BUGS];
    for group in groups {
        // The truth is the number of the input, and not the signature.
        let inputs = group["inputs"].as_array().unwrap();
        let bug = Planted::bug_of(&inputs[0]);
        assert!(inputs.iter().all(|input| Planted::bug_of(input) == bug));
        assert_eq!(inputs.len(), 2);
        seen[bug] += 1;
        let id = group["id"].as_str().unwrap();
        assert_eq!(group["kind"], planted.bugs[bug].get("kind"));
        assert_eq!(group["class"], planted.bugs[bug].get("class"));
        assert_eq!(page.matches(&format!("\n## {id}\n")).count(), 1);
        for input in inputs {
            let line = format!("- `{}`\n", input.as_str().unwrap());
            assert_eq!(page.matches(&line).count(), 1);
        }
        let result = results.iter().filter(|result| {
            result
                .to_string()
                .contains(group["signature"].as_str().unwrap())
        });
        let result: Vec<&Value> = result.collect();
        assert_eq!(result.len(), 1);
        let place = &result[0]["locations"][0]["physicalLocation"]["artifactLocation"];
        let uri = place["uri"].as_str().unwrap();
        assert!(uri.starts_with("bugs/"), "{uri}");
        assert!(text.contains(&format!("\n  {id} ")));
    }
    assert_eq!(seen, [1; BUGS]);
    assert_eq!(object["not_reproduced"].as_array().unwrap().len(), BUGS);
    // Where the target ran, as in the object of every other command.
    let limits = json!({ "file_size": 1 << 30, "memory": null, "oom_is_bug": false });
    assert_eq!(object["limits"], limits);
    take_sandbox(&mut object.clone());

    assert_eq!(validate(&sarif), (Some(0), String::new()));
    // The check is not one that accepts anything.
    let wrong = sarif.replacen("\"level\":\"", "\"level\":\"very ", 1);
    assert_ne!(wrong, sarif);
    let (code, errors) = validate(&wrong);
    assert_eq!(code, Some(1), "{errors}");
    assert!(errors.contains("level"), "{errors}");
}

#[test]
fn the_package_of_each_group_reproduces_with_the_command_that_it_names() {
    let planted = Planted::new("triage-packages");
    stdout(&planted.triage("--memory-limit none"), 1);
    let object = planted.found.json();
    let directory = Path::new(env!("CARGO_BIN_EXE_splicefuzz"))
        .parent()
        .unwrap();
    for group in object["groups"].as_array().unwrap() {
        let id = group["id"].as_str().unwrap();
        let bug = &planted.bugs[Planted::bug_of(&group["inputs"][0])];
        let place = planted.found.report.join("groups").join(id);
        let page = fs::read_to_string(place.join("README.md")).unwrap();
        harmless(page.as_bytes());
        for fact in [
            format!("- Signature: `{id}`\n"),
            format!("- Kind: `{}`\n", bug.get("kind")),
            format!("with splicefuzz {}.\n", env!("CARGO_PKG_VERSION")),
        ] {
            assert!(page.contains(&fact), "{fact}\n{page}");
        }
        // The example is the smaller one of the two.
        let example = fs::read(place.join("input")).unwrap();
        let length = |key| bug.get(key).len() + 1;
        assert_eq!(example.len(), length("input-1").min(length("input-2")));
        let mark = format!("bug-mark triggered {}\n", bug.get("name"));
        let wrote = fs::read(place.join("stderr")).unwrap();
        assert!(String::from_utf8_lossy(&wrote).contains(&mark));

        let mut lines = page.lines().filter_map(|line| line.strip_prefix("    "));
        let command = lines.next().unwrap();
        assert_eq!(lines.next(), None);
        assert!(command.starts_with(
            "splicefuzz repro --timeout 120000ms --no-core --memory-limit none input -- /"
        ));
        let mut path = std::ffi::OsString::from(directory);
        path.push(":");
        path.push(std::env::var_os("PATH").unwrap());
        let output = Command::new("sh")
            .args(["-c", command])
            .current_dir(&place)
            .env("PATH", path)
            .output()
            .unwrap();
        let text = stdout(&output, 1);
        assert!(text.contains(mark.trim_end()), "{text}");
    }
}

#[test]
fn the_other_forms_go_to_the_standard_output() {
    let planted = Planted::new("triage-forms");
    let mut command = planted.found.triage("--format json --report");
    command.arg(&planted.found.report);
    command.arg("--").args(planted.target());
    assert_eq!(
        stdout(&finish(start(&mut command)), 1),
        planted.found.read("report.json")
    );
    for (format, file) in [("md", "report.md"), ("sarif", "report.sarif")] {
        let mut command = planted.found.triage(&format!("--format {format}"));
        command.arg("--").args(planted.target());
        let text = stdout(&finish(start(&mut command)), 1);
        assert_eq!(text, planted.found.read(file), "it is the same in two runs");
    }
}

#[test]
fn the_policy_is_an_option_and_is_recorded() {
    let planted = Planted::new("triage-policy");
    let output = planted.triage("--signature-frames 0 --signature-by line --memory-limit none");
    let text = stdout(&output, 1);
    assert!(text.contains("\nsignature  0-lines\n"), "{text}");
    let object = planted.found.json();
    assert_eq!(
        object["policy"],
        json!({ "name": "0-lines", "frames": 0, "precision": "line" })
    );
    assert!(planted.found.read("report.md").contains("(`0-lines`)"));
    assert!(planted.found.read("report.sarif").contains("0-lines"));
    // Only the kind is left, and the two heap reads and the two heap writes have one.
    assert_eq!(object["groups"].as_array().unwrap().len(), BUGS - 2);
}

#[test]
fn without_a_sanitizer_or_names_the_report_says_less_and_says_so() {
    let found = Found::new(
        "triage-plain",
        &[
            ("crashes/id:000000,sig:06", b"k one"),
            ("crashes/id:000001,sig:11", b"k and another one"),
        ],
    );
    let text = stdout(&found.run("--no-symbolize", "hostile-triage"), 1);
    assert!(
        text.starts_with("found      2 findings in 1 group\n"),
        "{text}"
    );
    assert!(text.contains(": signal 11 (2 inputs, such as crashes/id:000000,sig:06)\n"));
    assert!(text.contains("\nnames      none: symbolization was turned off\n"));

    let planted = Planted::new("triage-offsets");
    let output = planted.triage("--no-symbolize");
    stdout(&output, 1);
    let errors = String::from_utf8(output.stderr).unwrap();
    assert!(errors.contains("have a stack without names (symbolization was turned off)"));
    let page = planted.found.read("report.md");
    assert!(page.contains("- Frames of the signature: `dispatch+0x") || page.contains("+0x"));
}

#[test]
fn an_input_that_does_something_else_is_listed_and_not_a_finding() {
    let found = Found::new(
        "triage-other",
        &[
            ("crashes/id:000000,sig:06", b"ok"),
            ("hangs/id:000000", b"k"),
            ("not-reproduced/id:000000,sig:11", b"k"),
            ("not-reproduced/id:000000,sig:11,before:01", b"k"),
        ],
    );
    let output = found.report("", "hostile-triage");
    let text = stdout(&output, 0);
    for part in [
        "found      0 findings in 0 groups\n",
        "not again  2 inputs\n  crashes/id:000000,sig:06: completed with exit code 0\n  \
         hangs/id:000000: crashed with SIGSEGV (signal 11)\n",
        "not run    1 input\n  not-reproduced/id:000000,sig:11: the campaign already ran it",
    ] {
        assert!(text.contains(part), "{part}\n{text}");
    }
    let errors = String::from_utf8(output.stderr).unwrap();
    assert_eq!(
        errors,
        "splicefuzz: warning: inputs: 1 were not run, and the report says why\n"
    );
    assert_eq!(
        fs::read_dir(found.report.join("groups")).unwrap().count(),
        0
    );
    assert_eq!(
        validate(&found.read("report.sarif")),
        (Some(0), String::new())
    );
}

#[test]
fn a_hang_has_its_own_deadline() {
    let found = Found::new("triage-hang", &[("hangs/id:000000", b"h")]);
    let output = found.report("--timeout 200ms --hang-timeout 1500ms", "hostile-triage");
    let text = stdout(&output, 1);
    assert!(
        text.contains(" hang: timeout (1 input, such as hangs/id:000000)\n"),
        "{text}"
    );
    let object = found.json();
    let id = object["groups"][0]["id"].as_str().unwrap();
    let page = found.read(&format!("groups/{id}/README.md"));
    assert!(
        page.contains("splicefuzz repro --timeout 1500ms --no-core input"),
        "{page}"
    );
    assert!(page.contains("The target timed out here"));

    let output = found.run("--timeout 2s --hang-timeout 1s", "hostile-triage");
    assert!(complaint(&output, 2).contains("cannot be shorter"));
}

#[test]
fn what_cannot_be_used_is_refused_before_anything_is_run() {
    let found = Found::new("triage-refused", &[("crashes/id:000000,sig:06", b"k")]);
    let missing = |words: &str| {
        let mut command = found.triage("--report");
        command.arg(&found.report).arg("--");
        command.args(words.split(' '));
        finish(start(&mut command))
    };
    complaint(&missing("no-such-program"), 3);
    complaint(&missing("/no/such/program"), 3);
    complaint(&missing("sh --file=@@"), 2);
    complaint(&found.run("--max-len 257MiB", "hostile-triage"), 2);
    complaint(&found.run("--signature-frames 65", "hostile-triage"), 2);
    complaint(&found.run("--max-groups 0", "hostile-triage"), 2);
    fs::create_dir(&found.report).unwrap();
    fs::write(found.report.join("mine"), "x").unwrap();
    let line = complaint(&found.report("", "hostile-triage"), 2);
    assert!(line.contains("is not empty"), "{line}");
    fs::remove_file(found.out.join("splicefuzz/format")).unwrap();
    let line = complaint(&found.run("", "hostile-triage"), 2);
    assert!(
        line.ends_with("is not the output directory of a campaign"),
        "{line}"
    );
    assert_eq!(fs::read_dir(&found.report).unwrap().count(), 1);
}

#[test]
fn a_real_campaign_can_be_triaged() {
    let place = crate::campaign::Place::new("triage-campaign", &crate::campaign::SEEDS);
    let mut command = place.fuzz("--quiet --seed 1 --budget 3000x");
    crate::campaign::on(&mut command, "planted-signal");
    stdout(&finish(start(&mut command)), 1);
    let mut command = splicefuzz();
    command.arg("triage").arg(&place.out);
    command.args(["--no-core", "--timeout", "120s", "--format", "json"]);
    crate::campaign::on(&mut command, "planted-signal");
    let object = parse(&stdout(&finish(start(&mut command)), 1));
    // It has a bug that ends in SIGSEGV, and one that ends in SIGABRT.
    assert_eq!(object["groups"].as_array().unwrap().len(), 2);
    assert_eq!(object["not_reproduced"], json!([]));
}
