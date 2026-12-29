/*
 * @file resume.rs
 * @brief Checks what `splicefuzz fuzz --resume` keeps, changes and refuses.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.8.0
 * @copyright Apache-2.0
 */

//! @brief Checks what `splicefuzz fuzz --resume` keeps, changes and refuses.
//!
//! Campaigns that are cut by force are in `testing/chaos`. Here a campaign ends by itself,
//! and goes on with a larger budget.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::{Value, json};
use splicefuzz_e2e::program;

use crate::campaign::{Place, SEEDS, all_rebuild, finish, list, start};
use crate::support::{complaint, parse, splicefuzz, stdout};

/// @brief The options of a campaign that can be repeated.
const OPTIONS: &str = "--seed 7 --deterministic --timeout 119s --max-findings 3 --trim";

/// @brief Begins a campaign and lets it end.
///
/// @param place Its directories.
///
/// @param options The options.
///
/// @param target The program, without arguments.
///
/// @param code The exit code it must have.
fn begin(place: &Place, options: &str, target: &Path, code: i32) {
    let mut command = place.guided(&format!("--quiet {options}"));
    let output = finish(start(command.arg("--").arg(target)));
    stdout(&output, code);
}

/// @brief The start of a command that goes on with a campaign.
///
/// @param place Its directories.
///
/// @param options The options.
///
/// @return The command, without the target.
fn resume(place: &Place, options: &str) -> Command {
    let mut command = splicefuzz();
    command.args(["fuzz", "--resume", "-o"]).arg(&place.out);
    command.args(options.split_whitespace());
    command
}

/// @brief Tries to go on with a campaign.
///
/// @param place Its directories.
///
/// @param options The options.
///
/// @param target The program.
///
/// @return The complaint. The exit code is 2.
fn refused(place: &Place, options: &str, target: &Path) -> String {
    let mut command = resume(place, &format!("--quiet {options}"));
    complaint(&finish(start(command.arg("--").arg(target))), 2)
}

/// @brief Reads every file of a directory, at any depth.
///
/// @param root The directory.
///
/// @return The bytes of each path.
fn everything(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut found = BTreeMap::new();
    let mut left = vec![root.to_owned()];
    while let Some(path) = left.pop() {
        if path.is_dir() {
            left.extend(fs::read_dir(&path).unwrap().map(|one| one.unwrap().path()));
        } else {
            found.insert(path.clone(), fs::read(&path).unwrap());
        }
    }
    found
}

/// @brief Reads what a campaign has to repeat. The parameters keep the first budget.
///
/// @param place Its directories.
///
/// @return The files.
fn results(place: &Place) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut tree = place.tree();
    tree.remove(Path::new("splicefuzz/parameters")).unwrap();
    tree
}

#[test]
fn a_campaign_that_ended_goes_on_with_a_larger_budget() {
    let target = program("planted-harness");
    for executor in ["forkexec", "forkserver", "persistent"] {
        let whole = Place::new(&format!("resume-whole-{executor}"), &SEEDS);
        let options = format!("{OPTIONS} --executor {executor}");
        begin(&whole, &format!("{options} --budget 600x"), &target, 1);

        let place = Place::new(&format!("resume-parts-{executor}"), &SEEDS);
        begin(&place, &format!("{options} --budget 150x"), &target, 1);
        let before = place.saved();
        let mut command = resume(&place, "--budget 350x --format json");
        let output = finish(start(command.arg("--").arg(&target)));
        let report = parse(&stdout(&output, 1));
        let expected = json!({
            "times": 1, "executions": 150, "entries_taken_back": 0, "findings_taken_back": 0,
        });
        assert_eq!(report["resumed"], expected);
        assert_eq!(report["executions"], 350);
        assert_eq!(report["seeds"], json!({"used": 3, "skipped": 0}));
        let errors = String::from_utf8(output.stderr).unwrap();
        let line = "resumed    --seed 7, from execution 150, 1 resume so far, ";
        assert!(errors.contains(line), "{errors}");

        // An option that says the same is no contradiction.
        let mut command = resume(&place, &format!("{options} --budget 600x"));
        let text = stdout(&finish(start(command.arg("--").arg(&target))), 1);
        let line = "\nresumed    from execution 350, 2 resumes so far\n";
        assert!(text.contains(line), "{text}");
        assert_eq!(results(&place), results(&whole), "{executor}");

        assert!(before.iter().all(|path| path.exists()));
        assert_eq!(all_rebuild(&place), whole.saved().len());
        // The log has all of it: each part, and nothing twice.
        let events = place.events();
        let count = |name: &str| events.iter().filter(|event| event["event"] == name).count();
        assert_eq!(count("started"), 1);
        assert_eq!(count("resumed"), 2);
        assert_eq!(count("executor_chosen"), 3);
        // The end of a part came after its checkpoint, and is taken back.
        assert_eq!(count("finished"), 1);
        assert_eq!(count("entry_added"), {
            let all = whole.events();
            all.iter()
                .filter(|event| event["event"] == "entry_added")
                .count()
        });
    }
}

#[test]
fn a_campaign_whose_budget_is_spent_ends_at_once() {
    let place = Place::new("resume-spent", &SEEDS);
    let target = program("planted-harness");
    begin(&place, &format!("{OPTIONS} --budget 300x"), &target, 1);
    let before = results(&place);
    // Without a budget it is the last one, and the campaign can also have less.
    for options in ["", "--budget 5x"] {
        let mut command = resume(&place, &format!("--format json --quiet {options}"));
        let report = parse(&stdout(&finish(start(command.arg("--").arg(&target))), 1));
        assert_eq!(report["executions"], 300);
        assert_eq!(report["stop"], "budget_spent");
    }
    assert_eq!(results(&place), before);
}

#[test]
fn an_option_that_contradicts_the_campaign_is_named() {
    let place = Place::new("resume-contradictions", &SEEDS);
    let target = program("planted-harness");
    let options = format!("{OPTIONS} --executor forkserver --budget 200x");
    begin(&place, &options, &target, 1);
    let before = everything(&place.out);
    for (given, name) in [
        ("--seed 8", "--seed"),
        ("--max-len 5", "--max-len"),
        ("--max-findings 4", "--max-findings"),
        ("--max-edges 9999", "--max-edges"),
        ("--blind", "--blind"),
        ("--buckets v5", "--buckets"),
        ("--schedule fast", "--schedule"),
        ("--no-favored", "--no-favored"),
        ("--no-trim", "--trim"),
        ("--block-sizes even", "--block-sizes"),
        ("--no-splice", "--no-splice"),
        ("--walk", "--walk"),
        ("--executor persistent", "--executor"),
        ("--executor auto", "--executor"),
        ("--timeout 9s", "--timeout"),
        ("--hang-timeout 200s", "--hang-timeout"),
        ("--oom-is-bug", "--oom-is-bug"),
        ("--env A=hidden", "--env"),
    ] {
        let line = refused(&place, given, &target);
        let expected = format!("splicefuzz: `{name}` cannot change when a campaign goes on");
        assert!(line.starts_with(&expected), "{given}: {line}");
        assert!(!line.contains("hidden"), "{line}");
    }
    let line = refused(&place, "--budget 9s", &target);
    assert!(line.contains("a deterministic campaign needs a budget in executions"));
    // What the target cannot do is no contradiction, as it was none at the start.
    let line = refused(&place, "--cmp --auto-dictionary --seed 8", &target);
    assert!(line.contains("`--seed`"), "{line}");
    let line = refused(&place, "", &program("planted-signal"));
    assert!(line.starts_with("splicefuzz: `TARGET` cannot"), "{line}");
    assert_eq!(everything(&place.out), before);
}

#[test]
fn the_limits_the_sandbox_and_the_checkpoints_can_change() {
    let target = program("planted-harness");
    let whole = Place::new("resume-changes-whole", &SEEDS);
    begin(&whole, &format!("{OPTIONS} --budget 900x"), &target, 1);
    let place = Place::new("resume-changes", &SEEDS);
    begin(&place, &format!("{OPTIONS} --budget 300x"), &target, 1);
    let options = "--budget 600x --file-size-limit 5MiB --checkpoint-every 50 --format json";
    let mut command = resume(&place, options);
    let output = finish(start(command.arg("--").arg(&target)));
    let report = parse(&stdout(&output, 1));
    assert_eq!(report["limits"]["file_size"], 5 << 20);
    let errors = String::from_utf8(output.stderr).unwrap();
    let warning = "warning: the campaign began with `file-size-limit 1073741824`, and goes on \
                   with `file-size-limit 5242880`\n";
    assert!(errors.contains(warning), "{errors}");
    // One that began in a sandbox can go on without one, and says so.
    let mut command = resume(&place, "--budget 900x --sandbox off --format json");
    let output = finish(start(command.arg("--").arg(&target)));
    let report = parse(&stdout(&output, 1));
    assert_eq!(report["sandbox"]["mode"], "off");
    assert_eq!(report["sandbox"]["engine"]["state"], "off");
    assert_eq!(results(&place), results(&whole));
}

#[test]
fn a_target_that_was_built_again_is_another_one() {
    let place = Place::new("resume-rebuilt", &SEEDS);
    let target = place.out.with_file_name("target");
    fs::copy(program("planted-harness"), &target).unwrap();
    begin(&place, &format!("{OPTIONS} --budget 100x"), &target, 1);
    let before = everything(&place.out);
    let mut bytes = fs::read(&target).unwrap();
    // The size and the name are the same. The end of the file is no code.
    *bytes.last_mut().unwrap() ^= 1;
    fs::write(&target, &bytes).unwrap();
    let line = refused(&place, "--budget 200x", &target);
    let expected = "splicefuzz: the target is another program than when the campaign began. To \
                    start again, run it without --resume, with its seeds and another output \
                    directory";
    assert_eq!(line, expected);
    assert_eq!(everything(&place.out), before);
}

#[test]
fn one_process_at_a_time_goes_on_with_a_campaign() {
    let seeds: [(&str, &[u8]); 2] = [("a", b"x"), ("b", b"h")];
    let place = Place::new("resume-twice", &seeds);
    // The second seed never ends.
    let mut command = place.guided("--quiet --budget 100x --timeout 110s");
    let target = program("harness");
    let mut child = start(command.arg("--").arg(&target));
    place.wait_for("seed_run", &mut child);
    let line = refused(&place, "", &target);
    assert!(line.ends_with("is in use by another process"), "{line}");
    // Without the option it is refused as any directory with something in it.
    let mut command = place.guided("--quiet --budget 100x");
    let line = complaint(&finish(start(command.arg("--").arg(&target))), 2);
    assert!(line.contains("is not empty"), "{line}");
    child.kill().unwrap();
    child.wait().unwrap();
    // The lock went with its process. What the first process began can be read.
    let line = refused(&place, "--seed 1 --max-len 7", &target);
    assert!(line.contains("cannot change"), "{line}");
}

#[test]
fn a_directory_without_a_whole_campaign_says_why() {
    let again = ". To start again, run it without --resume, with its seeds and another output \
                 directory";
    let target = program("planted-harness");
    let place = Place::new("resume-nothing", &SEEDS);
    let line = refused(&place, "", &target);
    assert!(line.contains("No such file or directory"), "{line}");
    fs::create_dir(&place.out).unwrap();
    let line = refused(&place, "", &target);
    let end = format!("/out is not the output directory of a campaign{again}");
    assert!(line.ends_with(&end), "{line}");
    assert_eq!(list(&place.out), Vec::<PathBuf>::new());

    let options = format!("{OPTIONS} --budget 100x --checkpoint-every none");
    begin(&place, &options, &target, 1);
    let line = refused(&place, "", &target);
    assert!(line.contains("checkpoint"), "{line}");
    assert!(line.ends_with(again), "{line}");

    let place = Place::new("resume-damaged", &SEEDS);
    begin(&place, &format!("{OPTIONS} --budget 100x"), &target, 1);
    let checkpoint = place.out.join("splicefuzz/checkpoint");
    let whole = fs::read(&checkpoint).unwrap();
    let mut damaged = whole.clone();
    damaged[90] ^= 1;
    let future = [b"splicefuzz-checkpoint 2\n", &whole[24..]].concat();
    let unusable = "splicefuzz: the checkpoint of the campaign cannot be used: ";
    for (bytes, reason) in [
        (damaged.as_slice(), ""),
        (&whole[..whole.len() - 1], ""),
        (b"", ""),
        (&future, "version"),
    ] {
        fs::write(&checkpoint, bytes).unwrap();
        let before = everything(&place.out);
        let line = refused(&place, "", &target);
        assert!(line.starts_with(unusable), "{line}");
        assert!(line.contains(reason) && line.ends_with(again), "{line}");
        assert_eq!(everything(&place.out), before);
    }
    fs::write(&checkpoint, &whole).unwrap();

    // An entry that is not the one of the checkpoint.
    let entry = place.out.join("queue/id:000001");
    let bytes = fs::read(&entry).unwrap();
    fs::write(&entry, "other").unwrap();
    let line = refused(&place, "", &target);
    assert!(line.starts_with(unusable), "{line}");
    fs::write(&entry, bytes).unwrap();

    // Parameters that somebody changed after the start, and some that say nothing.
    let parameters = place.out.join("splicefuzz/parameters");
    let text = fs::read_to_string(&parameters).unwrap();
    fs::write(&parameters, text.replace("seed 7", "seed 8")).unwrap();
    let line = refused(&place, "", &target);
    assert!(
        line.contains("parameters was changed after the campaign"),
        "{line}"
    );
    for garbage in [&b""[..], b"\xff\xfe", b"splicefuzz-parameters 9\n", &whole] {
        fs::write(&parameters, garbage).unwrap();
        let line = refused(&place, "", &target);
        assert!(line.contains("splicefuzz/parameters"), "{line}");
    }
    let huge = fs::File::create(&parameters).unwrap();
    huge.set_len(1 << 40).unwrap();
    let mut command = resume(&place, "--quiet");
    let output = finish(start(command.arg("--").arg(&target)));
    let line = complaint(&output, 4);
    assert!(line.contains("splicefuzz/parameters"), "{line}");
    fs::write(&parameters, text).unwrap();
    let mut command = resume(&place, "--quiet --budget 150x");
    stdout(&finish(start(command.arg("--").arg(&target))), 1);
}

#[test]
fn the_seeds_are_given_once() {
    let place = Place::new("resume-arguments", &SEEDS);
    let run = |arguments: &[&str]| {
        let mut command = splicefuzz();
        command.arg("fuzz").args(arguments).arg("-o");
        command.arg(&place.out).args(["--", "true"]);
        complaint(&command.output().unwrap(), 2)
    };
    let line = run(&["--resume", "-i", "seeds"]);
    assert!(line.contains("--resume") && line.contains("--input"));
    let line = run(&[]);
    assert!(line.contains("--input"), "{line}");
    let line = run(&["--resume", "--checkpoint-every=often"]);
    assert!(line.contains("--checkpoint-every"), "{line}");
}

#[test]
fn the_words_of_the_dictionaries_are_kept() {
    let target = program("planted-harness");
    let run = |name: &str, budget: &str| {
        let place = Place::new(name, &SEEDS);
        let words = place.out.with_file_name("words");
        fs::write(&words, "\"GET\"\nquote=\"\\\"\\x00\\\\\"\n").unwrap();
        let options = format!("{OPTIONS} --walk --budget {budget} -x {}", words.display());
        begin(&place, &options, &target, 1);
        (place, words)
    };
    let (whole, _) = run("resume-words-whole", "900x");
    let (place, words) = run("resume-words", "300x");
    fs::write(&words, "\"PUT\"\n").unwrap();
    let line = refused(&place, &format!("-x {}", words.display()), &target);
    assert!(line.contains("`--dictionary` cannot"), "{line}");
    // The file is not needed any more.
    fs::remove_file(&words).unwrap();
    let mut command = resume(&place, "--budget 900x --format json");
    let report = parse(&stdout(&finish(start(command.arg("--").arg(&target))), 1));
    assert_eq!(report["mutations"]["dictionary_tokens"], 2);
    assert_eq!(results(&place), results(&whole));
}

#[test]
fn a_campaign_with_a_clock_counts_the_time_before_the_cut() {
    let place = Place::new("resume-time", &SEEDS);
    let target = program("planted-harness");
    begin(&place, "--seed 7 --budget 1s", &target, 1);
    let mut command = resume(&place, "--budget 1s --format json");
    let report = parse(&stdout(&finish(start(command.arg("--").arg(&target))), 1));
    // The budget was spent, so nothing ran.
    assert_eq!(report["resumed"]["executions"], report["executions"]);
    let elapsed = report["elapsed_us"].as_u64().unwrap();
    assert!(elapsed >= 1_000_000, "{elapsed}");
    let finished: Vec<Value> = place.events();
    let last = finished.last().unwrap();
    assert_eq!(last["event"], "finished");
}
